package motepost

import (
	"encoding/json/v2"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"
)

// StreamPage contains consecutive packets following After. Offsets describe
// relay delivery only. They are never used for authentication or attribution.
type StreamPage struct {
	After   int64    `json:"after"`
	Packets []string `json:"packets"`
	More    bool     `json:"more"`
}

type verifiedPacket struct {
	post   *Post
	packet string
}

func (b *Board) importPage(packets []string, result *SyncResult) error {
	now := time.Now()
	valid := make([]verifiedPacket, 0, len(packets))
	for _, packet := range packets {
		p, err := b.Verify(packet, now)
		if errors.Is(err, ErrBoard) || errors.Is(err, ErrFuture) {
			result.Skipped++
			continue
		}
		if err != nil {
			return err
		}
		valid = append(valid, verifiedPacket{p, packet})
	}
	if len(valid) == 0 {
		return nil
	}
	added := 0
	a, err := b.store()
	if err != nil {
		return err
	}
	if a != nil {
		n, err := a.batch(valid, now)
		if err != nil {
			return damaged(err)
		}
		added = n
	} else {
		for _, v := range valid {
			_, ok, err := b.saveVerified(v.post, v.packet, now)
			if err != nil {
				return err
			}
			if ok {
				added++
			}
		}
	}
	result.Added += added
	result.Duplicates += len(valid) - added
	return nil
}

// SyncStream bounds one invocation. A checkpoint advances only after all
// verified ciphertext in a page is durable. Concurrent retries may replay.
func (b *Board) SyncStream(key string, fetch func(int64) (StreamPage, error)) (*SyncResult, error) {
	if !ValidID(key) {
		return nil, ErrQuery
	}
	path := filepath.Join(b.dir, ".stream-"+key)
	var offset int64
	if err := private(path, false); err == nil {
		raw, err := read(path, 32)
		if err != nil || json.Unmarshal(raw, &offset) != nil || offset < 0 {
			return nil, ErrQuery
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	result := new(SyncResult)
	for range 16 {
		page, err := fetch(offset)
		if err != nil {
			return nil, err
		}
		if page.After != offset || len(page.Packets) > 128 || page.More && len(page.Packets) == 0 {
			return nil, ErrQuery
		}
		if offset > math.MaxInt64-int64(len(page.Packets)) {
			return nil, ErrQuery
		}
		if err = b.importPage(page.Packets, result); err != nil {
			return nil, err
		}
		if len(page.Packets) > 0 {
			offset += int64(len(page.Packets))
			raw, _ := json.Marshal(offset)
			tmp, err := os.CreateTemp(b.dir, ".offset-")
			if err != nil {
				return nil, err
			}
			defer os.Remove(tmp.Name())
			_, err = tmp.Write(raw)
			if err == nil {
				err = tmp.Sync()
			}
			if e := tmp.Close(); err == nil {
				err = e
			}
			if err != nil {
				return nil, err
			}
			if err = os.Rename(tmp.Name(), path); err != nil {
				return nil, err
			}
			if err = syncDir(b.dir); err != nil {
				return nil, err
			}
		}
		result.More = page.More
		if !page.More {
			break
		}
	}
	return result, nil
}
