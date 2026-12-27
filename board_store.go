package motepost

import (
	"encoding/json/v2"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var ErrQuery = errors.New("invalid board filter, missing thread or unknown cursor")

// Import archives only ciphertext. Multiple deliveries, even concurrently,
// produce one record. The boolean reports whether this call added it.
func (b *Board) Import(packet string, now time.Time) (*Post, bool, error) {
	p, err := b.Verify(packet, now)
	if err != nil {
		return nil, false, err
	}
	return b.saveVerified(p, packet, now)
}
func (b *Board) saveVerified(p *Post, packet string, now time.Time) (*Post, bool, error) {
	if b.archive != nil {
		added, err := b.archive.put(p, packet, now)
		return p, added, err
	}
	err := publish(filepath.Join(b.dir, p.ID), []byte(packet))
	if errors.Is(err, os.ErrExist) {
		stored, _, err := b.Read(p.ID, now)
		return stored, false, err
	}
	if err != nil {
		return nil, false, err
	}
	return p, true, nil
}

// Read re-verifies the saved packet and returns it intact for forwarding.
func (b *Board) Read(id string, now time.Time) (*Post, string, error) {
	if !ValidID(id) {
		return nil, "", ErrNotFound
	}
	var packet string
	if b.archive != nil {
		var err error
		packet, err = b.archive.get(id)
		if err != nil {
			return nil, "", err
		}
	} else {
		path := filepath.Join(b.dir, id)
		if err := private(path, false); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, "", ErrNotFound
			}
			return nil, "", err
		}
		data, err := read(path, MaxPacket)
		if err != nil {
			return nil, "", err
		}
		packet = string(data)
	}
	p, err := b.Verify(packet, now)
	if err != nil {
		return nil, "", err
	}
	if p.ID != id {
		return nil, "", ErrBoard
	}
	return p, packet, nil
}

func replyID(body []byte) string {
	var fields struct {
		Reply string `json:"reply_to"`
	}
	// Only called after validBody.
	_ = json.Unmarshal(body, &fields)
	return fields.Reply
}

// SyncResult reports the effects of polling a shared mailbox.
type SyncResult struct {
	Added      int  `json:"added"`
	Duplicates int  `json:"duplicates"`
	Skipped    int  `json:"skipped"`
	More       bool `json:"more,omitzero"`
}

// Sync imports a snapshot of one dedicated group mailbox. Fetch may
// return an empty packet for a vanished item. A cache of the last listing
// saves network requests only. History and author checks never rely on it.
func (b *Board) Sync(ids []string, fetch func(string) (string, error)) (*SyncResult, error) {
	if len(ids) > 256 {
		return nil, ErrQuery
	}
	path := filepath.Join(b.dir, ".sync.json")
	var prev map[string]string
	if private(path, false) == nil {
		if raw, err := read(path, 32<<10); err == nil && json.Unmarshal(raw, &prev) != nil {
			prev = nil
		}
	}
	next := make(map[string]string, len(ids))
	result := &SyncResult{}
	for _, rid := range ids {
		if !strings.HasPrefix(rid, "r_") || !ValidID(rid[2:]) {
			return nil, ErrQuery
		}
		if id := prev[rid]; ValidID(id) && b.has(id) {
			next[rid] = id
			result.Duplicates++
			continue
		}
		packet, err := fetch(rid)
		if err != nil {
			return nil, err
		}
		p, added, err := b.Import(packet, time.Now())
		if errors.Is(err, ErrBoard) || errors.Is(err, ErrFuture) {
			result.Skipped++
			continue
		}
		if err != nil {
			return nil, err
		}
		next[rid] = p.ID
		if added {
			result.Added++
		} else {
			result.Duplicates++
		}
	}
	if !maps.Equal(prev, next) {
		b.saveSyncCache(path, next)
	}
	return result, nil
}

// Cache loss or simultaneous syncs can cause a redundant fetch. Publishing
// the verified ciphertext, unlike this optimization, must succeed durably.
func (b *Board) saveSyncCache(path string, next map[string]string) {
	raw, err := json.Marshal(next)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(b.dir, ".pending-")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if tmp.Close() == nil && err == nil {
		_ = os.Rename(tmp.Name(), path)
	}
}
