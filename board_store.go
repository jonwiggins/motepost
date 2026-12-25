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

// The packet already verified, so a board error from here on is about the
// local archive. Never let a caller take that for a bad packet and skip it.
func damaged(err error) error {
	if errors.Is(err, ErrBoard) {
		return ErrArchive
	}
	return err
}

func (b *Board) saveVerified(p *Post, packet string, now time.Time) (*Post, bool, error) {
	a, err := b.store()
	if err != nil {
		return nil, false, err
	}
	added := false
	if a == nil {
		err = publish(filepath.Join(b.dir, p.ID), []byte(packet))
		added = err == nil
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
		// Index reads the files once more after it publishes the database.
		// Either it sees this file or this process sees the database.
		if a, err = b.store(); err != nil {
			return nil, false, err
		}
		if a == nil && added {
			return p, true, nil
		}
		if a == nil {
			stored, _, err := b.Read(p.ID, now)
			return stored, false, damaged(err)
		}
	}
	indexed, err := a.put(p, packet, now)
	if err != nil {
		return nil, false, damaged(err)
	}
	return p, added || indexed, nil
}

// Read re-verifies the saved packet and returns it intact for forwarding.
func (b *Board) Read(id string, now time.Time) (*Post, string, error) {
	if !ValidID(id) {
		return nil, "", ErrNotFound
	}
	a, err := b.store()
	if err != nil {
		return nil, "", err
	}
	if a == nil {
		return b.readFile(id, now)
	}
	packet, err := a.get(id)
	if err != nil {
		return nil, "", err
	}
	return b.stored(id, packet, now)
}

func (b *Board) readFile(id string, now time.Time) (*Post, string, error) {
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
	return b.stored(id, string(data), now)
}

func (b *Board) stored(id, packet string, now time.Time) (*Post, string, error) {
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
		now := time.Now()
		p, err := b.Verify(packet, now)
		if errors.Is(err, ErrBoard) || errors.Is(err, ErrFuture) {
			result.Skipped++
			continue
		}
		if err != nil {
			return nil, err
		}
		p, added, err := b.saveVerified(p, packet, now)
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
