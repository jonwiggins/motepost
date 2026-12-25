package motepost

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// OutboxRetention is how long a retry key is remembered. It matches the
	// time a mailbox keeps a packet.
	OutboxRetention = MaxTTL * time.Second
	// MaxOutbox bounds the retry keys remembered for one group.
	MaxOutbox = 4096

	outboxBytes  = 64 << 20
	outboxLock   = ".lock"
	outboxWait   = 5 * time.Second
	outboxDomain = "motepost/board-outbox/1\x00"
)

var (
	ErrRetryKey   = errors.New("expected an idempotency key of 1 to 128 letters, digits, dots, colons, dashes or underscores")
	ErrConflict   = errors.New("idempotency key already used for a different channel or body")
	ErrOutboxFull = errors.New("too many recent idempotency keys, wait for older ones to expire")
	ErrOutboxBusy = errors.New("another process is preparing a post for this group, retry with the same idempotency key")

	retryKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// Submission is one signed post remembered under a caller's retry key.
type Submission struct {
	ID string
	// Packet is the exact sealed packet to send, empty once Confirm ran.
	Packet string
	// RelayID is set once a relay confirmed storage.
	RelayID string
	// Fresh means this call signed the post. Otherwise an earlier attempt
	// may already have reached the relay.
	Fresh bool

	path string
}

// The packet is ciphertext and the match is keyed, so a record never adds
// readable content, channel names or caller keys to the private home.
// Created is the first attempt. Confirm keeps it, so a receipt does not
// extend the life of its key.
type outboxRecord struct {
	Version int    `json:"v"`
	Created int64  `json:"created"`
	ID      string `json:"id"`
	Match   string `json:"match"`
	Packet  string `json:"packet,omitempty"`
	RelayID string `json:"relay_id,omitempty"`
}

func (b *Board) outboxMAC(label string, data []byte) string {
	mac := hmac.New(sha256.New, b.inbox.sign.Seed())
	mac.Write([]byte(outboxDomain + b.group.ID + label + "\x00"))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// Prepare signs a post at most once per key. The sealed packet is durable
// before it is returned, so every retry sends the same bytes and the same
// post ID, including from another process. Send the packet, Import it, then
// call Confirm. A key belongs to this identity and group, not to a relay.
func (b *Board) Prepare(key, channel string, body []byte, now time.Time) (*Submission, error) {
	if !retryKey.MatchString(key) {
		return nil, ErrRetryKey
	}
	if !slug.MatchString(channel) {
		return nil, ErrChannel
	}
	if !validBody(body) {
		return nil, ErrBody
	}
	// Hosts may reorder or reformat the same JSON between attempts.
	raw, err := canonical(jsontext.Value(body))
	if err != nil {
		return nil, ErrBody
	}
	dir := filepath.Join(b.dir, "outbox")
	path := filepath.Join(dir, b.outboxMAC("key", []byte(key)))
	match := b.outboxMAC("body/"+channel, raw)
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err = private(dir, true); err != nil {
		return nil, err
	}
	if err = syncDir(b.dir); err != nil {
		return nil, err
	}
	unlock, err := lockOutbox(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if old, err := expired(path, now); err != nil {
		return nil, err
	} else if old {
		// Safe under the lock only. Otherwise this could delete the record
		// another attempt has just written in its place.
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	if s, err := b.submission(path, match, now); s != nil || err != nil {
		return s, err
	}
	packet, err := b.Seal(channel, body, now)
	if err != nil {
		return nil, err
	}
	p, err := b.Verify(packet, now)
	if err != nil {
		return nil, err
	}
	record, err := json.Marshal(outboxRecord{Version: 1, Created: now.Unix(), ID: p.ID, Match: match, Packet: packet})
	if err != nil {
		return nil, err
	}
	if err = pruneOutbox(dir, int64(len(record)), now); err != nil {
		return nil, err
	}
	if err = publish(path, record); err != nil {
		return nil, err
	}
	return &Submission{ID: p.ID, Packet: packet, Fresh: true, path: path}, nil
}

// lockOutbox admits one process at a time to a group's records. It is never
// held while talking to a relay.
func lockOutbox(dir string) (func(), error) {
	deadline := time.Now().Add(outboxWait)
	for {
		f, err := tryLock(filepath.Join(dir, outboxLock))
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, ErrOutboxBusy) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readRecord(path string) (*outboxRecord, error) {
	if err := private(path, false); err != nil {
		return nil, err
	}
	raw, err := read(path, MaxPacket+1024)
	if err != nil {
		return nil, err
	}
	var r outboxRecord
	if json.Unmarshal(raw, &r, strictJSON) != nil || r.Version != 1 || r.Created <= 0 || !ValidID(r.ID) || (r.Packet == "") == (r.RelayID == "") {
		return nil, ErrBoard
	}
	return &r, nil
}

// expired goes by the first attempt saved in the record. An unreadable record
// goes by its file time, which is never before that attempt.
func expired(path string, now time.Time) (bool, error) {
	r, err := readRecord(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		return now.Sub(time.Unix(r.Created, 0)) > OutboxRetention, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return now.Sub(info.ModTime()) > OutboxRetention, nil
}

// A damaged record is an error. Signing a replacement could post twice.
func (b *Board) submission(path, match string, now time.Time) (*Submission, error) {
	r, err := readRecord(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(r.Match), []byte(match)) {
		return nil, ErrConflict
	}
	if r.Packet != "" {
		p, err := b.Verify(r.Packet, now)
		if err != nil {
			return nil, err
		}
		if p.ID != r.ID || p.From != b.inbox.Address() {
			return nil, ErrBoard
		}
	}
	// The attempt that wrote this may have died before its directory entry
	// was durable. Losing the entry after a send would allow a second post.
	if err = syncDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return &Submission{ID: r.ID, Packet: r.Packet, RelayID: r.RelayID, path: path}, nil
}

// Confirm replaces the saved packet with a small receipt after a relay
// stored it. If this fails a retry sends the same packet again. The key may
// have expired during a slow send, so never touch a newer post's record.
func (b *Board) Confirm(s *Submission, relayID string) error {
	if raw, ok := strings.CutPrefix(relayID, "r_"); !ok || !ValidID(raw) {
		return ErrQuery
	}
	dir := filepath.Dir(s.path)
	unlock, err := lockOutbox(dir)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRecord(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.ID != s.ID || r.RelayID != "" {
		return nil
	}
	r.Packet, r.RelayID = "", relayID
	record, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(record); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	// Pruning looks at the file time first.
	first := time.Unix(r.Created, 0)
	if err = os.Chtimes(f.Name(), first, first); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	return syncDir(dir)
}

// Forget only expired keys, and refuse a new one rather than drop a key the
// caller may still retry. The caller holds the lock. Interrupted writes are never referenced again.
func pruneOutbox(dir string, size int64, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	count := 0
	for _, entry := range entries {
		if entry.Name() == outboxLock {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		path := filepath.Join(dir, entry.Name())
		age, old := now.Sub(info.ModTime()), false
		if strings.HasPrefix(entry.Name(), ".pending-") {
			old = age > time.Hour
		} else if age > OutboxRetention {
			if old, err = expired(path, now); err != nil {
				return err
			}
		}
		if old {
			if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		count++
		size += info.Size()
	}
	if count >= MaxOutbox || size > outboxBytes {
		return ErrOutboxFull
	}
	return nil
}
