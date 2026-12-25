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
	outboxDomain = "motepost/board-outbox/1\x00"
)

var (
	ErrRetryKey   = errors.New("expected an idempotency key of 1 to 128 letters, digits, dots, colons, dashes or underscores")
	ErrConflict   = errors.New("idempotency key already used for a different channel or body")
	ErrOutboxFull = errors.New("too many recent idempotency keys, wait for older ones to expire")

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

	path, match string
}

// The packet is ciphertext and the match is keyed, so a record never adds
// readable content, channel names or caller keys to the private home.
type outboxRecord struct {
	Version int    `json:"v"`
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
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err = private(dir, true); err != nil {
		return nil, err
	}
	if err = syncDir(b.dir); err != nil {
		return nil, err
	}
	record, err := json.Marshal(outboxRecord{Version: 1, ID: p.ID, Match: match, Packet: packet})
	if err != nil {
		return nil, err
	}
	if err = pruneOutbox(dir, int64(len(record)), now); err != nil {
		return nil, err
	}
	err = publish(path, record)
	if errors.Is(err, os.ErrExist) {
		// Another attempt with this key won. Its packet is the only one to send.
		s, err := b.submission(path, match, now)
		if s == nil && err == nil {
			err = ErrNotFound
		}
		return s, err
	}
	if err != nil {
		return nil, err
	}
	return &Submission{ID: p.ID, Packet: packet, Fresh: true, path: path, match: match}, nil
}

// A damaged record is an error. Signing a replacement could post twice.
func (b *Board) submission(path, match string, now time.Time) (*Submission, error) {
	if err := private(path, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := read(path, MaxPacket+1024)
	if err != nil {
		return nil, err
	}
	var r outboxRecord
	if json.Unmarshal(raw, &r, strictJSON) != nil || r.Version != 1 || !ValidID(r.ID) || (r.Packet == "") == (r.RelayID == "") {
		return nil, ErrBoard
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
	return &Submission{ID: r.ID, Packet: r.Packet, RelayID: r.RelayID, path: path, match: match}, nil
}

// Confirm replaces the saved packet with a small receipt after a relay
// stored it. If this fails a retry sends the same packet again.
func (b *Board) Confirm(s *Submission, relayID string) error {
	if raw, ok := strings.CutPrefix(relayID, "r_"); !ok || !ValidID(raw) {
		return ErrQuery
	}
	record, err := json.Marshal(outboxRecord{Version: 1, ID: s.ID, Match: s.match, RelayID: relayID})
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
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
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	return syncDir(dir)
}

// Forget only expired keys, and refuse a new one rather than drop a key the
// caller may still retry. Interrupted writes are never referenced again.
func pruneOutbox(dir string, size int64, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	count := 0
	for _, entry := range entries {
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		keep := OutboxRetention
		if strings.HasPrefix(entry.Name(), ".pending-") {
			keep = time.Hour
		}
		if now.Sub(info.ModTime()) > keep {
			if err = os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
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
