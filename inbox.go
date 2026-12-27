package motepost

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var (
	ErrMissing  = errors.New("identity missing, run motepost init")
	ErrPrivate  = errors.New("use a private directory (0700) and key (0600), without symlinks")
	ErrReplay   = errors.New("already accepted, recover with read --from ADDRESS --id ID")
	ErrNotFound = errors.New("no such inbox message for this peer")
)

// Inbox is the v1 ciphertext store. Each accepted packet is its own replay record.
type Inbox struct {
	*Identity
	home string
}

func private(path string, directory bool) error {
	f, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if (directory && !f.IsDir()) || (!directory && !f.Mode().IsRegular()) ||
		(runtime.GOOS != "windows" && f.Mode().Perm()&0077 != 0) {
		return ErrPrivate
	}
	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Write first, then publish without replacement. Concurrent opens cannot both win.
func publish(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// LoadInbox opens the private v1 home and optionally provisions a new identity.
func LoadInbox(home string, create bool) (*Inbox, error) {
	if create {
		if err := os.MkdirAll(home, 0700); err != nil {
			return nil, err
		}
	}
	if err := private(home, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrMissing
		}
		return nil, err
	}
	path := filepath.Join(home, "identity.key")
	if err := private(path, false); errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, ErrMissing
		}
		key, err := NewIdentity()
		if err != nil {
			return nil, err
		}
		raw, err := key.Secret()
		if err != nil {
			return nil, err
		}
		if err := publish(path, raw); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := private(path, false); err != nil {
		return nil, err
	}
	raw, err := read(path, 64)
	if err != nil {
		return nil, err
	}
	identity, err := ParseIdentity(raw)
	if err != nil {
		return nil, err
	}
	return &Inbox{identity, home}, nil
}

func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func (s *Inbox) dir(from string) string {
	h := sha256.Sum256([]byte(from))
	return filepath.Join(s.home, "inbox-"+hex.EncodeToString(h[:]))
}

func (s *Inbox) Accept(from, packet string, now time.Time) (*Message, error) {
	m, err := s.Verify(from, packet, now)
	if err != nil {
		return nil, err
	}
	dir := s.dir(from)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := private(dir, true); err != nil {
		return nil, err
	}
	if err := syncDir(s.home); err != nil {
		return nil, err
	}
	err = publish(filepath.Join(dir, m.ID), []byte(packet))
	if errors.Is(err, os.ErrExist) {
		return &Message{ID: m.ID}, ErrReplay
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Inbox) Read(from, id string, now time.Time) (*Message, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	dir := s.dir(from)
	if err := private(dir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	path := filepath.Join(dir, id)
	if err := private(path, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	data, err := read(path, MaxPacket)
	if err != nil {
		return nil, err
	}
	m, err := s.Verify(from, string(data), now)
	if err == nil && m.ID != id {
		return nil, ErrPacket
	}
	return m, err
}

// replayGrace is how long a record outlives its message. An open that read
// the clock just before a message expired still meets the record then, even
// if a prune ran in between.
const replayGrace = 120 * time.Second

// staleAfter is how long after a packet was stored it can still matter. Its
// message was created at most two minutes after that, lives at most MaxTTL,
// and its record outlives it by replayGrace.
const staleAfter = (MaxTTL+120)*time.Second + replayGrace

// stale reports whether a stored packet is too old to hold live mail,
// whatever it holds. It trusts the file's modification time, which is when
// the inbox stored the packet. A restore that sets file times back makes a
// record look older than it is.
func stale(path string, now time.Time) bool {
	f, err := os.Lstat(path)
	return err == nil && f.Mode().IsRegular() && now.Sub(f.ModTime()) >= staleAfter
}

// Prune removes this sender's authenticated packets that expired at least
// replayGrace ago. It never removes live replay state. A stored packet that
// no longer verifies, such as one an older release accepted under looser
// rules, cannot say when it expires. It is removed once it is stale.
func (s *Inbox) Prune(from string, now time.Time) (int, error) {
	dir := s.dir(from)
	if err := private(dir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	var firstErr error
	for _, e := range entries {
		if !ValidID(e.Name()) {
			continue
		}
		_, err := s.Read(from, e.Name(), now)
		if errors.Is(err, ErrNotFound) || err == nil {
			continue
		}
		if errors.Is(err, ErrPacket) && stale(filepath.Join(dir, e.Name()), now) {
			// Too old to hold live mail.
		} else if !errors.Is(err, ErrExpired) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		} else if _, err := s.Read(from, e.Name(), now.Add(-replayGrace)); !errors.Is(err, ErrExpired) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		count++
	}
	return count, firstErr
}
