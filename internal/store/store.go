// Package store keeps a local identity and a ciphertext-only inbox. Each
// accepted packet doubles as its own durable replay reservation.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	mp "github.com/jonwiggins/motepost"
)

var (
	ErrMissing  = errors.New("identity missing, run motepost init")
	ErrPrivate  = errors.New("use a private directory (0700) and key (0600), without symlinks")
	ErrReplay   = errors.New("already accepted, recover with read --from ADDRESS --id ID")
	ErrNotFound = errors.New("no such inbox message for this peer")
)

type Store struct {
	*mp.Identity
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

func Load(home string, create bool) (*Store, error) {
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
		key, err := mp.NewIdentity()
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
	identity, err := mp.ParseIdentity(raw)
	if err != nil {
		return nil, err
	}
	return &Store{identity, home}, nil
}

func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func (s *Store) dir(from string) string {
	h := sha256.Sum256([]byte(from))
	return filepath.Join(s.home, "inbox-"+hex.EncodeToString(h[:]))
}

func (s *Store) Accept(from, packet string, now time.Time) (*mp.Message, error) {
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
		return &mp.Message{ID: m.ID}, ErrReplay
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Store) Read(from, id string, now time.Time) (*mp.Message, error) {
	if !mp.ValidID(id) {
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
	data, err := read(path, mp.MaxPacket)
	if err != nil {
		return nil, err
	}
	m, err := s.Verify(from, string(data), now)
	if err == nil && m.ID != id {
		return nil, mp.ErrPacket
	}
	return m, err
}

// Prune only authenticated, expired packets. Never remove live replay state.
func (s *Store) Prune(from string, now time.Time) (int, error) {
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
		if !mp.ValidID(e.Name()) {
			continue
		}
		_, err := s.Read(from, e.Name(), now)
		if errors.Is(err, ErrNotFound) || err == nil {
			continue
		}
		if !errors.Is(err, mp.ErrExpired) {
			if firstErr == nil {
				firstErr = err
			}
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
