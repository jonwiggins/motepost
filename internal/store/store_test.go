package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
)

func TestConcurrentInitAndAccept(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if _, err := Load(home, false); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	const n = 12
	results := make(chan *Store, n)
	for range n {
		go func() {
			s, err := Load(home, true)
			if err != nil {
				t.Error(err)
			}
			results <- s
		}()
	}
	var stores []*Store
	for range n {
		s := <-results
		if s == nil {
			t.Fatal("init failed")
		}
		if len(stores) > 0 && stores[0].Address() != s.Address() {
			t.Fatal("conflicting identities")
		}
		stores = append(stores, s)
	}
	a, err := mp.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p, err := a.Seal(stores[0].Address(), []byte(`{"text":"私人"}`), 60, now)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	ids := make(chan string, n)
	for _, s := range stores {
		wg.Go(func() {
			m, err := s.Accept(a.Address(), p, now)
			if err == nil {
				ids <- m.ID
				return
			}
			if !errors.Is(err, ErrReplay) || m == nil || m.ID == "" || m.Body != nil {
				t.Errorf("unexpected replay: %v", err)
			}
		})
	}
	wg.Wait()
	close(ids)
	if len(ids) != 1 {
		t.Fatalf("got %d successes", len(ids))
	}
	id := <-ids
	// Simulate losing all stdout after acceptance, restarting and retrying.
	b, err := Load(home, false)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := b.Accept(a.Address(), p, now)
	if !errors.Is(err, ErrReplay) || replay.ID != id {
		t.Fatal("lost replay state", err)
	}
	saved, err := os.ReadFile(filepath.Join(b.dir(a.Address()), id))
	if err != nil || string(saved) != p {
		t.Fatal("expected ciphertext only")
	}
	if n, err := b.Prune(a.Address(), now); err != nil || n != 0 {
		t.Error(n, err)
	}
	m, err := b.Read(a.Address(), id, now)
	if err != nil || m.ID != id || !strings.Contains(string(m.Body), "私人") {
		t.Fatal("read", err)
	}
	if _, err := b.Read(a.Address(), "../identity.key", now); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	after := now.Add(time.Minute)
	if _, err := b.Read(a.Address(), id, after); !errors.Is(err, mp.ErrExpired) {
		t.Fatal(err)
	}
	if n, err := b.Prune(a.Address(), after); err != nil || n != 1 {
		t.Error(n, err)
	}
	if _, err := b.Accept(a.Address(), p, after); !errors.Is(err, mp.ErrExpired) {
		t.Fatal(err)
	}
}

func TestRefuseUnsafeState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	s, err := Load(home, true)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(home, "identity.key")
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home, true); !errors.Is(err, ErrPrivate) {
		t.Errorf("public file: %v", err)
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home, true); !errors.Is(err, mp.ErrKey) {
		t.Errorf("overwrote key: %v", err)
	}
	if s.Address() == "" {
		t.Fatal("missing identity")
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, false); !errors.Is(err, ErrPrivate) {
		t.Errorf("symlink: %v", err)
	}
}
