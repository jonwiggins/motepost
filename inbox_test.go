package motepost

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConcurrentInitAndAccept(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if _, err := LoadInbox(home, false); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	const n = 12
	results := make(chan *Inbox, n)
	for range n {
		go func() {
			s, err := LoadInbox(home, true)
			if err != nil {
				t.Error(err)
			}
			results <- s
		}()
	}
	var stores []*Inbox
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
	a, err := NewIdentity()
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
	b, err := LoadInbox(home, false)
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
	if _, err := b.Read(a.Address(), id, after); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	// A record outlives its message by the grace period, so an open that
	// read the clock just before the expiry still meets it.
	for _, kept := range []time.Time{after, after.Add(replayGrace - time.Second)} {
		if n, err := b.Prune(a.Address(), kept); err != nil || n != 0 {
			t.Error("pruned within the grace period", n, err)
		}
	}
	if n, err := b.Prune(a.Address(), after.Add(replayGrace)); err != nil || n != 1 {
		t.Error(n, err)
	}
	if _, err := b.Accept(a.Address(), p, after); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
}

func TestPruneAfterMisplacedRestore(t *testing.T) {
	b, err := LoadInbox(filepath.Join(t.TempDir(), "home"), true)
	if err != nil {
		t.Fatal(err)
	}
	a := identity(t)
	stored := time.Unix(1700000000, 0)
	short, err := a.Seal(b.Address(), []byte(`{"text":"short"}`), 60, stored)
	if err != nil {
		t.Fatal(err)
	}
	live, err := a.Seal(b.Address(), []byte(`{"text":"live"}`), MaxTTL, stored)
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.Accept(a.Address(), live, stored)
	if err != nil {
		t.Fatal(err)
	}
	// A restore put a different valid packet from the same sender under
	// this ID. Its shorter lifetime cannot expire the live reservation.
	path := filepath.Join(b.dir(a.Address()), m.ID)
	if err := os.WriteFile(path, []byte(short), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, stored, stored); err != nil {
		t.Fatal(err)
	}
	later := stored.Add(3 * time.Minute)
	for _, now := range []time.Time{stored.Add(-3 * time.Minute), stored, later} {
		if got, err := b.Read(a.Address(), m.ID, now); got != nil || !errors.Is(err, ErrPacket) {
			t.Errorf("misplaced packet at %v: %v", now, err)
		}
	}
	if n, err := b.Prune(a.Address(), later); n != 0 || !errors.Is(err, ErrPacket) {
		t.Errorf("pruned a live reservation: %d %v", n, err)
	}
	if _, err := b.Accept(a.Address(), live, later); !errors.Is(err, ErrReplay) {
		t.Errorf("lost replay record: %v", err)
	}
	if n, err := b.Prune(a.Address(), stored.Add(staleAfter)); n != 1 || err != nil {
		t.Errorf("did not prune the stale record: %d %v", n, err)
	}
}

func TestPruneRemovesAStalePacketThatNoLongerVerifies(t *testing.T) {
	b, err := LoadInbox(filepath.Join(t.TempDir(), "home"), true)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	stored := time.Unix(1700000000, 0)
	live, err := a.Seal(b.Address(), []byte(`{"text":"alive"}`), MaxTTL, stored)
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.Accept(a.Address(), live, stored)
	if err != nil {
		t.Fatal(err)
	}
	// A packet that an older release accepted and this one refuses is stored
	// under its ID like any other, and cannot say when it expires.
	refused := filepath.Join(b.dir(a.Address()), strings.Repeat("e", 32))
	if err := os.WriteFile(refused, []byte("mp1.garbage"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{refused, filepath.Join(b.dir(a.Address()), m.ID)} {
		if err := os.Chtimes(path, stored, stored); err != nil {
			t.Fatal(err)
		}
	}
	// Until no message stored then could still be alive, it is reported and
	// kept: the longest lifetime, two minutes of clock difference and the
	// two minutes a record outlives its message.
	bound := 7*24*time.Hour + 4*time.Minute
	if n, err := b.Prune(a.Address(), stored.Add(bound-time.Second)); !errors.Is(err, ErrPacket) || n != 1 {
		t.Fatal("expected the expired message removed and the refused packet reported", n, err)
	}
	if _, err := os.Lstat(refused); err != nil {
		t.Fatal("a packet that might hold live mail was removed", err)
	}
	// The bound is exact. A file written 50 nanoseconds into the second is
	// not stale until that long after it, where the file system keeps such times.
	if err := os.Chtimes(refused, stored.Add(50), stored.Add(50)); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Lstat(refused); err == nil && f.ModTime().Equal(stored.Add(50)) {
		if n, err := b.Prune(a.Address(), stored.Add(bound)); !errors.Is(err, ErrPacket) || n != 0 {
			t.Fatal("removed 50 nanoseconds early", n, err)
		}
	}
	// A file written on the second goes at the bound itself. Every file
	// system keeps a whole second, so this holds the bound from above anywhere.
	if err := os.Chtimes(refused, stored, stored); err != nil {
		t.Fatal(err)
	}
	if n, err := b.Prune(a.Address(), stored.Add(bound)); err != nil || n != 1 {
		t.Fatal("a stale packet was kept", n, err)
	}
	if _, err := os.Lstat(refused); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// Age alone never removes mail that verifies and is still alive.
	again, err := a.Seal(b.Address(), []byte(`{"text":"old file, live mail"}`), MaxTTL, stored)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := b.Accept(a.Address(), again, stored)
	if err != nil {
		t.Fatal(err)
	}
	long := stored.Add(-10 * bound)
	if err := os.Chtimes(filepath.Join(b.dir(a.Address()), kept.ID), long, long); err != nil {
		t.Fatal(err)
	}
	soon := stored.Add(MaxTTL*time.Second - time.Second)
	if n, err := b.Prune(a.Address(), soon); err != nil || n != 0 {
		t.Fatal("live mail was removed for its age", n, err)
	}
	if _, err := b.Read(a.Address(), kept.ID, soon); err != nil {
		t.Fatal(err)
	}
	// Only a packet that fails to verify is judged by its age. Mail that
	// lies ahead of the clock stays, however old its file looks.
	before := stored.Add(-time.Hour)
	if n, err := b.Prune(a.Address(), before); !errors.Is(err, ErrFuture) || n != 0 {
		t.Fatal("expected mail ahead of the clock reported and kept", n, err)
	}
	if _, err := b.Read(a.Address(), kept.ID, soon); err != nil {
		t.Fatal("mail ahead of the clock was removed for its age", err)
	}
	// So does a file that the inbox refuses to examine.
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(refused, []byte("mp1.garbage"), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(refused, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(refused, long, long); err != nil {
			t.Fatal(err)
		}
		if n, err := b.Prune(a.Address(), soon); !errors.Is(err, ErrPrivate) || n != 0 {
			t.Fatal("expected a file open to others reported and kept", n, err)
		}
		if _, err := os.Lstat(refused); err != nil {
			t.Fatal("a file open to others was removed for its age", err)
		}
		// Nor one that cannot be read. The superuser reads anything.
		if os.Geteuid() != 0 {
			if err := os.Chmod(refused, 0); err != nil {
				t.Fatal(err)
			}
			if n, err := b.Prune(a.Address(), soon); err == nil || errors.Is(err, ErrPacket) || errors.Is(err, ErrExpired) || n != 0 {
				t.Fatal("expected an unreadable file reported and kept", n, err)
			}
			if _, err := os.Lstat(refused); err != nil {
				t.Fatal("an unreadable file was removed for its age", err)
			}
		}
	}
}

func TestRefuseUnsafeState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	s, err := LoadInbox(home, true)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(home, "identity.key")
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInbox(home, true); !errors.Is(err, ErrPrivate) {
		t.Errorf("public file: %v", err)
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInbox(home, true); !errors.Is(err, ErrKey) {
		t.Errorf("overwrote key: %v", err)
	}
	if s.Address() == "" {
		t.Fatal("missing identity")
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInbox(link, false); !errors.Is(err, ErrPrivate) {
		t.Errorf("symlink: %v", err)
	}
}
