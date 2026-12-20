package motepost

import (
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const pqBody = `{"text":"ephemeral_message"}`

func pqLoad(t *testing.T, home string, create bool) *PQ {
	t.Helper()
	s, err := LoadPQ(home, create)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pqPair(t *testing.T) (*PQ, *PQ) {
	t.Helper()
	root := t.TempDir()
	return pqLoad(t, filepath.Join(root, "sender"), true), pqLoad(t, filepath.Join(root, "receiver"), true)
}

func pqPacket(t *testing.T, a, b *PQ, now time.Time) (string, string) {
	t.Helper()
	raw, err := b.Offer(a.Address(), 120, now)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := a.Seal(b.Address(), raw, []byte(pqBody), 60, now)
	if err != nil {
		t.Fatal(err)
	}
	id, err := PacketOfferID(packet)
	if err != nil {
		t.Fatal(err)
	}
	return packet, id
}

func TestPQIdentityAndSenderReservation(t *testing.T) {
	a, b := pqPair(t)
	now := time.Now()
	home := filepath.Dir(a.dir)
	if _, err := LoadInbox(home, false); !errors.Is(err, ErrMissing) {
		t.Fatal("unexpected classic identity")
	}
	classic, err := LoadInbox(home, true)
	if err != nil || classic.Address() == a.Address() {
		t.Fatal("identity isolation", err)
	}
	raw, err := b.Offer(a.Address(), 120, now)
	if err != nil {
		t.Fatal(err)
	}
	if packet, err := a.Seal(b.Address(), raw, nil, 60, now); err == nil || packet != "" {
		t.Fatal("invalid body consumed an offer")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 10 {
		s := pqLoad(t, home, true)
		if s.Address() != a.Address() {
			t.Fatal("identity changed")
		}
		wg.Go(func() {
			packet, err := s.Seal(b.Address(), raw, []byte(pqBody), 60, now)
			if err == nil && packet != "" {
				wins.Add(1)
				return
			}
			if !errors.Is(err, ErrSpent) || packet != "" {
				t.Errorf("failed seal leaked output or unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("seal winners %d", wins.Load())
	}
	fresh := pqLoad(t, home, false)
	if packet, err := fresh.Seal(b.Address(), raw, []byte(pqBody), 60, now); !errors.Is(err, ErrSpent) || packet != "" {
		t.Fatalf("lost reservation: %v", err)
	}
	if n, err := fresh.Prune(now.Add(61 * time.Second)); err != nil || n != 0 {
		t.Fatalf("marker expired before offer: %d %v", n, err)
	}
	if n, err := fresh.Prune(now.Add(120 * time.Second)); err != nil || n != 1 {
		t.Fatalf("expired markers: %d %v", n, err)
	}
}

func TestPQVerifyBeforeConsume(t *testing.T) {
	a, b := pqPair(t)
	now := time.Now()
	packet, id := pqPacket(t, a, b, now)
	tampered := []byte(packet)
	i := len(tampered) - 10
	if tampered[i] == 'A' {
		tampered[i] = 'B'
	} else {
		tampered[i] = 'A'
	}
	for _, tc := range []struct{ from, packet string }{{b.Address(), packet}, {a.Address(), string(tampered)}} {
		if m, err := b.Open(tc.from, tc.packet, now); !errors.Is(err, ErrPacket) || m != nil {
			t.Fatalf("wrong pin or forged packet: %v", err)
		}
	}
	// A shorter locally committed lifetime must take precedence over the
	// authenticated packet even while both lifetimes are still live.
	path := filepath.Join(b.dir, id+".key")
	rec, err := os.ReadFile(path)
	if err != nil || len(rec) != keySize {
		t.Fatal("lost prekey", err)
	}
	binary.BigEndian.PutUint64(rec[:8], uint64(now.Unix()+20))
	if err := os.WriteFile(path, rec, 0600); err != nil {
		t.Fatal(err)
	}
	if m, err := b.Open(a.Address(), packet, now); !errors.Is(err, ErrPacket) || m != nil {
		t.Fatalf("packet outlived offer: %v", err)
	}
	if m, err := b.Open(a.Address(), packet, now.Add(20*time.Second)); !errors.Is(err, ErrExpired) || m != nil {
		t.Fatalf("local expiry: %v", err)
	}
	binary.BigEndian.PutUint64(rec[:8], uint64(now.Unix()+120))
	if err := os.WriteFile(path, rec, 0600); err != nil {
		t.Fatal(err)
	}
	clear(rec)
	m, err := b.Open(a.Address(), packet, now)
	if err != nil || m.OfferID != id || string(m.Body) != pqBody {
		t.Fatal("failed legitimate open", err)
	}
	if files, err := os.ReadDir(b.dir); err != nil || len(files) != 0 {
		t.Fatal("key, temporary file or packet left behind", err)
	}
	again := pqLoad(t, filepath.Dir(b.dir), false)
	if m, err := again.Open(a.Address(), packet, now); !errors.Is(err, ErrSpent) || m != nil {
		t.Fatalf("replay: %v", err)
	}
	if err := again.Forget("../pq-identity"); !errors.Is(err, ErrSpent) {
		t.Fatal(err)
	}
	pqLoad(t, filepath.Dir(b.dir), false)
}

// Exercise the Windows retry policy on every platform, including both
// outcomes of a race and a denial that never clears.
func TestPQWindowsFileOp(t *testing.T) {
	sharing := &os.LinkError{Op: "rename", Err: syscall.Errno(32)}
	denied := &os.PathError{Op: "open", Err: syscall.Errno(5)}
	for _, last := range []error{nil, os.ErrNotExist, ErrPrivate} {
		calls := 0
		err := windowsPQFileOp(func() error {
			calls++
			switch calls {
			case 1:
				return sharing
			case 2:
				return denied
			}
			return last
		})
		if calls != 3 || err != last {
			t.Fatalf("after contention: got %v after %d calls, want %v after 3", err, calls, last)
		}
	}
	calls := 0
	err := windowsPQFileOp(func() error {
		calls++
		return denied
	})
	if calls != 8 || spentIfAbsent(err) != denied {
		t.Fatalf("persistent denial: got %v after %d calls", err, calls)
	}
}

func TestPQOpenAcrossProcesses(t *testing.T) {
	const env = "MOTEPOST_TEST_CONCURRENT_PQ_OPEN"
	if home := os.Getenv(env); home != "" {
		s := pqLoad(t, home, false)
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		peer, packet, ok := strings.Cut(string(raw), "\n")
		if !ok {
			t.Fatal("bad fixture")
		}
		m, err := s.Open(peer, packet, time.Now())
		if err == nil && m != nil && string(m.Body) == pqBody {
			fmt.Println("opened-once")
			return
		}
		if !errors.Is(err, ErrSpent) || m != nil {
			t.Fatalf("loser got plaintext or unexpected error: %v", err)
		}
		return
	}
	a, b := pqPair(t)
	packet, _ := pqPacket(t, a, b, time.Now())
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 4 {
		wg.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestPQOpenAcrossProcesses$")
			cmd.Env = append(os.Environ(), env+"="+filepath.Dir(b.dir))
			cmd.Stdin = strings.NewReader(a.Address() + "\n" + packet)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("subprocess: %v %s", err, output)
				return
			}
			if strings.Contains(string(output), "opened-once") {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("successful subprocesses %d", wins.Load())
	}
	if files, err := os.ReadDir(b.dir); err != nil || len(files) != 0 {
		t.Fatalf("file left after successful open: %v %v", files, err)
	}
}

func TestPQForgetPruneAndOpenCompete(t *testing.T) {
	a, b := pqPair(t)
	now := time.Now()
	for range 5 {
		packet, id := pqPacket(t, a, b, now)
		var wg sync.WaitGroup
		var wins atomic.Int32
		wg.Go(func() {
			m, err := b.Open(a.Address(), packet, now)
			if err == nil && m != nil {
				wins.Add(1)
				return
			}
			if !errors.Is(err, ErrSpent) || m != nil {
				t.Errorf("open: %v", err)
			}
		})
		wg.Go(func() {
			if err := b.Forget(id); err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrSpent) {
				t.Errorf("forget: %v", err)
			}
		})
		wg.Go(func() {
			n, err := b.Prune(now.Add(120 * time.Second))
			if err != nil {
				t.Errorf("prune: %v", err)
			}
			wins.Add(int32(n))
		})
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("consumers: %d", wins.Load())
		}
		if err := b.Forget(id); !errors.Is(err, ErrSpent) {
			t.Fatalf("forgotten key recovered: %v", err)
		}
	}
}

func TestPQStateFailures(t *testing.T) {
	root := t.TempDir()
	if _, err := LoadPQ(filepath.Join(root, "missing"), false); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	a, b := pqPair(t)
	now := time.Now()
	raw, err := b.Offer(a.Address(), 30, now)
	if err != nil {
		t.Fatal(err)
	}
	var o Offer
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	live, err := b.Offer(a.Address(), 120, now)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := b.Prune(now.Add(30 * time.Second)); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if err := b.Forget(o.ID); !errors.Is(err, ErrSpent) {
		t.Fatal(err)
	}
	p, err := a.Seal(b.Address(), live, []byte(pqBody), 60, now)
	if err != nil {
		t.Fatal(err)
	}
	id, err := PacketOfferID(p)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(b.dir, id+".key")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(key, 0644); err != nil {
			t.Fatal(err)
		}
		if m, err := b.Open(a.Address(), p, now); m != nil || !errors.Is(err, ErrPrivate) {
			t.Fatalf("permissions: %v", err)
		}
		if err := os.Chmod(key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(key, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if m, err := b.Open(a.Address(), p, now); m != nil || !errors.Is(err, ErrKey) {
		t.Fatalf("truncated key: %v", err)
	}
	if err := b.Forget(id); err != nil {
		t.Fatal(err)
	}
}

func TestPQInterruptedClaim(t *testing.T) {
	a, b := pqPair(t)
	now := time.Now()
	p, id := pqPacket(t, a, b, now)
	// Simulate a crash between rename and removal, before plaintext release.
	dst := filepath.Join(b.dir, strings.Repeat("f", 32)+".retiring")
	if err := os.Rename(filepath.Join(b.dir, id+".key"), dst); err != nil {
		t.Fatal(err)
	}
	fresh := pqLoad(t, filepath.Dir(b.dir), false)
	if m, err := fresh.Open(a.Address(), p, now); m != nil || !errors.Is(err, ErrSpent) {
		t.Fatalf("recovered interrupted message: %v", err)
	}
	if n, err := fresh.Prune(now.Add(2 * time.Minute)); err != nil || n != 1 {
		t.Fatalf("orphan cleanup: %d %v", n, err)
	}
	if files, err := os.ReadDir(b.dir); err != nil || len(files) != 0 {
		t.Fatalf("orphan files remain: %v", err)
	}
}

func TestPQFailClosedOnStorageFailure(t *testing.T) {
	a, b := pqPair(t)
	now := time.Now()
	offer, err := b.Offer(a.Address(), 120, now)
	if err != nil {
		t.Fatal(err)
	}
	// An unavailable state directory must not release an unreserved packet
	// or an advertised key whose private seed was never persisted.
	if err := os.Rename(a.dir, a.dir+".disconnected"); err != nil {
		t.Fatal(err)
	}
	if p, err := a.Seal(b.Address(), offer, []byte(pqBody), 60, now); err == nil || p != "" {
		t.Fatal("unreserved ciphertext escaped")
	}
	if o, err := a.Offer(b.Address(), 120, now); err == nil || o != nil {
		t.Fatal("advertised an uncommitted prekey")
	}
}
