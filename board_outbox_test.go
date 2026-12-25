package motepost

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const relayed = "r_0123456789abcdef0123456789abcdef"

// Reload the identity and group from disk, as a new process would.
func reopen(t *testing.T, b *Board) *Board {
	t.Helper()
	s, err := LoadInbox(b.inbox.home, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.Board(b.group.ID)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func outboxFiles(t *testing.T, b *Board) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(b.dir, "outbox", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Stop after each durable step, reopen from disk and retry. The reader must
// end with one post, whatever the first attempt had already sent.
func TestRetryAfterCrash(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		for _, point := range []string{"prepared", "sent", "imported", "confirmed"} {
			t.Run(fmt.Sprint(point, "/indexed=", indexed), func(t *testing.T) {
				if indexed && migrateArchive == nil {
					t.Skip("requires -tags indexed")
				}
				a, b := boardPair(t)
				if indexed {
					if err := a.Index(instant); err != nil {
						t.Fatal(err)
					}
				}
				body := []byte(`{"text":"Run 42 passed","data":{"run":42}}`)
				first, err := a.Prepare("turn-1", "runs", body, instant)
				if err != nil || !first.Fresh || first.Packet == "" || first.RelayID != "" {
					t.Fatal(first, err)
				}
				var sent []string
				if point != "prepared" {
					sent = append(sent, first.Packet)
				}
				if point == "imported" || point == "confirmed" {
					if p, _, err := a.Import(first.Packet, instant); err != nil || p.ID != first.ID {
						t.Fatal(p, err)
					}
				}
				if point == "confirmed" {
					if err := a.Confirm(first, relayed); err != nil {
						t.Fatal(err)
					}
				}
				a = reopen(t, a)
				// Same JSON, different order and spacing. A day later.
				again, err := a.Prepare("turn-1", "runs", []byte(`{ "data": {"run": 42}, "text": "Run 42 passed" }`), instant.Add(24*time.Hour))
				if err != nil || again.ID != first.ID || again.Fresh {
					t.Fatal(again, err)
				}
				if point == "confirmed" {
					if again.Packet != "" || again.RelayID != relayed {
						t.Fatal("resent a confirmed post", again)
					}
				} else {
					if again.Packet != first.Packet || again.RelayID != "" {
						t.Fatal("retry changed the packet")
					}
					sent = append(sent, again.Packet)
					if _, _, err := a.Import(again.Packet, instant); err != nil {
						t.Fatal(err)
					}
					if err := a.Confirm(again, relayed); err != nil {
						t.Fatal(err)
					}
				}
				for _, packet := range sent {
					if _, _, err := b.Import(packet, instant); err != nil {
						t.Fatal(err)
					}
				}
				for _, board := range []*Board{a, b} {
					feed, err := board.Feed(FeedQuery{Channel: "runs"}, instant)
					if err != nil || len(feed.Posts) != 1 || feed.Posts[0].ID != first.ID {
						t.Fatal(feed, err)
					}
				}
				files := outboxFiles(t, a)
				if len(files) != 1 {
					t.Fatal(files)
				}
				if info, err := os.Stat(files[0]); err != nil || info.Size() > 512 {
					t.Fatal("kept the packet after confirmation", info, err)
				}
			})
		}
	}
}

func TestRetryKeys(t *testing.T) {
	a, _ := boardPair(t)
	body := []byte(`{"text":"private words"}`)
	s, err := a.Prepare("customer-7", "secretchannel", body, instant)
	if err != nil {
		t.Fatal(err)
	}
	conflict := func() {
		t.Helper()
		for _, tc := range []struct{ channel, body string }{
			{"secretchannel", `{"text":"other words"}`}, {"other", string(body)},
		} {
			if _, err := a.Prepare("customer-7", tc.channel, []byte(tc.body), instant); err != ErrConflict {
				t.Fatal(tc, err)
			}
		}
	}
	conflict()
	raw, err := os.ReadFile(outboxFiles(t, a)[0])
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, outboxFiles(t, a)[0]...)
	for _, leak := range []string{"private words", "secretchannel", "customer-7"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatal("record reveals", leak)
		}
	}
	if err := a.Confirm(s, relayed); err != nil {
		t.Fatal(err)
	}
	conflict()
	other, err := a.Prepare("customer-8", "secretchannel", body, instant)
	if err != nil || other.ID == s.ID {
		t.Fatal("distinct keys shared a post", err)
	}
	for _, key := range []string{"", "a b", "../x", strings.Repeat("k", 129)} {
		if _, err := a.Prepare(key, "runs", body, instant); err != ErrRetryKey {
			t.Fatal(key, err)
		}
	}
	// Keys are private to one group, so the same key elsewhere is a new post.
	g, err := a.inbox.CreateGroup("second", []string{a.group.Members[1-a.index]})
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.inbox.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := second.Prepare("customer-7", "secretchannel", body, instant); err != nil || p.ID == s.ID || !p.Fresh {
		t.Fatal(p, err)
	}
	if err := os.WriteFile(outboxFiles(t, second)[0], []byte(`{"v":1`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Prepare("customer-7", "secretchannel", body, instant); err != ErrBoard {
		t.Fatal("replaced a damaged record", err)
	}
	if a.Confirm(s, "bad") == nil {
		t.Fatal("confirmed without a relay ID")
	}
}

func TestConcurrentRetryKey(t *testing.T) {
	a, _ := boardPair(t)
	var wg sync.WaitGroup
	results := make([]*Submission, 8)
	for i := range results {
		wg.Go(func() {
			s, err := a.Prepare("same", "runs", []byte(`{"text":"once"}`), instant)
			if err != nil {
				t.Error(err)
				return
			}
			results[i] = s
		})
	}
	wg.Wait()
	fresh := 0
	for _, s := range results {
		if s == nil || s.Packet != results[0].Packet || s.ID != results[0].ID {
			t.Fatal("signed twice")
		}
		if s.Fresh {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatal("fresh", fresh)
	}
}

func TestOutboxBounds(t *testing.T) {
	a, _ := boardPair(t)
	body := []byte(`{"text":"ok"}`)
	now := time.Now()
	old, err := a.Prepare("old", "runs", body, now)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(a.dir, "outbox")
	if err := os.WriteFile(filepath.Join(dir, ".pending-crash"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	age := func(d time.Duration) {
		t.Helper()
		for _, f := range outboxFiles(t, a) {
			if err := os.Chtimes(f, now.Add(-d), now.Add(-d)); err != nil {
				t.Fatal(err)
			}
		}
	}
	age(OutboxRetention - time.Minute)
	if _, err := a.Prepare("one", "runs", body, now); err != nil {
		t.Fatal(err)
	}
	if again, err := a.Prepare("old", "runs", body, now); err != nil || again.ID != old.ID || len(outboxFiles(t, a)) != 2 {
		t.Fatal("forgot a live key or kept an interrupted write", err)
	}
	age(OutboxRetention + time.Minute)
	if _, err := a.Prepare("two", "runs", body, now); err != nil {
		t.Fatal(err)
	}
	if files := outboxFiles(t, a); len(files) != 1 {
		t.Fatal("kept expired keys", len(files))
	}
	for i := range MaxOutbox - 1 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%064x", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Prepare("three", "runs", body, now); !errors.Is(err, ErrOutboxFull) {
		t.Fatal(err)
	}
	if _, err := a.Prepare("two", "runs", body, now); err != nil {
		t.Fatal("full outbox blocked a retry", err)
	}
	if err := pruneOutbox(t.TempDir(), outboxBytes+1, now); err != ErrOutboxFull {
		t.Fatal(err)
	}
}
