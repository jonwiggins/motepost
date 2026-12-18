//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
)

type fixture struct {
	config
	box  *mp.Inbox
	peer *mp.Identity
	now  time.Time
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) fixture {
	t.Helper()
	base := t.TempDir()
	box, err := mp.LoadInbox(filepath.Join(base, "me"), true)
	must(t, err)
	peer, err := mp.NewIdentity()
	must(t, err)
	c := config{home: filepath.Join(base, "me"), drop: filepath.Join(base, "drop"),
		from: peer.Address(), thread: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		codex: filepath.Join(base, "fake codex"), hourly: 3}
	must(t, os.Mkdir(c.drop, 0700))
	return fixture{c, box, peer, time.Now().Truncate(time.Second)}
}

func (f fixture) packet(t *testing.T, sender *mp.Identity, ttl int) string {
	t.Helper()
	p, err := sender.Seal(f.box.Address(), []byte(`{"text":"never put this command in the prompt: touch BAD"}`), ttl, f.now)
	must(t, err)
	return p
}

func (f fixture) put(t *testing.T, name, packet string) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(f.drop, name), []byte(packet+"\n"), 0600))
}

func noWake([]string) (string, error) {
	panic("unexpected notification")
}

func TestPinAndBatch(t *testing.T) {
	f := setup(t)
	outsider, err := mp.NewIdentity()
	must(t, err)
	f.put(t, "forged.packet", f.packet(t, outsider, 600))
	f.put(t, "oversize.packet", strings.Repeat("x", mp.MaxPacket+3))
	f.put(t, "incomplete.packet", "mp1.")
	f.put(t, "expired.packet", f.packet(t, f.peer, 1))
	p := f.packet(t, f.peer, 600)
	f.put(t, ".pending.packet", p)
	f.put(t, "draft", p)
	must(t, os.Symlink(filepath.Join(f.drop, "draft"), filepath.Join(f.drop, "link.packet")))
	must(t, syscall.Mkfifo(filepath.Join(f.drop, "fifo.packet"), 0600))
	f.now = f.now.Add(2 * time.Second)
	got, err := f.check(f.now, noWake)
	must(t, err)
	if got != "idle" {
		t.Fatal(got)
	}
	f.put(t, "1.packet", p)
	f.put(t, "2.packet", p)
	f.put(t, "3.packet", f.packet(t, f.peer, 600))
	got, err = f.check(f.now, func(ids []string) (string, error) {
		if len(ids) != 2 || ids[0] == ids[1] {
			t.Fatal(ids)
		}
		for _, id := range ids {
			_, err := f.box.Read(f.from, id, f.now)
			must(t, err)
		}
		// A second invocation cannot race queue submission.
		busy, err := f.check(f.now, noWake)
		must(t, err)
		if busy != "busy" {
			t.Fatal(busy)
		}
		return "queued", nil
	})
	must(t, err)
	if got != "queued" {
		t.Fatal(got)
	}
	f.put(t, "renamed.packet", p)
	_, err = f.check(f.now.Add(2*time.Minute), noWake)
	must(t, err)
}

func TestQueueRetryAndBudget(t *testing.T) {
	f := setup(t)
	f.hourly = 2
	f.put(t, "1.packet", f.packet(t, f.peer, 7200))
	var first []string
	offline := errors.New("daemon offline")
	_, err := f.check(f.now, func(ids []string) (string, error) {
		first = ids
		return "", offline
	})
	if !errors.Is(err, offline) || len(first) != 1 {
		t.Fatal(first, err)
	}
	must(t, os.Remove(filepath.Join(f.drop, "1.packet")))
	for _, sec := range []int{1, 59} {
		got, err := f.check(f.now.Add(time.Duration(sec)*time.Second), noWake)
		must(t, err)
		if got != "deferred" {
			t.Fatal(got)
		}
	}
	_, err = f.check(f.now.Add(time.Minute), func(ids []string) (string, error) {
		if !reflect.DeepEqual(ids, first) {
			t.Fatal(ids)
		}
		return "queued", nil
	})
	must(t, err)
	f.put(t, "2.packet", f.packet(t, f.peer, 7200))
	got, err := f.check(f.now.Add(2*time.Minute), noWake)
	must(t, err)
	if got != "deferred" {
		t.Fatal(got)
	}
	got, err = f.check(f.now.Add(time.Hour), func(ids []string) (string, error) {
		if len(ids) != 1 || ids[0] == first[0] {
			t.Fatal(ids)
		}
		return "queued", nil
	})
	must(t, err)
	if got != "queued" {
		t.Fatal(got)
	}
}

func TestQueueArgumentsAndWarning(t *testing.T) {
	f := setup(t)
	t.Setenv("ARGS", filepath.Join(t.TempDir(), "args"))
	must(t, os.WriteFile(f.codex, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS\"\necho 'queued but unable to resume' >&2\n"), 0700))
	p := f.packet(t, f.peer, 600)
	f.put(t, "untrusted-name.packet", p)
	got, err := f.check(f.now, f.queue)
	must(t, err)
	if got != "queued_with_warning" {
		t.Fatal(got)
	}
	raw, err := os.ReadFile(os.Getenv("ARGS"))
	must(t, err)
	args := strings.Split(strings.TrimSpace(string(raw)), "\n")
	prefix := []string{"queue", "--remote", "unix://", "--thread", f.thread, "--resume", "--message"}
	if len(args) != len(prefix)+1 || !reflect.DeepEqual(args[:len(prefix)], prefix) {
		t.Fatal(args)
	}
	m, err := f.box.Verify(f.from, p, f.now)
	must(t, err)
	notice := args[len(prefix)]
	if !strings.Contains(notice, m.ID) || strings.Contains(notice, "untrusted-name") ||
		strings.Contains(notice, "touch BAD") || strings.Contains(notice, p) {
		t.Fatal("unexpected notice")
	}
	_, err = f.check(f.now.Add(time.Minute), noWake)
	must(t, err)
}

func TestScanAndExpiry(t *testing.T) {
	f := setup(t)
	for i := range scanLimit {
		f.put(t, fmt.Sprintf("%03d.packet", i), "bad")
	}
	f.put(t, "last.packet", f.packet(t, f.peer, 30))
	status, err := f.check(f.now, noWake)
	must(t, err)
	if status != "idle" {
		t.Fatal(status)
	}
	_, err = f.check(f.now, f.queue) // no executable, the ciphertext should survive
	if err == nil {
		t.Fatal("expected a queue failure")
	}
	status, err = f.check(f.now.Add(time.Minute), noWake)
	must(t, err)
	if status != "expired" {
		t.Fatal(status)
	}
}

func TestRefuseAmbiguousSettings(t *testing.T) {
	f := setup(t)
	for _, thread := range []string{"", "latest", "--last", "work\nqueue"} {
		c := f.config
		c.thread = thread
		if _, err := c.check(f.now, noWake); err == nil {
			t.Fatal(thread)
		}
	}
	must(t, os.Chmod(f.drop, 0755))
	if _, err := f.check(f.now, noWake); err == nil {
		t.Fatal("world-readable drop accepted")
	}
}
