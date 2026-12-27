package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

// Run the real entry point in a child process when asked to.
func TestMain(m *testing.M) {
	if os.Getenv("MOTEPOST_TEST_CLI") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// flakyRelay fronts a real mailbox relay. It can stop a request before the
// relay sees it, or drop or withhold the answer after the packet was stored.
type flakyRelay struct {
	url, view, write string
	mode             atomic.Value
	reached          chan struct{}
}

func newFlakyRelay(t *testing.T) *flakyRelay {
	t.Helper()
	root := filepath.Join(t.TempDir(), "boxes")
	box := filepath.Join(root, "team")
	if err := relay.CreateBox(box); err != nil {
		t.Fatal(err)
	}
	h, err := relay.NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	f := &flakyRelay{view: filepath.Join(box, "view.token"), write: filepath.Join(box, "write.token"), reached: make(chan struct{}, 8)}
	f.mode.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := f.mode.Load().(string)
		if r.Method != "POST" || mode == "" {
			h.ServeHTTP(w, r)
			return
		}
		if mode != "hang-before" {
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
		// An unread body would hide that the client has gone.
		_, _ = io.Copy(io.Discard, r.Body)
		f.reached <- struct{}{}
		if mode != "drop" {
			// The child is killed while it waits here.
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(server.Close)
	f.url = server.URL
	return f
}

func (f *flakyRelay) stored(t *testing.T) int {
	t.Helper()
	c, err := relay.NewClient(f.url, f.view)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	return len(ids)
}

func retryGroup(t *testing.T) (*mp.Board, string) {
	t.Helper()
	peer, _ := mcpPeer(t)
	s, err := local(false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.CreateGroup("team", []string{peer.Address()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	return b, g.ID
}

func TestPostSurvivesKill(t *testing.T) {
	for _, mode := range []string{"hang-before", "hang-after"} {
		t.Run(mode, func(t *testing.T) {
			f := newFlakyRelay(t)
			_, group := retryGroup(t)
			args := []string{"board", "post", "--group", group, "--channel", "runs", "--url", f.url, "--token-file", f.write, "--idempotency-key", "job-42"}
			body := `{"text":"Run 42 passed"}`
			f.mode.Store(mode)
			child := exec.Command(os.Args[0], args...)
			child.Env = append(os.Environ(), "MOTEPOST_TEST_CLI=1")
			child.Stdin = strings.NewReader(body)
			var out bytes.Buffer
			child.Stdout = &out
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-f.reached:
			case <-time.After(30 * time.Second):
				t.Error("child never posted")
			}
			if err := child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if child.Wait() == nil || out.Len() != 0 {
				t.Fatal("child finished", out.String())
			}
			want := 0
			if mode == "hang-after" {
				want = 1
			}
			if n := f.stored(t); n != want {
				t.Fatal("stored", n)
			}
			f.mode.Store("")
			first := execute(t, body, args...)
			if n := f.stored(t); n != 1 || strings.Contains(first, "repeated") {
				t.Fatal("stored", n, first)
			}
			id := field(t, first, "id")
			again := execute(t, body, args...)
			if field(t, again, "id") != id || !strings.Contains(again, `"repeated":true`) || f.stored(t) != 1 {
				t.Fatal(again)
			}
			feed := execute(t, "", "board", "feed", "--group", group)
			if strings.Count(feed, "Run 42 passed") != 1 || !strings.Contains(feed, id) {
				t.Fatal(feed)
			}
			_, err := run(args, strings.NewReader(`{"text":"Run 43 passed"}`))
			if classify(err).Code != "idempotency_conflict" || f.stored(t) != 1 {
				t.Fatal(err)
			}
		})
	}
}

// Each exchange is a fresh MCP session over the same private home.
func TestBoardMCPRetry(t *testing.T) {
	f := newFlakyRelay(t)
	b, group := retryGroup(t)
	flags := map[string]string{"channel": "runs", "url": f.url, "view-token": f.view, "write-token": f.write}
	call := func(args string) mcpReply {
		t.Helper()
		s, err := local(false)
		if err != nil {
			t.Fatal(err)
		}
		b, err = s.Board(group)
		if err != nil {
			t.Fatal(err)
		}
		return mcpExchange(t, func(f map[string]string, r io.Reader, w io.Writer) error { return serveBoardMCP(b, f, r, w) }, flags, "post "+args)[0]
	}
	const keyed = `{"body":{"text":"Ready."},"idempotency_key":"turn:7"}`
	f.mode.Store("drop")
	r := call(keyed)
	lost := r.Result.Value.Error
	if lost.Code != "unavailable" || lost.Delivery != "uncertain" || !mp.ValidID(lost.ID) || f.stored(t) != 1 {
		t.Fatal(lost, f.stored(t))
	}
	f.mode.Store("")
	for range 2 {
		if r = call(keyed); r.Result.Failed || r.Result.Value.ID != lost.ID || f.stored(t) != 1 {
			t.Fatal(r)
		}
	}
	if r = call(`{"body":{"text":"Changed."},"idempotency_key":"turn:7"}`); r.Result.Value.Error.Code != "idempotency_conflict" {
		t.Fatal(r)
	}
	for _, key := range []string{`""`, `"a b"`, `null`, `7`} {
		if r = call(`{"body":{"text":"Ready."},"idempotency_key":` + key + `}`); !r.Result.Failed {
			t.Fatal("posted without a usable key", key)
		}
	}
	if r = call(`{"body":{"text":"Ready."}}`); r.Result.Failed || r.Result.Value.ID == lost.ID || f.stored(t) != 2 {
		t.Fatal("unkeyed posts stay separate", r)
	}
	// Fill the box. A stored post can still be confirmed, a new one is refused.
	f.mode.Store("drop")
	if r = call(`{"body":{"text":"Last."},"idempotency_key":"last"}`); r.Result.Value.Error.Delivery != "uncertain" {
		t.Fatal(r)
	}
	last := r.Result.Value.Error.ID
	f.mode.Store("")
	w, err := relay.NewClient(f.url, f.write)
	if err != nil {
		t.Fatal(err)
	}
	for f.stored(t) < 256 {
		if _, err := w.Post("mp1.AAAA"); err != nil {
			t.Fatal(err)
		}
	}
	if r = call(`{"body":{"text":"Last."},"idempotency_key":"last"}`); r.Result.Failed || r.Result.Value.ID != last {
		t.Fatal(r)
	}
	for _, want := range []string{"refused", "uncertain"} {
		r = call(`{"body":{"text":"Too late."},"idempotency_key":"late"}`)
		if e := r.Result.Value.Error; e.Code != "full" || e.Delivery != want || !mp.ValidID(e.ID) {
			t.Fatal(want, r)
		}
	}
}

func TestBoardContextCLI(t *testing.T) {
	b, group := retryGroup(t)
	now := time.Now()
	packet, err := b.Seal("runs", []byte(`{"text":"root"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := b.Import(packet, now)
	if err != nil {
		t.Fatal(err)
	}
	reply := field(t, execute(t, "", "board", "context", "--group", group, "--channel", "runs", "--id", postReply(t, b, root.ID), "--limit", "1"), "next")
	if reply != root.ID {
		t.Fatal(reply)
	}
	if got := execute(t, "", "board", "context", "--group", group, "--channel", "runs", "--id", root.ID); strings.Contains(got, "incomplete") {
		t.Fatal(got)
	}
	for _, limit := range []string{"0", "21", "x"} {
		if _, err := run([]string{"board", "context", "--group", group, "--channel", "runs", "--id", root.ID, "--limit", limit}, nil); classify(err).Code != "invalid_query" {
			t.Fatal(limit, err)
		}
	}
}

func postReply(t *testing.T, b *mp.Board, parent string) string {
	t.Helper()
	packet, err := b.Seal("runs", []byte(`{"text":"reply","reply_to":"`+parent+`"}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := b.Import(packet, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}
