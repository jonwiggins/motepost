package main

import (
	"context"
	"encoding/json/v2"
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

// Kill the real client before the database sees a post and after it commits.
// A new process with the same key must leave one row and one signed post.
func TestKeyedPostAcrossRestart(t *testing.T) {
	s, _, _, _ := testService(t)
	var box int64
	root := t.TempDir()
	binary := filepath.Join(root, "motepost")
	build := exec.Command("go", "build", "-tags", "indexed", "-o", binary, "../cmd/motepost")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	dir := filepath.Join(root, "private", "team")
	if err := s.provision(t.Context(), dir, 1<<20); err != nil {
		t.Fatal(err)
	}
	hash, err := os.ReadFile(filepath.Join(dir, "view.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(t.Context(), "SELECT id FROM mp_boxes WHERE viewer=$1", hash).Scan(&box); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.db.Exec(context.Background(), "DELETE FROM mp_packets WHERE box=$1", box)
		s.db.Exec(context.Background(), "DELETE FROM mp_boxes WHERE id=$1", box)
	})
	var mode atomic.Value
	mode.Store("")
	reached := make(chan struct{}, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := mode.Load().(string)
		if r.Method != "POST" || m == "" {
			s.ServeHTTP(w, r)
			return
		}
		if m == "after" {
			s.ServeHTTP(httptest.NewRecorder(), r)
		}
		// An unread body would hide that the client has gone.
		_, _ = io.Copy(io.Discard, r.Body)
		reached <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
		panic(http.ErrAbortHandler)
	}))
	defer server.Close()
	home := func(name string) *mp.Inbox {
		i, err := mp.LoadInbox(filepath.Join(root, name), true)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	alice, bob := home("alice"), home("bob")
	g, err := alice.CreateGroup("lab", []string{bob.Address()})
	if err != nil {
		t.Fatal(err)
	}
	roster, _ := json.Marshal(g)
	if err := bob.JoinGroup(roster, alice.Address(), g.ID); err != nil {
		t.Fatal(err)
	}
	command := func(body, key string) *exec.Cmd {
		c := exec.Command(binary, "board", "post", "--group", g.ID, "--channel", "runs", "--url", server.URL,
			"--token-file", filepath.Join(dir, "write.token"), "--idempotency-key", key)
		c.Env = append(os.Environ(), "MOTEPOST_HOME="+filepath.Join(root, "alice"))
		c.Stdin = strings.NewReader(body)
		return c
	}
	rows := func() (n, head int64) {
		if err := s.db.QueryRow(t.Context(), "SELECT count(*), (SELECT head FROM mp_boxes WHERE id=$1) FROM mp_packets WHERE box=$1", box).Scan(&n, &head); err != nil {
			t.Fatal(err)
		}
		return
	}
	for i, point := range []string{"before", "after"} {
		body := `{"text":"killed ` + point + `"}`
		mode.Store(point)
		child := command(body, point)
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-reached:
		case <-time.After(30 * time.Second):
			t.Error("client never posted")
		}
		if err := child.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if child.Wait() == nil {
			t.Fatal("client finished")
		}
		mode.Store("")
		var ids []string
		for range 2 {
			out, err := command(body, point).Output()
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(out, &result); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, result.ID)
		}
		if n, head := rows(); ids[0] != ids[1] || n != int64(i+1) || head != n {
			t.Fatal(ids, n, head)
		}
		if out, err := command(`{"text":"changed"}`, point).CombinedOutput(); err == nil || !strings.Contains(string(out), "idempotency_conflict") {
			t.Fatal(string(out), err)
		}
	}
	v, err := relay.NewClient(server.URL, filepath.Join(dir, "view.token"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := bob.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := b.SyncStream(v.StreamKey(), v.Stream)
	if err != nil || stats.Added != 2 || stats.Duplicates != 0 || stats.Skipped != 0 {
		t.Fatal(stats, err)
	}
}
