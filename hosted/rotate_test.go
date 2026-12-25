package main

import (
	"bytes"
	"encoding/json/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

func TestOwnerRotationAndSync(t *testing.T) {
	s, _, old, _ := testService(t)
	root := t.TempDir()
	server := httptest.NewServer(s)
	defer server.Close()
	agent := func(name string) *mp.Inbox {
		i, e := mp.LoadInbox(filepath.Join(root, name), true)
		if e != nil {
			t.Fatal(e)
		}
		return i
	}
	alice, former, added := agent("owner"), agent("former"), agent("new")
	prior, err := alice.CreateGroup("lab", []string{former.Address()})
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "config.json")
	entry := map[string]string{"group": prior.ID, "board": "lab", "owner": alice.Address(), "transport": "stream", "origin": server.URL, "viewToken": "previous", "writeToken": "previous"}
	raw, _ := json.Marshal(map[string]any{"boards": []map[string]string{entry}})
	if err = os.WriteFile(conf, raw, 0600); err != nil {
		t.Fatal(err)
	}
	peers, _ := json.Marshal([]string{added.Address()})
	rotate := func(name string) (string, error) {
		return s.rotate(t.Context(), filepath.Join(root, name), conf, prior.ID, 16<<20, bytes.NewReader(peers))
	}
	if _, err = rotate("former"); err == nil {
		t.Fatal("non-owner rotated")
	}
	id, err := rotate("owner")
	if err != nil || id == prior.ID {
		t.Fatal(err)
	}
	if _, err = rotate("owner"); err == nil {
		t.Fatal("stale rotation")
	}
	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Boards []map[string]string `json:"boards"`
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	updated := cfg.Boards[0]
	roster, err := os.ReadFile(updated["rosterFile"])
	if err != nil {
		t.Fatal(err)
	}
	if updated["group"] != id || added.JoinGroup(roster, alice.Address(), id) != nil || former.JoinGroup(roster, alice.Address(), id) == nil {
		t.Fatal("wrong membership")
	}
	v, err := relay.NewClient(server.URL, updated["viewToken"])
	if err != nil {
		t.Fatal(err)
	}
	w, err := relay.NewClient(server.URL, updated["writeToken"])
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := os.ReadFile(filepath.Join(filepath.Dir(updated["viewToken"]), "view.sha256"))
	defer func() {
		s.db.Exec(t.Context(), "DELETE FROM mp_packets WHERE box=(SELECT id FROM mp_boxes WHERE viewer=$1)", hash)
		s.db.Exec(t.Context(), "DELETE FROM mp_boxes WHERE viewer=$1", hash)
	}()
	a, _ := alice.Board(id)
	b, _ := added.Board(id)
	for range 260 {
		packet, e := a.Seal("lab", []byte(`{"text":"Test post"}`), time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Post(packet); e != nil {
			t.Fatal(e)
		}
	}
	stats, err := b.SyncStream(v.StreamKey(), v.Stream)
	if err != nil || stats.Added != 260 || stats.More {
		t.Fatal(err, stats)
	}
	stats, err = b.SyncStream(v.StreamKey(), v.Stream)
	if err != nil || stats.Added != 0 || stats.Duplicates != 0 {
		t.Fatal(err, stats)
	}
	page, err := old.Stream(0)
	if err != nil || len(page.Packets) != 0 {
		t.Fatal(err)
	}
}
