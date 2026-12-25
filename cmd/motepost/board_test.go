package main

import (
	"encoding/json/v2"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	mp "github.com/jonwiggins/motepost"
)

func TestBoardCLI(t *testing.T) {
	temp := t.TempDir()
	set := func(name string) { t.Setenv("MOTEPOST_HOME", filepath.Join(temp, name)) }
	set("bob")
	b := field(t, execute(t, "", "init"), "address")
	set("alice")
	a := field(t, execute(t, "", "init"), "address")
	group := execute(t, `["`+b+`"]`, "group", "create", "--name", "lab")
	id := field(t, group, "id")
	if execute(t, "", "group", "show", "--group", id) != group {
		t.Fatal("roster round trip")
	}
	packet := execute(t, `{"text":"first"}`, "board", "seal", "--group", id, "--channel", "runs")
	url, read, write, methods := mcpRelay(t)
	view := filepath.Join(filepath.Dir(read), "view.token")
	published := execute(t, `{"text":"second"}`, "board", "post", "--group", id, "--channel", "runs", "--url", url, "--token-file", write)
	second := field(t, published, "id")
	execute(t, "mpb.AAAA", "post", "--url", url, "--token-file", write)
	set("bob")
	execute(t, group, "group", "join", "--group", id, "--from", a)
	first := execute(t, packet, "board", "open", "--group", id)
	if !strings.Contains(first, `"added":true`) || !strings.Contains(first, a) {
		t.Fatal(first)
	}
	var opened struct {
		Post mp.Post `json:"post"`
	}
	if err := json.Unmarshal([]byte(first), &opened); err != nil {
		t.Fatal(err)
	}
	if got := execute(t, "", "board", "export", "--group", id, "--id", opened.Post.ID); got != packet {
		t.Fatal("forward changed")
	}
	if repeated := execute(t, packet, "board", "open", "--group", id); !strings.Contains(repeated, `"added":false`) {
		t.Fatal(repeated)
	}
	sync := []string{"board", "sync", "--group", id, "--url", url, "--token-file", view}
	methods()
	if got := execute(t, "", sync...); got != `{"added":1,"duplicates":0,"skipped":1}` {
		t.Fatal(got)
	}
	if got := methods(); !slices.Equal(got, []string{"GET", "GET", "GET"}) {
		t.Fatal(got)
	}
	if got := execute(t, "", sync...); got != `{"added":0,"duplicates":1,"skipped":1}` {
		t.Fatal(got)
	}
	if got := methods(); !slices.Equal(got, []string{"GET", "GET"}) {
		t.Fatal(got)
	}
	feed := execute(t, "", "board", "feed", "--group", id, "--search", "SECOND")
	if !strings.Contains(feed, second) || strings.Contains(feed, opened.Post.ID) {
		t.Fatal(feed)
	}
	sync[len(sync)-1] = read
	if _, err := run(sync, strings.NewReader("")); err == nil {
		t.Fatal("accepted deletion token")
	}
	if got := execute(t, "", "board", "demo"); !strings.Contains(got, `"ok":true`) {
		t.Fatal(got)
	}
}

func TestBoardMCP(t *testing.T) {
	peer, _ := mcpPeer(t)
	s, err := local(false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.CreateGroup("team", []string{peer.Address()})
	if err != nil {
		t.Fatal(err)
	}
	board, err := s.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	url, read, write, methods := mcpRelay(t)
	view := filepath.Join(filepath.Dir(read), "view.token")
	execute(t, `{"text":"hidden"}`, "board", "post", "--group", g.ID, "--channel", "other", "--url", url, "--token-file", write)
	serve := func(f map[string]string, r io.Reader, w io.Writer) error { return serveBoardMCP(board, f, r, w) }
	f := map[string]string{"channel": "runs", "url": url, "view-token": view}
	methods()
	r := mcpExchange(t, serve, f, "?", "sync {}", "feed {}", `feed {"channel":"other"}`, `post {"body":{"text":"oops"}}`, "ack {}")
	if !slices.Equal(r[0].names(), []string{"sync", "feed"}) || r[1].Result.Failed || r[2].Result.Content[0].Text != `{"posts":[]}` ||
		!r[3].Result.Failed || r[4].Error.Code != -32602 || r[5].Error.Code != -32602 {
		t.Fatal(r)
	}
	if got := methods(); !slices.Equal(got, []string{"GET", "GET"}) {
		t.Fatal(got)
	}
	f["write-token"] = write
	r = mcpExchange(t, serve, f, "?", `post {"body":{"text":"visible"}}`, `feed {"search":"visible"}`, `post {"body":{"text":"oops"},"channel":"other"}`)
	if !slices.Equal(r[0].names(), []string{"sync", "feed", "post"}) || !mp.ValidID(r[1].Result.Value.ID) ||
		!strings.Contains(r[2].Result.Content[0].Text, "visible") || !r[3].Result.Failed {
		t.Fatal(r)
	}
	if got := methods(); !slices.Equal(got, []string{"POST"}) {
		t.Fatal(got)
	}
}
