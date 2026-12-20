package main

import (
	"bytes"
	"encoding/json/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/discovery"
	"github.com/jonwiggins/motepost/internal/relay"
)

func TestPQCLI(t *testing.T) {
	tmp := t.TempDir()
	act := func(who, stdin string, args ...string) string {
		t.Helper()
		t.Setenv("MOTEPOST_HOME", filepath.Join(tmp, who))
		return execute(t, stdin, append([]string{"pq"}, args...)...)
	}
	t.Setenv("MOTEPOST_HOME", filepath.Join(tmp, "a"))
	if _, err := run([]string{"pq", "address"}, strings.NewReader("")); classify(err).Code != "not_initialized" {
		t.Fatal("pq address unexpectedly initialized an identity", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "a")); !os.IsNotExist(err) {
		t.Fatal("address created a home")
	}
	a := field(t, act("a", "", "init"), "address")
	if field(t, act("a", "", "address"), "address") != a {
		t.Fatal("address mismatch")
	}
	b := field(t, act("b", "", "init"), "address")
	if a == b || !mp.ValidPQAddress(b) {
		t.Fatal("unexpected identity")
	}
	card := act("b", "", "card", "--origin", "https://relay.example")
	if c := act("a", card, "check-card", "--from", b); field(t, c, "origin") != "https://relay.example" {
		t.Fatal(c)
	}
	offer := act("b", "", "offer", "--for", a)
	if inspect := act("a", offer, "inspect", "--from", b); field(t, inspect, "peer") != a {
		t.Fatal(inspect)
	}
	path := filepath.Join(tmp, "offer.json")
	if err := os.WriteFile(path, []byte(offer), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MOTEPOST_HOME", filepath.Join(tmp, "a"))
	if _, err := run([]string{"pq", "seal", "--to", b, "--offer", path, "--format", "wrong"}, strings.NewReader(`{"text":"one"}`)); classify(err).Code != "usage" {
		t.Fatal("incorrect format accepted", err)
	}
	sealed := act("a", `{"text":"one"}`, "seal", "--to", b, "--offer", path, "--format", "json")
	p := field(t, sealed, "packet")
	received := act("b", p, "open", "--from", a)
	if field(t, sealed, "message_id") != field(t, received, "id") {
		t.Fatal("message ID mismatch")
	}
	if field(t, received, "offer_id") != field(t, offer, "id") {
		t.Fatal("offer mismatch")
	}
	if _, err := run([]string{"pq", "open", "--from", a}, strings.NewReader(p)); classify(err).Code != "spent" {
		t.Fatal("replay", err)
	}
	offer = act("b", "", "offer", "--for", a)
	act("b", "", "forget", "--id", field(t, offer, "id"))
	act("b", "", "prune")
	if !strings.Contains(act("b", "", "demo"), `"ok":true`) {
		t.Fatal("demo")
	}

	// Verify discovery, CLI and release metadata cannot silently diverge.
	var meta struct {
		Tag string `json:"tag"`
	}
	if json.Unmarshal([]byte(discovery.Manifest), &meta) != nil || meta.Tag != "v"+version {
		t.Fatal("stale discovery tag")
	}
	if !strings.Contains(act("a", "", "describe"), mp.PQSuite) {
		t.Fatal("missing suite")
	}
}

func TestPQRelayCommands(t *testing.T) {
	root := t.TempDir()
	box := filepath.Join(root, "boxes", "b")
	execute(t, "", "mailbox", "--dir", box)
	h, err := relay.NewServer(filepath.Dir(box))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	alice, bob := filepath.Join(root, "a"), filepath.Join(root, "b")
	t.Setenv("MOTEPOST_HOME", alice)
	a := field(t, execute(t, "", "pq", "init"), "address")
	t.Setenv("MOTEPOST_HOME", bob)
	b := field(t, execute(t, "", "pq", "init"), "address")
	p := filepath.Join(root, "offer")
	if err := os.WriteFile(p, []byte(execute(t, "", "pq", "offer", "--for", a)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MOTEPOST_HOME", alice)
	send := []string{"pq", "send", "--to", b, "--offer", p, "--url", srv.URL, "--token-file", filepath.Join(box, "write.token")}
	const body = `{"text":"direct"}`
	sent := execute(t, body, send...)
	rid := field(t, sent, "id")
	if _, err := run(send, bytes.NewBufferString(body)); classify(err).Code != "spent" {
		t.Fatal("reuse", err)
	}
	t.Setenv("MOTEPOST_HOME", bob)
	result := execute(t, "", "pq", "receive", "--from", a, "--id", rid, "--url", srv.URL, "--token-file", filepath.Join(box, "view.token"))
	if field(t, sent, "message_id") != field(t, result, "id") || field(t, result, "relay_id") != rid || !strings.Contains(result, body) {
		t.Fatal("missing body or relay ID")
	}
}
