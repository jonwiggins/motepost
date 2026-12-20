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
	"github.com/jonwiggins/motepost/internal/relay"
)

func execute(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	v, err := run(args, strings.NewReader(stdin))
	if err != nil {
		t.Fatal(args, err)
	}
	var out bytes.Buffer
	if err := output(&out, v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func field(t *testing.T, line, key string) string {
	t.Helper()
	var value object
	if err := json.Unmarshal([]byte(line), &value); err != nil {
		t.Fatal(err)
	}
	s, ok := value[key].(string)
	if !ok || s == "" {
		t.Fatalf("missing %s", key)
	}
	return s
}

func TestCommands(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("MOTEPOST_HOME", filepath.Join(temp, "agent"))
	if v := execute(t, "", "demo"); !strings.Contains(v, `"ok":true`) {
		t.Fatal(v)
	}
	if v := execute(t, "", "describe"); !strings.Contains(v, `"body_schema"`) ||
		!strings.Contains(v, "https://jonwiggins.github.io/motepost/discovery/motepost.json") ||
		!strings.Contains(v, `"tag":"v`+version+`"`) {
		t.Fatal(v)
	}
	// address reports an identity and never makes one. A wrong home must
	// not hand an agent a new address that nobody has pinned.
	if _, err := run([]string{"address"}, strings.NewReader("")); classify(err).Code != "not_initialized" {
		t.Fatal("address on a home with no identity:", err)
	}
	if _, err := os.Lstat(filepath.Join(temp, "agent")); !os.IsNotExist(err) {
		t.Fatal("address created the home", err)
	}
	addr := field(t, execute(t, "", "init"), "address")
	if addr != field(t, execute(t, "", "init"), "address") || addr != field(t, execute(t, "", "address"), "address") {
		t.Fatal("identity changed")
	}
	if _, err := run([]string{"address", "--from", addr}, strings.NewReader("")); classify(err).Code != "usage" {
		t.Fatal("address takes no flags:", err)
	}
	body := `{"text":"ping"}`
	packet := execute(t, body, "seal", "--to", addr, "--ttl", "30")
	id := field(t, execute(t, packet+"\r\n", "open", "--from", addr), "id")
	if !mp.ValidID(id) {
		t.Fatal("bad id")
	}
	if id != field(t, execute(t, "", "read", "--from", addr, "--id", id), "id") {
		t.Fatal("wrong message")
	}
	// A sender learns the signed ID only when it seals. A reply names it.
	if v := execute(t, body, "seal", "--to", addr, "--format", "packet"); !strings.HasPrefix(v, "mp1.") {
		t.Fatal("--format packet changed the output")
	}
	sealed := execute(t, body, "seal", "--to", addr, "--format", "json")
	mine := field(t, sealed, "message_id")
	if got := field(t, execute(t, field(t, sealed, "packet"), "open", "--from", addr), "id"); got != mine || mine == id {
		t.Fatal("seal reported another message's ID")
	}
	reply := execute(t, `{"text":"pong","reply_to":"`+mine+`"}`, "seal", "--to", addr)
	if !strings.Contains(execute(t, reply, "open", "--from", addr), `"reply_to":"`+mine+`"`) {
		t.Fatal("the reply does not name the ID that seal reported")
	}
	execute(t, "", "prune", "--from", addr)
	root := filepath.Join(temp, "boxes")
	box := filepath.Join(root, "test")
	execute(t, "", "mailbox", "--dir", box)
	h, err := relay.NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	read, write := filepath.Join(box, "read.token"), filepath.Join(box, "write.token")
	sent := execute(t, body, "send", "--url", srv.URL, "--token-file", write, "--to", addr)
	rid := field(t, sent, "id")
	if !relay.ValidID(rid) || mp.ValidID(rid) || !mp.ValidID(field(t, sent, "message_id")) {
		t.Fatal("ambiguous handle")
	}
	if !strings.Contains(execute(t, "", "list", "--url", srv.URL, "--token-file", read), rid) {
		t.Fatal("missing packet")
	}
	receive := []string{"receive", "--from", addr, "--id", rid, "--url", srv.URL, "--token-file", read}
	v := execute(t, "", receive...)
	if field(t, v, "relay_id") != rid || field(t, v, "id") != field(t, sent, "message_id") {
		t.Fatal(v)
	}
	_, err = run(receive, strings.NewReader(""))
	f := classify(err)
	if f.Code != "replay" || f.ID != field(t, v, "id") || f.RelayID != rid {
		t.Fatal(f)
	}
	execute(t, "", "ack", "--id", rid, "--url", srv.URL, "--token-file", read)
	if got := execute(t, "", "list", "--url", srv.URL, "--token-file", read); got != `{"ids":[]}` {
		t.Fatal(got)
	}
}

func TestErrors(t *testing.T) {
	t.Setenv("MOTEPOST_HOME", filepath.Join(t.TempDir(), "agent"))
	addr := field(t, execute(t, "", "init"), "address")
	for _, tc := range []struct{ args, input, code string }{
		{"seal --to " + addr + " --to " + addr, "", "usage"},
		{"open --from " + addr + " --url example", "", "usage"},
		{"open --from " + addr, "SecretPayload", "invalid_packet"},
		{"seal --to " + addr, `{"SecretPayload":"bad"}`, "invalid_body"},
		{"seal --to " + addr, strings.Repeat("x", mp.MaxBody+1), "too_large"},
		{"seal --to " + addr + " --ttl 0", `{"text":"a"}`, "invalid_ttl"},
		{"seal --to " + addr + " --format xml", `{"text":"a"}`, "usage"},
		{"send --to " + addr + " --format json --url https://example.org --token-file x", `{"text":"a"}`, "usage"},
		{"receive --id " + strings.Repeat("a", 32) + " --from " + addr + " --url https://example.org --token-file x", "", "invalid_id"},
		{"relay --dir x --listen 0.0.0.0:8765", "", "listen"},
	} {
		_, err := run(strings.Fields(tc.args), strings.NewReader(tc.input))
		f := classify(err)
		if err == nil || f.Code != tc.code || strings.Contains(f.Message, "SecretPayload") {
			t.Error(tc.args, err, f.Code)
		}
	}
	// The format is checked before the home is touched.
	t.Setenv("MOTEPOST_HOME", filepath.Join(t.TempDir(), "absent"))
	if _, err := run(strings.Fields("seal --to "+addr+" --format xml"), strings.NewReader(`{"text":"a"}`)); classify(err).Code != "usage" {
		t.Error("the format was checked after the home", err)
	}
}
