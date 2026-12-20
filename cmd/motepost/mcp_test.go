package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

const handshake = `{"jsonrpc":"2.0","id":"start","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
`

type mcpReply struct {
	ID    jsontext.Value `json:"id"`
	Error struct {
		Code int `json:"code"`
	} `json:"error"`
	Result struct {
		Version string    `json:"protocolVersion"`
		Tools   []mcpTool `json:"tools"`
		Failed  bool      `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Value struct {
			Packet  string         `json:"packet"`
			Sealed  string         `json:"message_id"`
			ID      string         `json:"id"`
			IDs     []string       `json:"ids"`
			RelayID string         `json:"relay_id"`
			Acked   string         `json:"acked"`
			Error   fault          `json:"error"`
			Body    jsontext.Value `json:"body"`
		} `json:"structuredContent"`
	} `json:"result"`
}

func mcpPeer(t *testing.T) (*mp.Identity, string) {
	t.Helper()
	t.Setenv("MOTEPOST_HOME", filepath.Join(t.TempDir(), "home"))
	local, err := local(true)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := mp.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return peer, local.Address()
}

func mcpRun(t *testing.T, f map[string]string, calls ...string) []mcpReply {
	t.Helper()
	return mcpExchange(t, serveMCP, f, calls...)
}

type mcpHandler func(map[string]string, io.Reader, io.Writer) error

// Each entry is a tool name followed by a JSON arguments object, or "?"
// for discovery. Every call starts a fresh session over the same local store.
func mcpExchange(t *testing.T, serve mcpHandler, f map[string]string, calls ...string) []mcpReply {
	t.Helper()
	var in, out bytes.Buffer
	in.WriteString(handshake)
	for i, call := range calls {
		if call == "?" {
			fmt.Fprintf(&in, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/list\"}\n", i)
			continue
		}
		name, args, _ := strings.Cut(call, " ")
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`+"\n", i, name, args)
	}
	if err := serve(f, &in, &out); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'})
	if len(lines) != len(calls)+1 {
		t.Fatalf("unexpected responses %s", out.String())
	}
	results := make([]mcpReply, 0, len(calls))
	for i, line := range lines {
		var r mcpReply
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if string(r.ID) != `"start"` || r.Result.Version != mcpVersion {
				t.Fatalf("handshake failed %s", line)
			}
			continue
		}
		if len(r.Result.Content) > 0 {
			var decoded struct {
				Result struct {
					Raw jsontext.Value `json:"structuredContent"`
				} `json:"result"`
			}
			if json.Unmarshal(line, &decoded) != nil || string(decoded.Result.Raw) != r.Result.Content[0].Text || r.Result.Failed != (r.Result.Value.Error.Code != "") {
				t.Fatalf("inconsistent tool result %s", line)
			}
		}
		results = append(results, r)
	}
	return results
}

// Record the actual requests reaching a real loopback relay. Reading the log
// clears it so the test's mailbox setup never counts as a tool invocation.
func mcpRelay(t *testing.T) (url, read, write string, methods func() []string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "boxes")
	box := filepath.Join(root, "in")
	if err := relay.CreateBox(box); err != nil {
		t.Fatal(err)
	}
	h, err := relay.NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var log []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		log = append(log, r.Method)
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL, filepath.Join(box, "read.token"), filepath.Join(box, "write.token"), func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := log
		log = nil
		return got
	}
}

func (r mcpReply) names() []string {
	var names []string
	for _, tool := range r.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestMCPOffline(t *testing.T) {
	peer, addr := mcpPeer(t)
	f := map[string]string{"peer": peer.Address()}
	const body = `{"text":"untrusted\ntext"}`
	packet, err := peer.Seal(addr, []byte(body), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	open := fmt.Sprintf(`open {"packet":%q}`, packet)
	got := mcpRun(t, f, "?", `seal {"body":{"text":"hello"}}`, open, open,
		`seal {"body":{"text":"x"},"to":"override"}`, `send {"body":{"text":"x"}}`,
		`open {"packet":"broken"}`, `read {"id":"../secret"}`, `seal {"body":{"url":"unapproved"}}`)
	if !slices.Equal(got[0].names(), []string{"seal", "open", "read"}) {
		t.Fatal(got[0].names())
	}
	// seal reports the signed ID, which only the recipient could read otherwise.
	if m, err := peer.Verify(addr, got[1].Result.Value.Packet, time.Now()); err != nil || m.ID != got[1].Result.Value.Sealed {
		t.Fatal("seal reported the wrong message ID", err)
	}
	id := got[2].Result.Value.ID
	if string(got[2].Result.Value.Body) != body || !mp.ValidID(id) || got[3].Result.Value.Error.ID != id ||
		got[3].Result.Value.Error.Code != "replay" || got[4].Result.Value.Error.Code != "arguments" ||
		got[5].Error.Code != -32602 || got[6].Result.Value.Error.Code != "invalid_packet" ||
		!got[7].Result.Failed || !got[8].Result.Failed {
		t.Fatalf("offline results %+v", got)
	}
	if recovered := mcpRun(t, f, fmt.Sprintf(`read {"id":%q}`, id))[0]; string(recovered.Result.Value.Body) != body {
		t.Fatal("failed recovery")
	}
}

func TestMCPRoutes(t *testing.T) {
	peer, addr := mcpPeer(t)
	url, read, write, _ := mcpRelay(t)
	reader := map[string]string{"peer": peer.Address(), "in-url": url, "read-token": read}
	writer := map[string]string{"peer": peer.Address(), "out-url": url, "write-token": write}
	for _, f := range []map[string]string{
		{"peer": "wrong"}, {"peer": peer.Address(), "in-url": url}, {"peer": peer.Address(), "write-token": write},
		{"peer": peer.Address(), "in-url": url, "read-token": write},
	} {
		if err := serveMCP(f, strings.NewReader(""), io.Discard); err == nil {
			t.Fatal("unsafe startup")
		}
	}
	sent := mcpRun(t, writer, "?", `send {"body":{"text":"probe"},"url":"http://bad"}`,
		`send {"body":{"text":"hello"}}`, `read {}`, `list {}`)
	wrong := sent[2].Result.Value.ID
	if !slices.Equal(sent[0].names(), []string{"send"}) || !sent[1].Result.Failed || !relay.ValidID(wrong) ||
		!mp.ValidID(sent[2].Result.Value.Sealed) ||
		sent[3].Error.Code != -32602 || sent[4].Error.Code != -32602 {
		t.Fatal("write scope")
	}
	c, err := relay.NewClient(url, write)
	if err != nil {
		t.Fatal(err)
	}
	// The message_id a sender is told is the one inside the signed message.
	mailbox, err := relay.NewClient(url, read)
	if err != nil {
		t.Fatal(err)
	}
	if queued, err := mailbox.Fetch(wrong); err != nil {
		t.Fatal(err)
	} else if m, err := peer.Verify(addr, queued, time.Now()); err != nil || m.ID != sent[2].Result.Value.Sealed {
		t.Fatal("send reported another message's ID", err)
	}
	packet, err := peer.Seal(addr, []byte(`{"text":"incoming"}`), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Post(packet)
	if err != nil {
		t.Fatal(err)
	}
	arg := func(name, id string) string { return fmt.Sprintf(`%s {"id":%q}`, name, id) }
	got := mcpRun(t, reader, "?", `seal {}`, `send {}`, arg("receive", wrong), arg("ack", wrong), arg("ack", id),
		arg("receive", id), "list {}", arg("read", id))
	if !slices.Equal(got[0].names(), []string{"list", "receive", "ack", "read"}) ||
		got[1].Error.Code != -32602 || got[2].Error.Code != -32602 || !got[3].Result.Failed || !got[4].Result.Failed ||
		!got[5].Result.Failed || got[6].Result.Value.RelayID != id || len(got[7].Result.Value.IDs) != 2 ||
		!got[8].Result.Failed {
		t.Fatal("read scope or implicit acknowledgement")
	}
	retry := mcpRun(t, reader, arg("ack", id), arg("receive", id), arg("ack", id), "list {}")
	fault := retry[1].Result.Value.Error
	if !retry[0].Result.Failed || fault.Code != "replay" || fault.ID != got[6].Result.Value.ID || fault.RelayID != id ||
		retry[2].Result.Value.Acked != id || !slices.Equal(retry[3].Result.Value.IDs, []string{wrong}) {
		t.Fatal("ack recovery")
	}
}

func TestMCPFraming(t *testing.T) {
	peer, _ := mcpPeer(t)
	f := map[string]string{"peer": peer.Address()}
	const input = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}
` + handshake + `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"seal","arguments":{"body":{"text":"hidden"}}}}
{"jsonrpc":"2.0","id":null,"method":"ping"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seal","arguments":{"body":{"text":"hidden","text":"hidden"}}}}
bad
{"jsonrpc":"2.0","id":3,"method":"ping"}
`
	var out bytes.Buffer
	if err := serveMCP(f, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(out.Bytes(), []byte{'\n'}) != 6 || strings.Contains(out.String(), "hidden") ||
		!strings.Contains(out.String(), "-32002") || !strings.Contains(out.String(), "-32600") ||
		strings.Count(out.String(), "-32700") != 2 || !strings.Contains(out.String(), `"result":{}`) {
		t.Fatal(out.String())
	}
	if err := serveMCP(f, strings.NewReader(strings.Repeat("x", mcpLine+2)), io.Discard); err == nil {
		t.Fatal("oversized line")
	}
}

func TestMCPGetOnly(t *testing.T) {
	peer, addr := mcpPeer(t)
	packet, err := peer.Seal(addr, []byte(`{"text":"restricted"}`), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	checkMCPGetOnly(t, serveMCP, peer.Address(), packet, true)
}

func checkMCPGetOnly(t *testing.T, serve mcpHandler, peer, packet string, canRead bool) {
	t.Helper()
	url, read, write, methods := mcpRelay(t)
	c, err := relay.NewClient(url, write)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Post(packet)
	if err != nil {
		t.Fatal(err)
	}
	methods()
	for _, f := range []map[string]string{
		{"peer": peer, "access": "get"},
		{"peer": peer, "access": "get", "in-url": url},
		{"peer": peer, "access": "get", "read-token": read},
		{"peer": peer, "access": "get", "in-url": url, "read-token": write},
		{"peer": peer, "access": "get", "in-url": url, "read-token": read, "out-url": url, "write-token": write},
		{"peer": peer, "access": "GET", "in-url": url, "read-token": read},
	} {
		if serve(f, strings.NewReader(""), io.Discard) == nil {
			t.Fatal("accepted invalid GET configuration")
		}
	}
	f := map[string]string{"peer": peer, "access": "get", "in-url": url, "read-token": read}
	args := fmt.Sprintf(` {"id":%q}`, id)
	got := mcpExchange(t, serve, f, "?", "list {}", "receive"+args, `list {"method":"POST"}`,
		"ack"+args, `send {"body":{"text":"hidden"}}`, `seal {"body":{"text":"hidden"}}`,
		fmt.Sprintf(`open {"packet":%q}`, packet), "offer {}", "fetch"+args)
	names := []string{"list", "receive"}
	if canRead {
		names = append(names, "read")
	}
	if !slices.Equal(got[0].names(), names) || !slices.Equal(got[1].Result.Value.IDs, []string{id}) ||
		got[2].Result.Value.RelayID != id || !got[3].Result.Failed {
		t.Fatalf("unexpected GET results: %v", got[0].names())
	}
	for _, denied := range got[4:] {
		if denied.Error.Code != -32602 {
			t.Fatal("GET-only session allowed an unavailable tool")
		}
	}
	readID := fmt.Sprintf(`read {"id":%q}`, got[2].Result.Value.ID)
	recovered := mcpExchange(t, serve, f, readID)[0]
	if canRead && !bytes.Equal(recovered.Result.Value.Body, got[2].Result.Value.Body) ||
		!canRead && recovered.Error.Code != -32602 {
		t.Fatal("unexpected read access")
	}
	if seen := methods(); !slices.Equal(seen, []string{"GET", "GET"}) {
		t.Fatalf("unexpected requests %v", seen)
	}
	// A viewer lacks the delete capability, even with no --access flag.
	f["read-token"] = filepath.Join(filepath.Dir(read), "view.token")
	for _, mode := range []string{"get", ""} {
		f["access"] = mode
		view := mcpExchange(t, serve, f, "?", "list {}", "ack"+args)
		if !slices.Equal(view[0].names(), names) || !slices.Equal(view[1].Result.Value.IDs, []string{id}) || view[2].Error.Code != -32602 {
			t.Fatal("view token must never grant ack")
		}
	}
	if seen := methods(); !slices.Equal(seen, []string{"GET", "GET"}) {
		t.Fatalf("unexpected view requests %v", seen)
	}
	if !canRead {
		// A fresh full-reader session never saw verified plaintext. A spent
		// key cannot prove this relay item was accepted by the pinned peer.
		reader := map[string]string{"peer": peer, "in-url": url, "read-token": read}
		retry := mcpExchange(t, serve, reader, "receive"+args, "ack"+args)
		if retry[0].Result.Value.Error.Code != "spent" || retry[1].Result.Value.Error.Code != "not_received" ||
			!slices.Equal(methods(), []string{"GET"}) {
			t.Fatal("spent key granted ack after restart")
		}
	}
}

func mcpPQHome(t *testing.T) (*mp.PQ, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("MOTEPOST_HOME", home)
	s, err := localPQ(true)
	if err != nil {
		t.Fatal(err)
	}
	return s, home
}

func TestPQMCPGetOnly(t *testing.T) {
	sender, _ := mcpPQHome(t)
	recipient, _ := mcpPQHome(t)
	raw, err := recipient.Offer(sender.Address(), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	packet, err := sender.Seal(recipient.Address(), raw, []byte(`{"text":"restricted"}`), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	checkMCPGetOnly(t, servePQMCP, sender.Address(), packet, false)
}

func TestPQMCPOffline(t *testing.T) {
	alice, aliceHome := mcpPQHome(t)
	bob, bobHome := mcpPQHome(t)
	toAlice := map[string]string{"peer": alice.Address()}
	toBob := map[string]string{"peer": bob.Address()}
	const seal = `seal {"body":{"text":"hello"}}`
	got := mcpExchange(t, servePQMCP, toAlice, "?", `offer {"peer":"override"}`, "offer {}", seal, "read {}")
	if !slices.Equal(got[0].names(), []string{"offer", "open"}) || !got[1].Result.Failed ||
		got[2].Result.Failed || got[3].Error.Code != -32602 || got[4].Error.Code != -32602 {
		t.Fatal("unexpected offline offer permissions")
	}
	raw := []byte(got[2].Result.Content[0].Text)
	if _, err := mp.CheckOffer(raw, bob.Address(), alice.Address(), time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "offer.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	// The issuer's own process cannot treat its outgoing offer as an incoming offer.
	bad := map[string]string{"peer": alice.Address(), "offer": path}
	if err := servePQMCP(bad, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("accepted mismatched startup offer")
	}
	if err := serveMCP(toAlice, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("accepted PQ pin in v1")
	}

	t.Setenv("MOTEPOST_HOME", aliceHome)
	toBob["offer"] = path
	sent := mcpExchange(t, servePQMCP, toBob, "?", `seal {"body":{"text":"hello"},"offer":"other"}`, seal, seal)
	packet := sent[2].Result.Value.Packet
	if !slices.Equal(sent[0].names(), []string{"offer", "seal", "open"}) || !sent[1].Result.Failed ||
		!strings.HasPrefix(packet, "mp2.") || sent[3].Result.Value.Error.Code != "spent" {
		t.Fatal("expected one sealed packet for a fixed offer")
	}
	if again := mcpExchange(t, servePQMCP, toBob, seal); again[0].Result.Value.Error.Code != "spent" {
		t.Fatal("offer reused after restart")
	}

	t.Setenv("MOTEPOST_HOME", bobHome)
	open := fmt.Sprintf(`open {"packet":%q}`, packet)
	opened := mcpExchange(t, servePQMCP, toAlice, `open {"packet":"mp1.YQ"}`, open, open, "read {}")
	if !opened[0].Result.Failed || string(opened[1].Result.Value.Body) != `{"text":"hello"}` ||
		opened[2].Result.Value.Error.Code != "spent" || opened[3].Error.Code != -32602 {
		t.Fatal("PQ open must consume the key exactly once")
	}
	if !mp.ValidID(sent[2].Result.Value.Sealed) || sent[2].Result.Value.Sealed != opened[1].Result.Value.ID {
		t.Fatal("PQ MCP sender ID does not match opened message")
	}
}

func TestPQMCPRoutes(t *testing.T) {
	url, read, write, methods := mcpRelay(t)
	bob, bobHome := mcpPQHome(t)
	alice, _ := mcpPQHome(t)
	writer := map[string]string{"peer": bob.Address(), "out-url": url, "write-token": write}
	reader := map[string]string{"peer": alice.Address(), "in-url": url, "read-token": read}
	if err := servePQMCP(writer, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("accepted outbound route without an offer")
	}
	offer, err := bob.Offer(alice.Address(), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	writer["offer"] = filepath.Join(t.TempDir(), "bob.json")
	if err := os.WriteFile(writer["offer"], offer, 0600); err != nil {
		t.Fatal(err)
	}
	const send = `send {"body":{"text":"one"}}`
	sent := mcpExchange(t, servePQMCP, writer, "?", send, send)
	id := sent[1].Result.Value.ID
	if !slices.Equal(sent[0].names(), []string{"send"}) || !relay.ValidID(id) ||
		sent[2].Result.Value.Error.Code != "spent" || !slices.Equal(methods(), []string{"POST"}) {
		t.Fatal("expected one upload")
	}
	t.Setenv("MOTEPOST_HOME", bobHome)
	arg := fmt.Sprintf(` {"id":%q}`, id)
	got := mcpExchange(t, servePQMCP, reader, "?", "ack"+arg, "receive"+arg, "list {}", "ack"+arg)
	if !slices.Equal(got[0].names(), []string{"list", "receive", "ack"}) || !got[1].Result.Failed ||
		got[2].Result.Value.RelayID != id || string(got[2].Result.Value.Body) != `{"text":"one"}` ||
		!slices.Equal(got[3].Result.Value.IDs, []string{id}) || got[4].Result.Value.Acked != id ||
		!slices.Equal(methods(), []string{"GET", "GET", "DELETE"}) {
		t.Fatal("expected successful receive before explicit acknowledgement")
	}
}
