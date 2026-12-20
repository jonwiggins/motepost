package main

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

// invoke runs one bridged tool and returns its result and error code.
func invoke(t *testing.T, routes []string, tool, args string) (string, *fault) {
	t.Helper()
	v, err := run(append([]string{"call", "--tool", tool}, routes...), strings.NewReader(args))
	if err != nil {
		return "", classify(err)
	}
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(b), nil
}

func TestBridge(t *testing.T) {
	peer, addr := mcpPeer(t)
	url, read, write, methods := mcpRelay(t)
	offline := []string{"--peer", peer.Address()}
	reader := append([]string{"--in-url", url, "--read-token", read}, offline...)
	writer := append([]string{"--out-url", url, "--write-token", write}, offline...)

	// Each format lists exactly the tools an MCP session with these routes has.
	for routes, want := range map[*[]string][]string{&offline: {"seal", "open", "read"}, &reader: {"list", "receive", "ack", "read"}, &writer: {"send"}} {
		var openai []struct {
			Type     string `json:"type"`
			Function struct {
				Name   string `json:"name"`
				Text   string `json:"description"`
				Schema object `json:"parameters"`
			} `json:"function"`
		}
		var anthropic []struct {
			Name   string `json:"name"`
			Text   string `json:"description"`
			Schema object `json:"input_schema"`
		}
		var mcp struct {
			Tools []mcpTool `json:"tools"`
		}
		for format, into := range map[string]any{"openai": &openai, "anthropic": &anthropic, "mcp": &mcp} {
			if err := json.Unmarshal([]byte(execute(t, "", append([]string{"tools", "--format", format}, *routes...)...)), into, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal(format, err)
			}
		}
		if len(openai) != len(want) || len(anthropic) != len(want) || len(mcp.Tools) != len(want) {
			t.Fatal("tool sets differ", want)
		}
		for i, name := range want {
			o, a, m := openai[i], anthropic[i], mcp.Tools[i]
			if o.Type != "function" || o.Function.Name != "motepost_"+name || a.Name != "motepost_"+name || m.Name != name ||
				o.Function.Text != m.Description || a.Text != m.Description || o.Function.Schema["type"] != "object" || a.Schema["type"] != "object" {
				t.Error("definition differs", name)
			}
			// LM Studio refuses a function whose parameters omit properties.
			if _, ok := o.Function.Schema["properties"].(object); !ok {
				t.Error("no properties", name)
			}
			if name == "ack" && (strings.Contains(m.Description, "session") || !strings.Contains(m.Description, "inbox")) {
				t.Error("ack must describe the local receipt check", m.Description)
			}
		}
	}
	if execute(t, "", append([]string{"tools"}, offline...)...) != execute(t, "", append([]string{"tools", "--format", "openai"}, offline...)...) {
		t.Error("default format")
	}

	// Offline, a model seals for the peer and opens the peer's reply.
	sealed, f := invoke(t, offline, "motepost_seal", `{"body":{"text":"from a function call","parts":[{"type":"text/x-python","text":"print(1)\n"}]}}`)
	if f != nil {
		t.Fatal(f)
	}
	if m, err := peer.Verify(addr, field(t, sealed, "packet"), time.Now()); err != nil || !strings.Contains(string(m.Body), "print(1)") ||
		m.ID != field(t, sealed, "message_id") {
		t.Fatal("peer cannot open, or seal reported another ID", err)
	}
	packet, err := peer.Seal(addr, []byte(`{"text":"incoming"}`), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	opened, f := invoke(t, offline, "open", fmt.Sprintf(`{"packet":%q}`, packet))
	if f != nil || !strings.Contains(opened, "incoming") {
		t.Fatal(opened, f)
	}
	id := field(t, opened, "id")
	if _, f := invoke(t, offline, "open", fmt.Sprintf(`{"packet":%q}`, packet)); f == nil || f.Code != "replay" || f.ID != id {
		t.Fatal("replay", f)
	}
	if again, f := invoke(t, offline, "read", fmt.Sprintf(`{"id":%q}`, id)); f != nil || field(t, again, "id") != id {
		t.Fatal(again, f)
	}

	// Through a relay, each side holds only its own capability.
	sent, f := invoke(t, writer, "motepost_send", `{"body":{"text":"outgoing"}}`)
	if f != nil || !relay.ValidID(field(t, sent, "id")) {
		t.Fatal(sent, f)
	}
	stray := field(t, sent, "id")
	c, err := relay.NewClient(url, write)
	if err != nil {
		t.Fatal(err)
	}
	// The message_id a sender is told is the one inside the signed message.
	mailbox, err := relay.NewClient(url, read)
	if err != nil {
		t.Fatal(err)
	}
	if queued, err := mailbox.Fetch(stray); err != nil {
		t.Fatal(err)
	} else if m, err := peer.Verify(addr, queued, time.Now()); err != nil || m.ID != field(t, sent, "message_id") {
		t.Fatal("send reported another message's ID", err)
	}
	fresh, err := peer.Seal(addr, []byte(`{"text":"queued"}`), 60, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	queued, err := c.Post(fresh)
	if err != nil {
		t.Fatal(err)
	}
	arg := func(id string) string { return fmt.Sprintf(`{"id":%q}`, id) }
	listed, f := invoke(t, reader, "list", "")
	if f != nil || !strings.Contains(listed, queued) || !strings.Contains(listed, stray) {
		t.Fatal(listed, f)
	}
	methods()
	// Nothing is deleted before this inbox durably holds the message.
	for _, id := range []string{queued, stray, "r_" + strings.Repeat("0", 32)} {
		if _, f := invoke(t, reader, "ack", arg(id)); f == nil || f.Code != "not_received" {
			t.Fatal("deleted unreceived mail", f)
		}
	}
	if slices.Contains(methods(), "DELETE") {
		t.Fatal("unverified delete reached the relay")
	}
	// A malformed ack is refused before anything is sent to the relay.
	for _, bad := range []string{fmt.Sprintf(`{"id":%q,"extra":1}`, queued), `{"id":7}`, `{"id":"r_short"}`, `{}`} {
		if _, f := invoke(t, reader, "ack", bad); f == nil || f.Code != "arguments" {
			t.Fatal("malformed ack", bad, f)
		}
	}
	if seen := methods(); len(seen) != 0 {
		t.Fatal("a malformed ack reached the relay", seen)
	}
	received, f := invoke(t, reader, "receive", arg(queued))
	if f != nil || field(t, received, "relay_id") != queued || !strings.Contains(received, "queued") {
		t.Fatal(received, f)
	}
	if acked, f := invoke(t, reader, "motepost_ack", arg(queued)); f != nil || field(t, acked, "acked") != queued {
		t.Fatal(acked, f)
	}
	if listed, _ := invoke(t, reader, "list", "{}"); listed != fmt.Sprintf(`{"ids":[%q]}`, stray) {
		t.Fatal(listed)
	}
	// A view token never gains the deletion tool.
	if _, f := invoke(t, append([]string{"--access", "get"}, reader...), "ack", arg(stray)); f == nil || f.Code != "unknown_tool" {
		t.Fatal("get-only session can delete", f)
	}

	for _, tc := range []struct {
		routes     []string
		tool, args string
		code       string
	}{
		{offline, "send", `{"body":{"text":"x"}}`, "unknown_tool"},
		{writer, "open", fmt.Sprintf(`{"packet":%q}`, packet), "unknown_tool"},
		{offline, "motepost_motepost_seal", `{"body":{"text":"x"}}`, "unknown_tool"},
		{offline, "seal", `[]`, "arguments"},
		{offline, "seal", `{"body":{"text":"x"}} {}`, "arguments"},
		{offline, "seal", `{"body":{"text":"x"},"to":"elsewhere"}`, "arguments"},
		{offline, "seal", `{"body":{"SecretPayload":1}}`, "invalid_body"},
		{offline, "open", `{"packet":"SecretPayload"}`, "invalid_packet"},
		{offline, "read", `{"id":"SecretPayload"}`, "arguments"},
		{[]string{"--peer", "SecretPayload"}, "seal", `{}`, "invalid_address"},
		{append([]string{"--in-url", url}, offline...), "list", `{}`, "relay_config"},
	} {
		if _, f := invoke(t, tc.routes, tc.tool, tc.args); f == nil || f.Code != tc.code || strings.Contains(f.Message, "SecretPayload") {
			t.Error(tc.tool, tc.args, f)
		}
	}
	if _, err := run(append([]string{"tools", "--format", "xml"}, offline...), strings.NewReader("")); classify(err).Code != "usage" {
		t.Error("format", err)
	}
	if _, err := mp.ParseBody([]byte(`{"text":"x"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestBridgeAckRelayFailure(t *testing.T) {
	peer, _ := mcpPeer(t)
	_, read, _, _ := mcpRelay(t)
	for status, want := range map[int]string{
		http.StatusUnauthorized: "unauthorized", http.StatusServiceUnavailable: "unavailable", http.StatusOK: "invalid_response",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("unexpected %s during failed receipt check", r.Method)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, "SecretPayload")
		}))
		t.Cleanup(srv.Close)
		routes := []string{"--peer", peer.Address(), "--in-url", srv.URL, "--read-token", read}
		_, f := invoke(t, routes, "ack", `{"id":"r_00000000000000000000000000000000"}`)
		if f == nil || f.Code != want || strings.Contains(f.Message, "SecretPayload") {
			t.Errorf("HTTP %d, want %s, got %v", status, want, f)
		}
	}
}
