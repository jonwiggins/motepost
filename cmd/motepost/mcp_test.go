package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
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

// Each entry is a tool name followed by a JSON arguments object, or "?"
// for discovery. Every call starts a fresh session over the same local store.
func mcpRun(t *testing.T, f map[string]string, calls ...string) []mcpReply {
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
	if err := serveMCP(f, &in, &out); err != nil {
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
	if _, err := peer.Verify(addr, got[1].Result.Value.Packet, time.Now()); err != nil {
		t.Fatal(err)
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
	root := filepath.Join(t.TempDir(), "boxes")
	box := filepath.Join(root, "in")
	if err := relay.CreateBox(box); err != nil {
		t.Fatal(err)
	}
	h, err := relay.NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	read, write := filepath.Join(box, "read.token"), filepath.Join(box, "write.token")
	reader := map[string]string{"peer": peer.Address(), "in-url": server.URL, "read-token": read}
	writer := map[string]string{"peer": peer.Address(), "out-url": server.URL, "write-token": write}
	for _, f := range []map[string]string{
		{"peer": "wrong"}, {"peer": peer.Address(), "in-url": server.URL}, {"peer": peer.Address(), "write-token": write},
		{"peer": peer.Address(), "in-url": server.URL, "read-token": write},
	} {
		if err := serveMCP(f, strings.NewReader(""), io.Discard); err == nil {
			t.Fatal("unsafe startup")
		}
	}
	sent := mcpRun(t, writer, "?", `send {"body":{"text":"probe"},"url":"http://bad"}`,
		`send {"body":{"text":"hello"}}`, `read {}`, `list {}`)
	wrong := sent[2].Result.Value.ID
	if !slices.Equal(sent[0].names(), []string{"send"}) || !sent[1].Result.Failed || !relay.ValidID(wrong) ||
		sent[3].Error.Code != -32602 || sent[4].Error.Code != -32602 {
		t.Fatal("write scope")
	}
	c, err := relay.NewClient(server.URL, write)
	if err != nil {
		t.Fatal(err)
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
