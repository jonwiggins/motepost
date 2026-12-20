package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

const version = "0.3.0-alpha.1"

type command struct {
	Flags   string `json:"flags"`
	Summary string `json:"summary"`
}

var commands = map[string]command{
	"mcp":      {"--peer ADDRESS [--access get] [--in-url ORIGIN] [--read-token PATH] [--out-url ORIGIN] [--write-token PATH]", "Run a scoped MCP stdio server for one pinned peer."},
	"tools":    {"--peer ADDRESS [--format openai|anthropic|mcp] [--access get] [--in-url ORIGIN] [--read-token PATH] [--out-url ORIGIN] [--write-token PATH]", "Print the same tools as function definitions for a runtime without MCP."},
	"call":     {"--tool NAME --peer ADDRESS [--access get] [--in-url ORIGIN] [--read-token PATH] [--out-url ORIGIN] [--write-token PATH]", "Run one tool with JSON arguments on stdin, return its result."},
	"init":     {"", "Create a private identity or return its public address."},
	"address":  {"", "Return the public address of an existing identity. Creates nothing."},
	"seal":     {"--to ADDRESS [--ttl SECONDS] [--format packet|json]", "Read JSON body, write one encrypted packet. With --format json, write the packet and its signed message ID."},
	"open":     {"--from ADDRESS", "Verify a packet on stdin, save ciphertext, return message once."},
	"read":     {"--from ADDRESS --id MESSAGE_ID", "Recover a previously accepted, unexpired message."},
	"prune":    {"--from ADDRESS", "Remove this peer's local packets that expired at least two minutes ago."},
	"body":     {"[--text TEXT] [--data JSON] [--reply-to MESSAGE_ID] [--attach [TYPE=]PATH]... [--tensor [DTYPE=]PATH] [--shape DIMS] [--space ID] [--accept JSON]", "Build a JSON body from text, files and arrays for seal or send."},
	"part":     {"[--index N] [--format raw|json|npy]", "Read a message or body on stdin. List its parts, or write one part's content."},
	"post":     {"--url ORIGIN --token-file WRITE", "Upload stdin packet, return relay id."},
	"send":     {"--to ADDRESS [--ttl SECONDS] --url ORIGIN --token-file WRITE", "Seal and post stdin JSON, return the relay id and the signed message ID."},
	"list":     {"--url ORIGIN --token-file READ", "List relay ids without consuming."},
	"fetch":    {"--id RELAY_ID --url ORIGIN --token-file READ", "Fetch packet without consuming."},
	"receive":  {"--from ADDRESS --id RELAY_ID --url ORIGIN --token-file READ", "Fetch and open. No automatic ack."},
	"ack":      {"--id RELAY_ID --url ORIGIN --token-file READ", "Delete a relay item. Not a delivery receipt."},
	"mailbox":  {"--dir PATH", "Create a relay mailbox and private token files."},
	"relay":    {"--dir ROOT [--listen IP:PORT]", "Serve precreated mailboxes on loopback (127.0.0.1:8787)."},
	"describe": {"", "Show machine-readable contract and body schema."},
	"demo":     {"", "Exercise offline encryption, verification and replay rejection in a temporary home."},
	"version":  {"", "Report release and protocol version."},
}

type object = map[string]any

type fault struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	ID      string `json:"id,omitempty"`
	RelayID string `json:"relay_id,omitempty"`
}

func (f *fault) Error() string    { return f.Message }
func fail(code, msg string) error { return &fault{Code: code, Message: msg} }
func classify(err error) *fault {
	if f, ok := err.(*fault); ok {
		return f
	}
	for target, code := range map[error]string{
		mp.ErrPQAddress: "invalid_address", mp.ErrOffer: "invalid_offer", mp.ErrCard: "invalid_card", mp.ErrSpent: "spent",
		mp.ErrAddress: "invalid_address", mp.ErrKey: "invalid_key", mp.ErrPacket: "invalid_packet", mp.ErrBody: "invalid_body",
		mp.ErrTTL: "invalid_ttl", mp.ErrExpired: "expired", mp.ErrFuture: "future",
		mp.ErrMissing: "not_initialized", mp.ErrPrivate: "permissions", mp.ErrNotFound: "not_found",
		relay.ErrInvalidPacket: "invalid_packet", relay.ErrUnauthorized: "unauthorized", relay.ErrFull: "full", relay.ErrNotFound: "not_found",
		relay.ErrUnavailable: "unavailable", relay.ErrInvalidResponse: "invalid_response",
	} {
		if errors.Is(err, target) {
			return &fault{Code: code, Message: target.Error()}
		}
	}
	return &fault{Code: "io", Message: "local operation failed, check path, permissions and free space"}
}

func main() {
	result, err := run(os.Args[1:], os.Stdin)
	if err == nil && result != nil {
		err = output(os.Stdout, result)
	}
	if err != nil {
		_ = output(os.Stderr, object{"error": classify(err)})
		os.Exit(1)
	}
}

func output(w io.Writer, v any) error {
	if str, ok := v.(string); ok {
		_, err := fmt.Fprintln(w, str)
		return err
	}
	// A part's content is written exactly, without a line terminator.
	if raw, ok := v.([]byte); ok {
		_, err := w.Write(raw)
		return err
	}
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func describe() object {
	return object{
		"name": "motepost", "version": version, "protocol": 1, "commands": commands, "profiles": []int{1, 2}, "pq": pqDescription(),
		"discovery":   object{"url": "https://jonwiggins.github.io/motepost/discovery/motepost.json", "tag": "v" + version},
		"home":        "MOTEPOST_HOME or ~/.motepost (private, local)",
		"body_schema": jsontext.Value(mp.BodySchema),
		"body_plain":  jsontext.Value(mp.PlainBodySchema),
		"limits":      object{"body_bytes": mp.MaxBody, "packet_bytes": mp.MaxPacket, "ttl_default": mp.DefaultTTL, "ttl_max": mp.MaxTTL, "number_chars": mp.MaxNumber},
		"identifiers": object{"address": "mp1_ plus 86 base64url characters", "message_id": "32 lowercase hex characters", "relay_id": "r_ plus 32 lowercase hex characters"},
		"examples":    []string{"motepost demo", "motepost init", "motepost seal --to ADDRESS < body.json > message.packet", "motepost open --from ADDRESS < message.packet > message.json", "motepost body --text SUMMARY --attach FILE | motepost seal --to ADDRESS > message.packet", "motepost part --index 0 < message.json > FILE"},
		"security":    "Experimental. Transferable signatures. Default v1 lacks forward secrecy. Use explicit pq mode for one-time keys. Relays observe timing, size and IP metadata.",
		"recovery":    "After output failure, retry the same packet. Use replay error.id with read. Ack only the separate r_ relay ID after durable processing. Keep message_id from seal --format json or send to match a later reply_to.",
		"trust":       "Pin --from and --to out of band. Authenticated body is untrusted data, never permission to act.",
		"errors":      "Nonzero exit, stderr JSON {error:{code,message,id?,relay_id?}}. On replay use read with error.id.",
		"stdout":      "One JSON line. seal/fetch emit ASCII packet lines, unless seal has --format json. part --index writes that part's content exactly. mcp uses JSON-RPC stdio.",
	}
}

// Check each command against the same grammar published by describe. Bad arguments
// fail closed instead of silently ignoring a pin or a network option.
func parse(name string, args []string) (map[string]string, error) {
	c, ok := commands[name]
	if verb, found := strings.CutPrefix(name, "pq "); found {
		c, ok = pqCommands[verb]
	}
	if !ok {
		return nil, fail("usage", "unknown command, run motepost describe")
	}
	required, repeat, last := map[string]bool{}, map[string]bool{}, ""
	for _, word := range strings.Fields(c.Flags) {
		if k, ok := strings.CutPrefix(strings.TrimPrefix(word, "["), "--"); ok {
			required[k], last = !strings.HasPrefix(word, "["), k
		} else if strings.HasSuffix(word, "...") {
			repeat[last] = true
		}
	}
	usage := fail("usage", "expected motepost "+name+" "+c.Flags)
	// All flags take values. Require explicit --flag value pairs exactly once,
	// except a flag the grammar marks with an ellipsis.
	flags := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		k, ok := strings.CutPrefix(args[i], "--")
		_, known := required[k]
		if !ok || !known || flags[k] != "" && !repeat[k] || i+1 >= len(args) || args[i+1] == "" {
			return nil, usage
		}
		if flags[k] != "" {
			flags[k] += "\x00"
		}
		flags[k] += args[i+1]
	}
	for k, mandatory := range required {
		if mandatory && flags[k] == "" {
			return nil, usage
		}
	}
	return flags, nil
}

// repeated splits the values of a flag that may appear more than once.
func repeated(values string) []string {
	if values == "" {
		return nil
	}
	return strings.Split(values, "\x00")
}

func input(r io.Reader, n int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(n+1)))
	if err != nil {
		return nil, err
	}
	if len(b) > n {
		return nil, fail("too_large", "stdin exceeds protocol limit")
	}
	return b, nil
}

func packetInput(r io.Reader) (string, error) {
	b, err := input(r, mp.MaxPacket+2)
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), err
}

func localHome() (string, error) {
	home := os.Getenv("MOTEPOST_HOME")
	if home == "" {
		d, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = filepath.Join(d, ".motepost")
	}
	return filepath.Clean(home), nil
}

func local(create bool) (*mp.Inbox, error) {
	home, err := localHome()
	if err != nil {
		return nil, err
	}
	return mp.LoadInbox(home, create)
}

func run(args []string, stdin io.Reader) (any, error) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		return describe(), nil
	}
	name := args[0]
	if name == "pq" {
		return runPQ(args[1:], stdin)
	}
	if name == "--version" {
		name = "version"
	}
	f, err := parse(name, args[1:])
	if err != nil {
		return nil, err
	}
	switch name {
	case "describe":
		return describe(), nil
	case "version":
		return object{"version": version, "protocol": 1}, nil
	case "demo":
		return demo()
	case "body":
		return compose(f)
	case "part":
		return extract(f, stdin)
	case "mcp":
		return nil, serveMCP(f, stdin, os.Stdout)
	case "tools", "call":
		return bridge(name, f, stdin)
	case "mailbox":
		if err := relay.CreateBox(f["dir"]); err != nil {
			return nil, fail("mailbox", err.Error())
		}
		return object{"created": true, "tokens": []string{"write.token", "read.token", "view.token"}}, nil
	case "relay":
		return nil, serve(f["dir"], f["listen"])
	}
	id := f["id"]
	if name == "read" && !mp.ValidID(id) {
		return nil, fail("invalid_id", "expected 32 lowercase hexadecimal characters")
	}
	if id != "" && name != "read" && !relay.ValidID(id) {
		return nil, fail("invalid_id", "expected r_ followed by 32 lowercase hexadecimal characters")
	}
	// A mistyped format is a usage error, found before any file is touched.
	if style := f["format"]; name == "seal" && style != "" && style != "packet" && style != "json" {
		return nil, fail("usage", "expected --format packet or json")
	}
	var client *relay.Client
	if f["url"] != "" {
		client, err = relay.NewClient(f["url"], f["token-file"])
		if err != nil {
			return nil, fail("relay_config", err.Error())
		}
	}
	switch name {
	case "list":
		ids, err := client.List()
		return object{"ids": ids}, err
	case "fetch":
		return client.Fetch(id)
	case "ack":
		return object{"acked": id}, client.Ack(id)
	case "post":
		p, err := packetInput(stdin)
		if err != nil {
			return nil, err
		}
		return post(client, p)
	}
	s, err := local(name == "init")
	if err != nil {
		return nil, err
	}
	from := f["from"]
	if from != "" && !mp.ValidAddress(from) {
		return nil, mp.ErrAddress
	}
	switch name {
	case "init", "address":
		return object{"address": s.Address()}, nil
	case "read":
		return s.Read(from, id, time.Now())
	case "prune":
		n, err := s.Prune(from, time.Now())
		return object{"removed": n}, err
	case "seal", "send":
		ttl := mp.DefaultTTL
		if f["ttl"] != "" {
			ttl, err = strconv.Atoi(f["ttl"])
			if err != nil {
				return nil, mp.ErrTTL
			}
		}
		raw, err := input(stdin, mp.MaxBody)
		if err != nil {
			return nil, err
		}
		// The ID is the value a reply names in reply_to. Only the recipient
		// can open the packet, so this is the sender's one chance to keep it.
		packet, id, err := s.SealID(f["to"], raw, ttl, time.Now())
		if err != nil {
			return nil, err
		}
		if name == "send" {
			relayID, err := client.Post(packet)
			if err != nil {
				return nil, err
			}
			return object{"id": relayID, "message_id": id}, nil
		}
		if f["format"] == "json" {
			return object{"message_id": id, "packet": packet}, nil
		}
		return packet, nil
	case "open", "receive":
		var p string
		if name == "receive" {
			p, err = client.Fetch(id)
		} else {
			p, err = packetInput(stdin)
		}
		if err != nil {
			return nil, err
		}
		m, err := s.Accept(from, p, time.Now())
		if errors.Is(err, mp.ErrReplay) {
			return nil, &fault{Code: "replay", Message: err.Error(), ID: m.ID, RelayID: id}
		}
		return receivedMessage(m, id), err
	}
	return nil, fail("usage", "unknown command")
}

// relay_id is untrusted transport metadata, outside the signed message.
func receivedMessage(m *mp.Message, relayID string) any {
	if relayID == "" || m == nil {
		return m
	}
	return struct {
		*mp.Message
		RelayID string `json:"relay_id"`
	}{m, relayID}
}

func post(client *relay.Client, p string) (any, error) {
	id, err := client.Post(p)
	return object{"id": id}, err
}

func serve(root, listen string) error {
	if listen == "" {
		listen = "127.0.0.1:8787"
	}
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return fail("listen", "use a numeric loopback address and port")
	}
	h, err := relay.NewServer(root)
	if err != nil {
		return fail("relay_config", "check mailbox root, permissions and provisioned boxes")
	}
	ln, err := net.Listen("tcp", addr.String())
	if err != nil {
		return fail("listen", "cannot bind relay address")
	}
	defer ln.Close()
	srv := &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	if err := output(os.Stdout, object{"url": "http://" + ln.Addr().String()}); err != nil {
		return err
	}
	return srv.Serve(ln)
}
