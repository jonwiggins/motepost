package main

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

var pqCommands = map[string]command{
	"address":    {"", "Read an existing mp2_ public address without creating keys."},
	"init":       {"", "Create or reuse independent signing keys. Pin the returned mp2_ address."},
	"card":       {"--origin ORIGIN [--ttl SECONDS]", "Sign a public HTTPS relay hint without tokens or offers."},
	"check-card": {"--from ADDRESS", "Verify a public contact card from stdin against a pin. Never connects."},
	"offer":      {"--for SENDER [--ttl SECONDS]", "Issue one signed encryption key for a pinned sender. Keep its private state here."},
	"inspect":    {"--from RECIPIENT", "Verify a recipient offer from stdin for this identity without consuming it."},
	"seal":       {"--to RECIPIENT --offer PATH [--ttl SECONDS] [--format packet|json]", "Consume an offer and seal a JSON body. Save stdout before transport."},
	"open":       {"--from SENDER", "Verify one packet on stdin, remove the one-time key, return the message once. No recovery."},
	"send":       {"--to RECIPIENT --offer PATH [--ttl SECONDS] --url ORIGIN --token-file WRITE", "Seal and post once. Prefer seal then post for retry."},
	"receive":    {"--from SENDER --id RELAY_ID --url ORIGIN --token-file READ", "Fetch and open once without ack. No local read."},
	"forget":     {"--id OFFER_ID", "Permanently discard a pending decryption key."},
	"prune":      {"", "Remove expired pending keys and expired outbound reservations."},
	"mcp":        {"--peer ADDRESS [--access get] [--in-url ORIGIN] [--read-token PATH] [--offer PATH] [--out-url ORIGIN] [--write-token PATH]", "Expose scoped tools over stdio. Use --access get for retrieval only."},
	"demo":       {"", "Run a disposable offline one-time-key exchange."},
	"describe":   {"", "Show this profile and its subcommands."},
}

func pqDescription() object {
	return object{"protocol": 2, "invoke": "motepost pq COMMAND", "suite": mp.PQSuite, "commands": pqCommands,
		"address": "mp2_ plus 64 base64url characters", "packet": "mp2. plus unpadded base64url", "max_offer_bytes": mp.MaxOffer,
		"security":  "Experimental hybrid encryption and dual signatures. One independent prekey per packet. No ratchet or automatic downgrade.",
		"recovery":  "No read after open. An output failure can lose plaintext. Retry delivery only with an identical saved ciphertext. A spent error does not prove receipt.",
		"transport": "Use top-level post/list/fetch/ack with updated relays. Offers need a separately approved channel."}
}

func localPQ(create bool) (*mp.PQ, error) {
	home, err := localHome()
	if err != nil {
		return nil, err
	}
	s, err := mp.LoadPQ(home, create)
	if errors.Is(err, mp.ErrMissing) {
		return nil, fail("not_initialized", "PQ identity missing, run motepost pq init")
	}
	return s, err
}

func readOffer(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > mp.MaxOffer {
		return nil, mp.ErrOffer
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, mp.ErrOffer
	}
	defer file.Close()
	return input(file, mp.MaxOffer)
}

func runPQ(args []string, stdin io.Reader) (any, error) {
	if len(args) == 0 || args[0] == "--help" {
		return pqDescription(), nil
	}
	name := args[0]
	f, err := parse("pq "+name, args[1:])
	if err != nil {
		return nil, err
	}
	switch name {
	case "describe":
		return pqDescription(), nil
	case "demo":
		return demoPQ()
	case "mcp":
		return nil, servePQMCP(f, stdin, os.Stdout)
	case "check-card":
		raw, err := input(stdin, mp.MaxOffer)
		if err != nil {
			return nil, err
		}
		c, err := mp.CheckCard(raw, f["from"], time.Now())
		if err != nil {
			return nil, err
		}
		return object{"verified": true, "address": c.Address, "origin": c.Origin, "expires": c.Expires}, nil
	}
	if format := f["format"]; name == "seal" && format != "" && format != "packet" && format != "json" {
		return nil, fail("usage", "expected --format packet or json")
	}
	s, err := localPQ(name == "init")
	if err != nil {
		return nil, err
	}
	ttl := mp.DefaultTTL
	if f["ttl"] != "" {
		ttl, err = strconv.Atoi(f["ttl"])
		if err != nil || ttl < 1 || ttl > mp.MaxTTL {
			return nil, mp.ErrTTL
		}
	}
	from, to, id := f["from"], f["to"], f["id"]
	if from != "" && !mp.ValidPQAddress(from) || to != "" && !mp.ValidPQAddress(to) {
		return nil, mp.ErrPQAddress
	}
	var client *relay.Client
	if f["url"] != "" {
		client, err = relay.NewClient(f["url"], f["token-file"])
		if err != nil {
			return nil, fail("relay_config", err.Error())
		}
		if client.CanWrite() != (name == "send") {
			return nil, relay.ErrUnauthorized
		}
	}
	switch name {
	case "init", "address":
		return object{"address": s.Address(), "protocol": 2}, nil
	case "card":
		return s.Card(f["origin"], ttl, time.Now())
	case "offer":
		raw, err := s.Offer(f["for"], ttl, time.Now())
		return jsontext.Value(raw), err
	case "inspect":
		raw, err := input(stdin, mp.MaxOffer)
		if err != nil {
			return nil, err
		}
		o, err := mp.CheckOffer(raw, from, s.Address(), time.Now())
		if err != nil {
			return nil, err
		}
		return object{"verified": true, "id": o.ID, "from": o.From, "peer": o.Peer, "expires": o.Expires}, nil
	case "seal", "send":
		offer, err := readOffer(f["offer"])
		if err != nil {
			return nil, err
		}
		body, err := input(stdin, mp.MaxBody)
		if err != nil {
			return nil, err
		}
		packet, messageID, err := s.SealID(to, offer, body, ttl, time.Now())
		if err != nil {
			return nil, err
		}
		if name == "send" {
			relayID, err := client.Post(packet)
			if err != nil {
				return nil, err
			}
			return object{"id": relayID, "message_id": messageID}, nil
		}
		if f["format"] == "json" {
			return object{"message_id": messageID, "packet": packet}, nil
		}
		return packet, nil
	case "open", "receive":
		var packet string
		if name == "receive" {
			if !relay.ValidID(id) {
				return nil, fail("invalid_id", "expected r_ relay ID")
			}
			packet, err = client.Fetch(id)
		} else {
			packet, err = packetInput(stdin)
		}
		if err != nil {
			return nil, err
		}
		m, err := s.Open(from, packet, time.Now())
		return receivedMessage(m, id), err
	case "forget":
		if !mp.ValidID(id) {
			return nil, fail("invalid_id", "expected a 32-hex offer ID")
		}
		return object{"forgotten": id}, s.Forget(id)
	case "prune":
		n, err := s.Prune(time.Now())
		return object{"removed": n}, err
	}
	return nil, fail("usage", "unknown pq command")
}

func demoPQ() (any, error) {
	dir, err := os.MkdirTemp("", "motepost-pq-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	a, err := mp.LoadPQ(filepath.Join(dir, "a"), true)
	if err != nil {
		return nil, err
	}
	b, err := mp.LoadPQ(filepath.Join(dir, "b"), true)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	offer, err := b.Offer(a.Address(), 300, now)
	if err != nil {
		return nil, err
	}
	p, err := a.Seal(b.Address(), offer, []byte(`{"text":"Hello, 世界","data":{"run":42}}`), 300, now)
	if err != nil {
		return nil, err
	}
	m, err := b.Open(a.Address(), p, now)
	if err != nil {
		return nil, err
	}
	if _, err := b.Open(a.Address(), p, now); !errors.Is(err, mp.ErrSpent) {
		return nil, fail("demo", "expected a spent key")
	}
	return object{"ok": true, "network": false, "protocol": 2, "packet_bytes": len(p), "offer_bytes": len(offer), "received": m.Body, "replay_rejected": true}, nil
}
