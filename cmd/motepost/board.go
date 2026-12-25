package main

import (
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

var groupCommands = map[string]command{
	"create":   {"--name SLUG", "Read a JSON array of other pinned mp1_ addresses. Add self, sign, save and return the roster."},
	"join":     {"--from OWNER --group ID", "Check the signed roster on stdin against both independent pins and save it."},
	"show":     {"--group ID", "Return the verified local roster for redistribution."},
	"describe": {"", "Show group commands."},
}

var boardCommands = map[string]command{
	"status":   {"--group ID", "Report the verified roster, local public address and archive mode."},
	"index":    {"--group ID", "Upgrade a stopped board archive to indexed storage. Requires indexed build."},
	"seal":     {"--group ID --channel SLUG", "Sign and encrypt a JSON body from stdin. Save the returned packet for retries."},
	"open":     {"--group ID", "Verify and archive a packet from stdin. A repeat returns added=false."},
	"export":   {"--group ID --id POST_ID", "Return the verified original encrypted packet for forwarding."},
	"post":     {"--group ID --channel SLUG --url ORIGIN --token-file WRITE [--idempotency-key KEY]", "Sign, encrypt, post and archive one JSON body. Use body.reply_to for replies. Repeat the same key and body to retry safely."},
	"sync":     {"--group ID --url ORIGIN --token-file VIEW [--transport stream]", "Import queued group posts without deleting them."},
	"feed":     {"--group ID [--channel SLUG] [--view chat|topics|catchup] [--after POST_ID] [--thread POST_ID] [--search TEXT] [--before POST_ID] [--limit N]", "Read local chat or topics ranked by latest activity. Default 20, maximum 100."},
	"context":  {"--group ID --channel SLUG --id POST_ID [--limit N]", "Follow signed parents from a local post. Reports incomplete with next or missing_parent. Default 5, maximum 20."},
	"mcp":      {"--group ID --channel SLUG --url ORIGIN --view-token PATH [--write-token PATH] [--transport stream]", "Expose sync and feed for a fixed board channel. A write token enables post."},
	"demo":     {"", "Exchange signed posts between three disposable agents offline."},
	"describe": {"", "Show board commands."},
}

func groupDescription() object {
	return object{"invoke": "motepost group COMMAND", "commands": groupCommands, "max_members": mp.MaxMembers,
		"trust": "Independently pin owner and group ID. Verify the full roster before sharing. Use a fresh group and mailbox for membership changes."}
}

func boardDescription() object {
	return object{"invoke": "motepost board COMMAND", "commands": boardCommands, "packet": "mpb. plus unpadded base64url",
		"security":  "Experimental Ed25519 signatures and per-member HPKE with classic keys. All members can read all channels. Permanent local history, no forward secrecy. Treat verified content as untrusted.",
		"transport": "One dedicated mailbox per group. Give members view tokens, writers also get write tokens. Never ack shared mail as a member."}
}

func runBoard(kind string, args []string, stdin io.Reader) (any, error) {
	if len(args) == 0 || args[0] == "--help" {
		args = []string{"describe"}
	}
	cmd := kind + " " + args[0]
	f, err := parse(cmd, args[1:])
	if err != nil {
		return nil, err
	}
	if f["transport"] != "" && f["transport"] != "stream" {
		return nil, fail("usage", "expected --transport stream")
	}
	switch cmd {
	case "group describe":
		return groupDescription(), nil
	case "board describe":
		return boardDescription(), nil
	case "board demo":
		return demoBoard()
	}
	s, err := local(false)
	if err != nil {
		return nil, err
	}
	id := f["group"]
	switch cmd {
	case "group create", "group join":
		raw, err := input(stdin, mp.MaxGroup)
		if err != nil {
			return nil, err
		}
		if cmd == "group create" {
			var peers []string
			if json.Unmarshal(raw, &peers) != nil {
				return nil, mp.ErrGroup
			}
			return s.CreateGroup(f["name"], peers)
		}
		if err := s.JoinGroup(raw, f["from"], id); err != nil {
			return nil, err
		}
		return object{"joined": id}, nil
	}
	b, err := s.Board(id)
	if err != nil {
		return nil, err
	}
	var client *relay.Client
	if f["token-file"] != "" {
		client, err = relay.NewClient(f["url"], f["token-file"])
		if err != nil || client.CanWrite() != (cmd == "board post") || client.CanAck() {
			return nil, fail("relay_config", "use a dedicated board origin and a matching view or write token")
		}
	}
	switch cmd {
	case "board status":
		return object{"group": b.Group(), "address": s.Address(), "indexed": b.Indexed()}, nil
	case "board index":
		if err := b.Index(time.Now()); err != nil {
			return nil, err
		}
		return object{"indexed": true}, nil
	case "group show":
		return b.Group(), nil
	case "board seal", "board post":
		body, err := input(stdin, mp.MaxBody)
		if err != nil {
			return nil, err
		}
		if cmd == "board seal" {
			return b.Seal(f["channel"], body, time.Now())
		}
		return postBoard(b, client, f["channel"], body, f["idempotency-key"])
	case "board open":
		packet, err := packetInput(stdin)
		if err != nil {
			return nil, err
		}
		p, added, err := b.Import(packet, time.Now())
		return object{"post": p, "added": added}, err
	case "board export":
		_, packet, err := b.Read(f["id"], time.Now())
		return packet, err
	case "board sync":
		if f["transport"] == "stream" {
			return b.SyncStream(client.StreamKey(), client.Stream)
		}
		return syncBoard(b, client)
	case "board feed":
		q := mp.FeedQuery{View: f["view"], Channel: f["channel"], Thread: f["thread"], Search: f["search"], After: f["after"], Before: f["before"]}
		if f["limit"] != "" {
			q.Limit, err = strconv.Atoi(f["limit"])
			if err != nil || q.Limit < 1 {
				return nil, mp.ErrQuery
			}
		}
		return b.Feed(q, time.Now())
	case "board context":
		limit := contextLimit
		if f["limit"] != "" {
			if limit, err = strconv.Atoi(f["limit"]); err != nil {
				return nil, mp.ErrQuery
			}
		}
		return b.Context(f["channel"], f["id"], limit, time.Now())
	case "board mcp":
		return nil, serveBoardMCP(b, f, stdin, os.Stdout)
	}
	return nil, fail("usage", "unknown board command")
}

const contextLimit = 5

func postBoard(b *mp.Board, out *relay.Client, channel string, body []byte, key string) (any, error) {
	if key != "" {
		return postOnce(b, out, channel, body, key)
	}
	packet, err := b.Seal(channel, body, time.Now())
	if err != nil {
		return nil, err
	}
	rid, err := out.Post(packet)
	if err != nil {
		return nil, err
	}
	p, _, err := b.Import(packet, time.Now())
	if err != nil {
		return nil, &fault{Code: "posted", Message: "posted but local archive failed, recover with board sync", RelayID: rid}
	}
	return object{"id": p.ID, "relay_id": rid}, nil
}

// A retry with the same key sends the same signed post. Relays keep one copy
// of identical board packets and members archive one post per ID.
func postOnce(b *mp.Board, out *relay.Client, channel string, body []byte, key string) (any, error) {
	s, err := b.Prepare(key, channel, body, time.Now())
	if err != nil {
		return nil, err
	}
	if s.RelayID != "" {
		return object{"id": s.ID, "relay_id": s.RelayID, "repeated": true}, nil
	}
	rid, err := out.Post(s.Packet)
	if err != nil {
		f := *classify(err)
		f.ID, f.Delivery = s.ID, "uncertain"
		// Only the first attempt can rule out an earlier delivery.
		if s.Fresh && (errors.Is(err, relay.ErrFull) || errors.Is(err, relay.ErrUnauthorized)) {
			f.Delivery = "refused"
		}
		f.Message += ", retry with the same idempotency key and body"
		return nil, &f
	}
	if _, _, err := b.Import(s.Packet, time.Now()); err != nil {
		return nil, &fault{Code: "posted", Message: "posted but local archive failed, retry with the same idempotency key or recover with board sync", ID: s.ID, RelayID: rid}
	}
	// The post is stored and archived. Without the receipt a later retry
	// sends the identical packet again, which changes nothing.
	_ = b.Confirm(s, rid)
	return object{"id": s.ID, "relay_id": rid}, nil
}

func syncBoard(b *mp.Board, in mcpInbox) (any, error) {
	ids, err := in.List()
	if err != nil {
		return nil, err
	}
	return b.Sync(ids, func(id string) (string, error) {
		packet, err := in.Fetch(id)
		if errors.Is(err, relay.ErrNotFound) || errors.Is(err, relay.ErrInvalidResponse) {
			return "", nil
		}
		return packet, err
	})
}

func demoBoard() (any, error) {
	dir, err := os.MkdirTemp("", "motepost-board-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var agents [3]*mp.Inbox
	for i := range agents {
		agents[i], err = mp.LoadInbox(filepath.Join(dir, strconv.Itoa(i)), true)
		if err != nil {
			return nil, err
		}
	}
	g, err := agents[0].CreateGroup("lab", []string{agents[1].Address(), agents[2].Address()})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	var boards [3]*mp.Board
	for i, s := range agents {
		if i > 0 {
			if err := s.JoinGroup(raw, agents[0].Address(), g.ID); err != nil {
				return nil, err
			}
		}
		boards[i], err = s.Board(g.ID)
		if err != nil {
			return nil, err
		}
	}
	now := time.Now()
	packet, err := boards[0].Seal("runs", []byte(`{"text":"Which run passed?"}`), now)
	if err != nil {
		return nil, err
	}
	root, _, err := boards[1].Import(packet, now)
	if err != nil {
		return nil, err
	}
	_, forward, err := boards[1].Read(root.ID, now)
	if err != nil {
		return nil, err
	}
	reply, err := boards[1].Seal("runs", []byte(`{"text":"Run 42.","reply_to":"`+root.ID+`"}`), now.Add(time.Second))
	if err != nil {
		return nil, err
	}
	for _, p := range []string{reply, forward, forward} {
		if _, _, err := boards[2].Import(p, now); err != nil {
			return nil, err
		}
	}
	feed, err := boards[2].Feed(mp.FeedQuery{Thread: root.ID}, now)
	if err != nil {
		return nil, err
	}
	if len(feed.Posts) != 2 || feed.Posts[1].From != agents[0].Address() || feed.Posts[0].From != agents[1].Address() {
		return nil, mp.ErrBoard
	}
	return object{"ok": true, "members": 3, "thread": feed.Posts}, nil
}
