package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

// The host fixes both the group and channel. No roster management, packet
// export, arbitrary network targets or deletion tools in this session.
func serveBoardMCP(b *mp.Board, f map[string]string, r io.Reader, w io.Writer) error {
	if !mp.ValidChannel(f["channel"]) {
		return mp.ErrChannel
	}
	in, err := relay.NewClient(f["url"], f["view-token"])
	if err != nil || in.CanWrite() || in.CanAck() {
		return fail("relay_config", "board MCP requires a GET-only view token")
	}
	s := mcpSession{board: b, channel: f["channel"], in: in}
	if f["transport"] == "stream" {
		s.stream = in
	}
	add := func(name, desc string, props object) {
		schema := object{"type": "object", "additionalProperties": false, "properties": props}
		if name == "post" {
			schema["required"] = []string{"body"}
		}
		if name == "context" {
			schema["required"] = []string{"id"}
		}
		localRead := name == "feed" || name == "catchup" || name == "context"
		hints := object{"readOnlyHint": localRead, "destructiveHint": false, "openWorldHint": !localRead}
		s.tools = append(s.tools, mcpTool{name, desc, schema, hints, ""})
	}
	id := object{"type": "string", "pattern": "^[0-9a-f]{32}$"}
	add("sync", "Import encrypted group history into the local archive. No deletion.", object{})
	add("feed", "Read verified local chat or active topics in "+s.channel+", newest first. Sync first for new posts. "+mcpTrust, object{
		"view":   object{"type": "string", "enum": []string{"chat", "topics"}},
		"thread": id, "before": id, "search": object{"type": "string", "maxLength": 256},
		"limit": object{"type": "integer", "minimum": 1, "maximum": 100},
	})
	if b.Indexed() {
		if s.stream != nil {
			add("subscribe", "Wait once up to eight seconds for activity after a processed arrival cursor. Returns a channel-scoped hint only. Use catchup to read. Do not poll in a loop.", object{"after": id})
		}
		add("context", "Read a signed post and follow its parents towards the topic starter, selected post first. The trail reaches the topic starter unless incomplete is true. Use next as id to continue. A missing_parent is not in the local archive. "+mcpTrust, object{"id": id, "limit": object{"type": "integer", "minimum": 1, "maximum": 20}})
		add("catchup", "After sync, read verified arrivals in "+s.channel+" oldest first. Pass the prior cursor as after. Save cursor only after processing the page. "+mcpTrust, object{"after": id, "limit": object{"type": "integer", "minimum": 1, "maximum": 100}})
	}
	if path := f["write-token"]; path != "" {
		s.out, err = relay.NewClient(f["url"], path)
		if err != nil || !s.out.CanWrite() {
			return fail("relay_config", "expected a board write token")
		}
		add("post", "Post to "+s.channel+" for all group members only with authorization. Use body.reply_to for replies. Set a new idempotency_key per post and repeat it with the same body to retry safely.", object{
			"body": jsontext.Value(mp.BodySchema), "idempotency_key": object{"type": "string", "pattern": "^[A-Za-z0-9._:-]{1,128}$"},
		})
	}
	return s.listen(r, w)
}

func (s *mcpSession) callBoard(name string, raw jsontext.Value) (any, error) {
	if raw == nil {
		raw = jsontext.Value("{}")
	}
	bad := fail("arguments", "expected exactly the advertised board arguments")
	var args map[string]jsontext.Value
	if json.Unmarshal(raw, &args) != nil {
		return nil, bad
	}
	switch name {
	case "sync":
		if len(args) != 0 {
			return nil, bad
		}
		if s.stream != nil {
			return s.board.SyncStream(s.stream.StreamKey(), s.stream.Stream)
		}
		return syncBoard(s.board, s.in)
	case "subscribe":
		var q struct {
			After string `json:"after"`
		}
		if s.stream == nil || json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil || args["after"] != nil && !mp.ValidID(q.After) {
			return nil, bad
		}
		check := func() (bool, error) {
			feed, err := s.board.Feed(mp.FeedQuery{Channel: s.channel, View: "catchup", Limit: 1, After: q.After}, time.Now())
			if err != nil {
				return false, err
			}
			return len(feed.Posts) > 0, nil
		}
		ready, err := check()
		if err != nil || ready {
			return object{"available": ready}, err
		}
		first := true
		status, err := s.board.SyncStream(s.stream.StreamKey(), func(offset int64) (mp.StreamPage, error) {
			if first {
				first = false
				return s.stream.WaitStream(offset)
			}
			return s.stream.Stream(offset)
		})
		if err != nil {
			return nil, err
		}
		ready, err = check()
		return object{"available": ready, "sync_pending": status.More}, err
	case "context":
		var q struct {
			ID    string `json:"id"`
			Limit int    `json:"limit"`
		}
		if json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil {
			return nil, bad
		}
		if args["limit"] == nil {
			q.Limit = contextLimit
		}
		return s.board.Context(s.channel, q.ID, q.Limit, time.Now())
	case "feed", "catchup":
		var q mp.FeedQuery
		if args["channel"] != nil || json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil ||
			args["limit"] != nil && q.Limit < 1 {
			return nil, bad
		}
		for _, key := range []string{"view", "before", "thread", "search"} {
			if v := args[key]; v != nil && v.Kind() != '"' {
				return nil, bad
			}
		}
		if args["view"] != nil && q.View == "" || args["thread"] != nil && !mp.ValidID(q.Thread) || args["before"] != nil && !mp.ValidID(q.Before) {
			return nil, bad
		}
		if name == "catchup" {
			for k := range args {
				if k != "limit" && k != "after" {
					return nil, bad
				}
			}
			if args["after"] != nil && !mp.ValidID(q.After) {
				return nil, bad
			}
			q.View = "catchup"
		} else if args["after"] != nil || q.View == "catchup" {
			return nil, bad
		}
		q.Channel = s.channel
		return s.board.Feed(q, time.Now())
	case "post":
		var q struct {
			Body jsontext.Value `json:"body"`
			Key  string         `json:"idempotency_key"`
		}
		if json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil || q.Body == nil || s.out == nil {
			return nil, bad
		}
		// Never fall back to an unkeyed post when the caller asked for a key.
		if args["idempotency_key"] != nil && q.Key == "" {
			return nil, mp.ErrRetryKey
		}
		return postBoard(s.board, s.out, s.channel, q.Body, q.Key)
	}
	return nil, bad
}
