package main

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"strings"
	"time"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

// Function names need a namespace when a runtime mixes tools from many sources.
const toolPrefix = "motepost_"

// bridge offers the MCP tools to runtimes that call functions without MCP.
// Each call is a separate process with the same pinned peer and routes.
func bridge(name string, f map[string]string, stdin io.Reader) (any, error) {
	if !mp.ValidAddress(f["peer"]) {
		return nil, mp.ErrAddress
	}
	home, err := local(false)
	if err != nil {
		return nil, err
	}
	s := mcpSession{peer: f["peer"], local: home}
	if err := s.setup(f); err != nil {
		return nil, err
	}
	if name == "tools" {
		return s.definitions(f["format"])
	}
	raw, err := input(stdin, mcpLine)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	if !jsontext.Value(raw).IsValid() || jsontext.Value(raw).Kind() != '{' {
		return nil, fail("arguments", "expected a JSON object of tool arguments on stdin")
	}
	for _, t := range s.tools {
		if t.Name != strings.TrimPrefix(f["tool"], toolPrefix) {
			continue
		}
		if t.Name == "ack" {
			// Each invocation starts fresh. Verify receipt in the inbox
			// before allowing the same deletion as a live MCP session.
			_, id, err := t.arguments(raw)
			if err != nil {
				return nil, err
			}
			if err := s.checkReceipt(id); err != nil {
				return nil, err
			}
			s.received = []string{id}
		}
		return s.call(t, raw)
	}
	return nil, fail("unknown_tool", "unknown or unavailable tool, list them with motepost tools")
}

func (s *mcpSession) checkReceipt(id string) error {
	missing := fail("not_received", "the relay item must match verified mail from the pinned peer in the local inbox")
	packet, err := s.in.Fetch(id)
	if errors.Is(err, relay.ErrNotFound) {
		return missing
	}
	if err != nil {
		return err
	}
	now := time.Now()
	m, err := s.local.Verify(s.peer, packet, now)
	if errors.Is(err, mp.ErrPacket) {
		return missing
	}
	if err != nil {
		return err
	}
	_, err = s.local.Read(s.peer, m.ID, now)
	if errors.Is(err, mp.ErrNotFound) {
		return missing
	}
	return err
}

func (s *mcpSession) definitions(format string) (any, error) {
	for i := range s.tools {
		if s.tools[i].Name == "ack" {
			s.tools[i].Description = "Delete by relay ID only after durable processing and explicit authorization. The local inbox must still hold this verified message from the pinned peer."
		}
	}
	switch format {
	case "mcp":
		return object{"tools": s.tools}, nil
	case "", "openai", "anthropic":
	default:
		return nil, fail("usage", "expected --format openai, anthropic or mcp")
	}
	list := []object{}
	for _, t := range s.tools {
		entry := object{"name": toolPrefix + t.Name, "description": t.Description}
		if format == "anthropic" {
			entry["input_schema"] = t.Input
		} else {
			entry["parameters"] = t.Input
			entry = object{"type": "function", "function": entry}
		}
		list = append(list, entry)
	}
	return list, nil
}
