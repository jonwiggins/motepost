package main

import (
	"encoding/json/jsontext"
	"io"
	"strings"
	"time"

	mp "github.com/jonwiggins/motepost"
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
			// No session remembers a receive here. Require proof instead that
			// the queued item is mail this inbox already holds. Check the
			// arguments first, so a malformed call never reaches the relay.
			if _, id, err := t.arguments(raw); err == nil {
				if packet, err := s.in.Fetch(id); err == nil {
					if m, err := s.local.Verify(s.peer, packet, time.Now()); err == nil {
						if _, err := s.local.Read(s.peer, m.ID, time.Now()); err == nil {
							s.received = []string{id}
						}
					}
				}
			}
		}
		return s.call(t, raw)
	}
	return nil, fail("unknown_tool", "unknown or unavailable tool, list them with motepost tools")
}

func (s *mcpSession) definitions(format string) (any, error) {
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
