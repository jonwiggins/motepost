package motepost

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every body shown to a reader must be one the wire accepts.
func TestDocumentedBodies(t *testing.T) {
	var schema struct {
		Examples []jsontext.Value `json:"examples"`
	}
	if err := json.Unmarshal([]byte(BodySchema), &schema); err != nil || len(schema.Examples) < 5 {
		t.Fatal("schema examples", err)
	}
	for i, body := range schema.Examples {
		if !validBody(body) {
			t.Errorf("schema example %d is not a valid body", i)
		}
	}
	block := regexp.MustCompile("(?s)```json\n(.*?)```")
	checked := 0
	for _, path := range []string{"docs/content.md", "docs/protocol.md", "docs/bridges.md", "README.md", "SKILL.md"} {
		page, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// A Windows checkout may hold CRLF line endings.
		page = bytes.ReplaceAll(page, []byte("\r\n"), []byte("\n"))
		for _, m := range block.FindAllSubmatch(page, -1) {
			var object map[string]jsontext.Value
			if json.Unmarshal(m[1], &object) != nil {
				t.Errorf("%s has a JSON block that does not parse: %.60s", path, m[1])
				continue
			}
			body := jsontext.Value(m[1])
			if object["body"] != nil {
				body = object["body"]
			} else if object["text"] == nil && object["data"] == nil {
				continue
			}
			checked++
			if !validBody(body) {
				t.Errorf("%s shows an invalid body: %.80s", path, body)
			}
		}
	}
	if checked < 5 {
		t.Errorf("only %d documented bodies were found", checked)
	}
}

// The plain schema must name the same members as the full one, in the
// reduced vocabulary that model runtimes are known to accept.
func TestPlainSchema(t *testing.T) {
	type node struct {
		Type        jsontext.Value            `json:"type"`
		Description string                    `json:"description"`
		Properties  map[string]jsontext.Value `json:"properties"`
		Items       jsontext.Value            `json:"items"`
		Required    []string                  `json:"required"`
		Closed      *bool                     `json:"additionalProperties"`
	}
	var compare func(path string, plain, full jsontext.Value)
	compare = func(path string, plain, full jsontext.Value) {
		var p, f node
		if err := json.Unmarshal(plain, &p, json.RejectUnknownMembers(true)); err != nil {
			t.Fatalf("%s uses a keyword outside the plain vocabulary: %v", path, err)
		}
		if err := json.Unmarshal(full, &f); err != nil {
			t.Fatal(path, err)
		}
		if p.Type.Kind() != '"' || (!strings.HasSuffix(path, "/items") && p.Description == "") {
			t.Errorf("%s needs one type and a description", path)
		}
		if len(p.Properties) != len(f.Properties) {
			t.Errorf("%s has %d members, the full schema has %d", path, len(p.Properties), len(f.Properties))
		}
		for name, member := range p.Properties {
			if f.Properties[name] == nil {
				t.Errorf("%s/%s is not in the full schema", path, name)
				continue
			}
			compare(path+"/"+name, member, f.Properties[name])
		}
		if (p.Items == nil) != (f.Items == nil) {
			t.Errorf("%s disagrees about items", path)
		} else if p.Items != nil {
			compare(path+"/items", p.Items, f.Items)
		}
	}
	compare("body", jsontext.Value(PlainBodySchema), jsontext.Value(BodySchema))
}

// The schema states the text rule as a pattern. ECMA-262's \S is a different
// set, so the pattern lists the code points that strings.TrimSpace removes.
func TestSchemaTextPattern(t *testing.T) {
	var schema struct {
		Properties struct {
			Text struct {
				Pattern string `json:"pattern"`
			} `json:"text"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(BodySchema), &schema); err != nil {
		t.Fatal(err)
	}
	// Go's regexp writes \x{0085} where ECMA-262 writes \u0085.
	pattern, err := regexp.Compile(regexp.MustCompile(`\\u([0-9a-f]{4})`).ReplaceAllString(schema.Properties.Text.Pattern, `\x{$1}`))
	if err != nil {
		t.Fatal(err)
	}
	for r := rune(0); r <= 0x3100; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		body, _ := json.Marshal(map[string]string{"text": string(r)})
		if pattern.MatchString(string(r)) != validBody(body) {
			t.Fatalf("U+%04X: the schema and the wire rule disagree", r)
		}
	}
	for _, r := range []rune{0xfeff, 0x1f600, 0xe000, 0x10ffff} {
		body, _ := json.Marshal(map[string]string{"text": string(r)})
		if !pattern.MatchString(string(r)) || !validBody(body) {
			t.Fatalf("U+%04X is text", r)
		}
	}
}
