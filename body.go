package motepost

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"math"
	"regexp"
	"strings"
)

// Restrict MIME to lowercase essence, no parameters. Put codec, model,
// revision, dtype, shape, etc. in meta. Never interpret bytes here.
var mimeType = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)

var strictJSON = json.JoinOptions(
	json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(false),
	jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false),
)

func portable(raw []byte) bool {
	d := jsontext.NewDecoder(bytes.NewReader(raw), strictJSON)
	for {
		t, err := d.ReadToken()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if t.Kind() == '0' {
			n, err := t.Float()
			if err != nil || math.Abs(n) > 9007199254740991 {
				return false
			}
		}
		if d.StackDepth() > 32 {
			return false
		}
	}
}

type part struct {
	Type  string         `json:"type"`
	Bytes string         `json:"bytes"`
	Meta  jsontext.Value `json:"meta,omitempty"`
}

func validBody(raw jsontext.Value) bool {
	if len(raw) == 0 || len(raw) > MaxBody || !portable(raw) {
		return false
	}
	var b struct {
		Text  jsontext.Value `json:"text"`
		Data  jsontext.Value `json:"data"`
		Parts jsontext.Value `json:"parts"`
		Reply jsontext.Value `json:"reply_to"`
	}

	if json.Unmarshal(raw, &b, strictJSON) != nil {
		return false
	}
	var text, reply string
	if b.Text != nil && (json.Unmarshal(b.Text, &text) != nil || strings.TrimSpace(text) == "") {
		return false
	}
	if b.Reply != nil && (json.Unmarshal(b.Reply, &reply) != nil || !ValidID(reply)) {
		return false
	}
	if b.Parts != nil {
		var parts []part
		if text == "" || json.Unmarshal(b.Parts, &parts, strictJSON) != nil || len(parts) < 1 || len(parts) > 16 {
			return false
		}
		for _, p := range parts {
			if !mimeType.MatchString(p.Type) || p.Bytes == "" || (p.Meta != nil && p.Meta.Kind() != '{') {
				return false
			}
			if _, ok := decode(p.Bytes); !ok {
				return false
			}
		}
	}
	return text != "" || len(b.Data) > 0
}
