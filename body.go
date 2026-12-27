package motepost

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
)

const (
	// MaxParts bounds the typed attachments in one body.
	MaxParts = 16
	// MaxNumber is the longest spelling of one JSON number, in characters.
	MaxNumber = 800
	// TensorType marks a dense array part. The bytes are the elements in
	// row-major order, little-endian, with no header. See docs/content.md.
	TensorType = "application/vnd.motepost.tensor"
	maxRank    = 8
	maxHints   = 64
)

const mimeToken = `[a-z0-9][a-z0-9!#$&^_.+-]{0,126}`

var (
	// Restrict MIME to lowercase essence, no parameters. Describe the
	// content in meta. Only TensorType is interpreted here.
	mimeType  = regexp.MustCompile(`^` + mimeToken + `/` + mimeToken + `$`)
	mimeRange = regexp.MustCompile(`^(?:\*/\*|` + mimeToken + `/(?:\*|` + mimeToken + `))$`)
	spaceID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@#+~=,;-]{0,199}$`)
	langTag   = regexp.MustCompile(`^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8}){0,8}$`)
)

var strictJSON = json.JoinOptions(
	json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(false),
	jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false),
)

// itemSize lists every tensor element type with its width in bytes.
var itemSize = map[string]int{
	"bool": 1, "int8": 1, "uint8": 1,
	"int16": 2, "uint16": 2, "float16": 2, "bfloat16": 2,
	"int32": 4, "uint32": 4, "float32": 4,
	"int64": 8, "uint64": 8, "float64": 8,
}

// Body is the decoded form of a signed message body. Data and Meta keep
// their original JSON, so numbers are never rounded through float64.
type Body struct {
	Text    string         `json:"text,omitzero"`
	Data    jsontext.Value `json:"data,omitzero"`
	Parts   []Part         `json:"parts,omitzero"`
	ReplyTo string         `json:"reply_to,omitzero"`
	Accept  *Accept        `json:"accept,omitzero"`
}

// Part is one typed attachment. Exactly one of Text and Bytes is set. Text
// keeps code and documents legible to a model. Bytes carries everything else.
type Part struct {
	Type  string
	Text  string
	Bytes []byte
	Meta  jsontext.Value
}

// Accept is an advisory statement of what the sender can interpret in mail
// addressed to it. A nil list makes no statement. An empty list means none.
type Accept struct {
	Types  []string `json:"types,omitzero"`
	Spaces []string `json:"spaces,omitzero"`
	Langs  []string `json:"langs,omitzero"`
	// Other holds the members this release does not know, as one JSON
	// object in their original order. They are carried, never interpreted.
	Other jsontext.Value `json:",embed"`
}

func (p Part) MarshalJSON() ([]byte, error) {
	w := struct {
		Type  string         `json:"type"`
		Text  string         `json:"text,omitzero"`
		Bytes string         `json:"bytes,omitzero"`
		Meta  jsontext.Value `json:"meta,omitzero"`
	}{p.Type, p.Text, b64.EncodeToString(p.Bytes), p.Meta}
	return json.Marshal(w)
}

// Encode serializes b and checks it against every wire rule.
func (b *Body) Encode() ([]byte, error) {
	raw, err := json.Marshal(b)
	if err != nil || !validBody(raw) {
		return nil, ErrBody
	}
	return raw, nil
}

// ParseBody decodes a body that Seal and Verify would accept.
func ParseBody(raw []byte) (*Body, error) {
	if b, ok := parseBody(raw); ok {
		return b, nil
	}
	return nil, ErrBody
}

func validBody(raw jsontext.Value) bool {
	_, ok := parseBody(raw)
	return ok
}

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
			if !plainNumber(t.String()) {
				return false
			}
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

// plainNumber reports whether a number is spelled in at most MaxNumber
// characters with an exponent below 100000 in magnitude. Outside those
// bounds parsers disagree about a number whose digits offset its exponent.
// Go's is among them: it caps the exponent while reading it, and its exact
// path stops counting digits before the point after the 800th.
func plainNumber(number string) bool {
	_, exponent, _ := strings.Cut(strings.ToLower(number), "e")
	return len(number) <= MaxNumber && len(strings.TrimLeft(exponent, "+-0")) <= 5
}

// text reads a JSON string. Absent, null and other kinds are all refused.
func text(v jsontext.Value) (string, bool) {
	var s string
	if v.Kind() != '"' || json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

// hints reads an optional list of at most 64 strings in one grammar.
func hints(v jsontext.Value, grammar *regexp.Regexp) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	var raw []jsontext.Value
	if v.Kind() != '[' || json.Unmarshal(v, &raw) != nil || len(raw) > maxHints {
		return nil, false
	}
	list := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := text(item)
		if !ok || !grammar.MatchString(s) {
			return nil, false
		}
		list = append(list, s)
	}
	return list, true
}

// others returns the members of a valid JSON object whose names are not
// listed, as an object in the same order, or nil if there are none.
func others(object jsontext.Value, known ...string) jsontext.Value {
	d := jsontext.NewDecoder(bytes.NewReader(object))
	if _, err := d.ReadToken(); err != nil {
		return nil
	}
	var out []byte
	for d.PeekKind() == '"' {
		raw, err := d.ReadValue()
		var name string
		if err != nil || json.Unmarshal(raw, &name) != nil {
			return nil
		}
		raw = bytes.Clone(raw)
		value, err := d.ReadValue()
		if err != nil {
			return nil
		}
		if slices.Contains(known, name) {
			continue
		}
		out = append(append(append(out, ","...), raw...), ':')
		out = append(out, value...)
	}
	if out == nil {
		return nil
	}
	out[0] = '{'
	return append(out, '}')
}

func parseBody(raw jsontext.Value) (*Body, bool) {
	if len(raw) == 0 || len(raw) > MaxBody || !portable(raw) {
		return nil, false
	}
	var w struct {
		Text   jsontext.Value `json:"text"`
		Data   jsontext.Value `json:"data"`
		Parts  jsontext.Value `json:"parts"`
		Reply  jsontext.Value `json:"reply_to"`
		Accept jsontext.Value `json:"accept"`
	}
	if json.Unmarshal(raw, &w, strictJSON) != nil {
		return nil, false
	}
	b := &Body{Data: w.Data}
	var ok bool
	if w.Text != nil {
		if b.Text, ok = text(w.Text); !ok || strings.TrimSpace(b.Text) == "" {
			return nil, false
		}
	}
	if w.Reply != nil {
		if b.ReplyTo, ok = text(w.Reply); !ok || !ValidID(b.ReplyTo) {
			return nil, false
		}
	}
	if w.Accept != nil {
		// Hints may grow. Unknown members here are carried, never interpreted.
		var a map[string]jsontext.Value
		if w.Accept.Kind() != '{' || json.Unmarshal(w.Accept, &a) != nil {
			return nil, false
		}
		b.Accept = &Accept{Other: others(w.Accept, "types", "spaces", "langs")}
		for name, field := range map[string]struct {
			list    *[]string
			grammar *regexp.Regexp
		}{"types": {&b.Accept.Types, mimeRange}, "spaces": {&b.Accept.Spaces, spaceID}, "langs": {&b.Accept.Langs, langTag}} {
			if *field.list, ok = hints(a[name], field.grammar); !ok {
				return nil, false
			}
		}
	}
	if w.Parts != nil {
		var items []struct {
			Type  jsontext.Value `json:"type"`
			Text  jsontext.Value `json:"text"`
			Bytes jsontext.Value `json:"bytes"`
			Meta  jsontext.Value `json:"meta"`
		}
		// Any part needs a summary that every peer can read.
		if b.Text == "" || w.Parts.Kind() != '[' || json.Unmarshal(w.Parts, &items, strictJSON) != nil ||
			len(items) < 1 || len(items) > MaxParts {
			return nil, false
		}
		for _, item := range items {
			p := Part{Meta: item.Meta}
			if p.Type, ok = text(item.Type); !ok || !mimeType.MatchString(p.Type) ||
				(item.Text == nil) == (item.Bytes == nil) || (item.Meta != nil && item.Meta.Kind() != '{') {
				return nil, false
			}
			if item.Text != nil {
				if p.Text, ok = text(item.Text); !ok || p.Text == "" {
					return nil, false
				}
			} else {
				encoded, ok := text(item.Bytes)
				if !ok || encoded == "" {
					return nil, false
				}
				if p.Bytes, ok = decode(encoded); !ok {
					return nil, false
				}
			}
			if p.Type == TensorType {
				if _, ok := p.tensor(); !ok {
					return nil, false
				}
			}
			b.Parts = append(b.Parts, p)
		}
	}
	return b, b.Text != "" || len(b.Data) > 0
}

// Tensor describes a dense array. Space names the coordinate system its
// values live in, such as one model's embedding output. Peers compare the
// name for exact equality. It carries no meaning that the bytes can prove.
type Tensor struct {
	DType string
	Shape []int
	Space string
	Data  []byte
}

// Tensor returns the validated layout of a TensorType part.
func (p Part) Tensor() (*Tensor, error) {
	if t, ok := p.tensor(); ok && p.Type == TensorType {
		return t, nil
	}
	return nil, ErrBody
}

// NewTensor builds a TensorType part. Extra describes how the values were
// produced. Its dtype, shape and space members are replaced.
func NewTensor(dtype string, shape []int, space string, data []byte, extra map[string]any) (Part, error) {
	meta := map[string]any{}
	for k, v := range extra {
		meta[k] = v
	}
	if shape == nil {
		shape = []int{}
	}
	meta["dtype"], meta["shape"] = dtype, shape
	delete(meta, "space")
	if space != "" {
		meta["space"] = space
	}
	raw, err := json.Marshal(meta, json.Deterministic(true))
	if err != nil {
		return Part{}, ErrBody
	}
	p := Part{Type: TensorType, Bytes: data, Meta: raw}
	if _, ok := p.tensor(); !ok {
		return Part{}, ErrBody
	}
	return p, nil
}

// tensor checks everything a receiver needs before allocating or indexing:
// a known element type, a bounded shape that accounts for every byte, and
// values that are finite numbers or strict booleans.
func (p Part) tensor() (*Tensor, bool) {
	var m struct {
		DType jsontext.Value   `json:"dtype"`
		Shape []jsontext.Value `json:"shape"`
		Space jsontext.Value   `json:"space"`
	}
	if p.Bytes == nil || p.Meta == nil || json.Unmarshal(p.Meta, &m) != nil || m.Shape == nil || len(m.Shape) > maxRank {
		return nil, false
	}
	t := &Tensor{Data: p.Bytes, Shape: make([]int, 0, len(m.Shape))}
	var ok bool
	if t.DType, ok = text(m.DType); !ok {
		return nil, false
	}
	size := itemSize[t.DType]
	if size == 0 {
		return nil, false
	}
	if m.Space != nil {
		if t.Space, ok = text(m.Space); !ok || !spaceID.MatchString(t.Space) {
			return nil, false
		}
	}
	count := int64(1)
	for _, dim := range m.Shape {
		var n float64
		// A dimension is any JSON number with an integral value. Bounding
		// each factor by the body limit keeps the product within 64 bits.
		if dim.Kind() != '0' || json.Unmarshal(dim, &n) != nil || n < 1 || n > MaxBody || n != math.Trunc(n) {
			return nil, false
		}
		if count *= int64(n); count > MaxBody {
			return nil, false
		}
		t.Shape = append(t.Shape, int(n))
	}
	if int64(len(p.Bytes)) != count*int64(size) {
		return nil, false
	}
	for i := 0; i < len(p.Bytes); i += size {
		v := p.Bytes[i:]
		switch t.DType {
		case "bool":
			ok = v[0] <= 1
		case "float16":
			ok = binary.LittleEndian.Uint16(v)&0x7c00 != 0x7c00
		case "bfloat16":
			ok = binary.LittleEndian.Uint16(v)&0x7f80 != 0x7f80
		case "float32":
			ok = binary.LittleEndian.Uint32(v)&0x7f800000 != 0x7f800000
		case "float64":
			ok = binary.LittleEndian.Uint64(v)&0x7ff0000000000000 != 0x7ff0000000000000
		default:
			return t, true
		}
		if !ok {
			return nil, false
		}
	}
	return t, true
}
