package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	mp "github.com/jonwiggins/motepost"
)

// Media types for common attachments. Anything else is text/plain when it
// is UTF-8 and application/octet-stream otherwise.
var mediaTypes = map[string]string{
	".py": "text/x-python", ".go": "text/x-go", ".js": "text/javascript", ".mjs": "text/javascript", ".ts": "text/x-typescript",
	".rs": "text/x-rust", ".c": "text/x-c", ".h": "text/x-c", ".cc": "text/x-c++", ".cpp": "text/x-c++", ".java": "text/x-java",
	".rb": "text/x-ruby", ".swift": "text/x-swift", ".kt": "text/x-kotlin", ".sh": "text/x-shellscript", ".sql": "application/sql",
	".diff": "text/x-diff", ".patch": "text/x-diff", ".md": "text/markdown", ".txt": "text/plain", ".log": "text/plain",
	".csv": "text/csv", ".html": "text/html", ".css": "text/css", ".xml": "application/xml", ".json": "application/json",
	".jsonl": "application/jsonl", ".yaml": "application/yaml", ".yml": "application/yaml", ".toml": "application/toml",
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".pdf": "application/pdf", ".wav": "audio/wav", ".mp3": "audio/mpeg", ".zip": "application/zip",
}

var (
	mediaType = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)
	// NumPy writes this header for a plain array. Anything else is refused.
	npyHeader = regexp.MustCompile(`^\{'descr': '([<|][a-z][0-9])', 'fortran_order': False, 'shape': \(([0-9, ]*)\), \}\s*$`)
	npyTypes  = map[string]string{
		"|b1": "bool", "|i1": "int8", "|u1": "uint8", "<i2": "int16", "<u2": "uint16", "<f2": "float16",
		"<i4": "int32", "<u4": "uint32", "<f4": "float32", "<i8": "int64", "<u8": "uint64", "<f8": "float64",
	}
)

const npyMagic = "\x93NUMPY"

// attachment reads a file named by a flag. Errors never repeat the path.
func attachment(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fail("io", "cannot read a file given to --attach or --tensor")
	}
	defer file.Close()
	data, err := input(file, mp.MaxBody)
	if err != nil {
		return nil, fail("too_large", "a file given to --attach or --tensor exceeds the body limit")
	}
	if len(data) == 0 {
		return nil, fail("invalid_body", "a file given to --attach or --tensor is empty")
	}
	return data, nil
}

// compose builds a body from flags, so callers never escape code or encode
// bytes by hand. The result passes the same checks as any other body.
func compose(f map[string]string) (any, error) {
	body := struct {
		Text    string         `json:"text,omitzero"`
		Data    jsontext.Value `json:"data,omitzero"`
		Parts   []mp.Part      `json:"parts,omitzero"`
		ReplyTo string         `json:"reply_to,omitzero"`
		Accept  jsontext.Value `json:"accept,omitzero"`
	}{Text: f["text"], ReplyTo: f["reply-to"]}
	if f["data"] != "" {
		body.Data = jsontext.Value(f["data"])
	}
	if f["accept"] != "" {
		body.Accept = jsontext.Value(f["accept"])
	}
	if f["tensor"] == "" && (f["shape"] != "" || f["space"] != "") {
		return nil, fail("usage", "--shape and --space describe --tensor")
	}
	for _, spec := range repeated(f["attach"]) {
		kind, path, typed := strings.Cut(spec, "=")
		if !typed || !mediaType.MatchString(kind) {
			kind, path = "", spec
		}
		data, err := attachment(path)
		if err != nil {
			return nil, err
		}
		readable := utf8.Valid(data) && !bytes.Contains(data, []byte{0})
		if kind == "" {
			kind = mediaTypes[strings.ToLower(filepath.Ext(path))]
		}
		if kind == "" {
			kind = "application/octet-stream"
			if readable {
				kind = "text/plain"
			}
		}
		// The name is a hint for the peer. The directory stays private.
		name, _ := json.Marshal(object{"name": filepath.Base(path)})
		part := mp.Part{Type: kind, Meta: name}
		if readable {
			part.Text = string(data)
		} else {
			part.Bytes = data
		}
		body.Parts = append(body.Parts, part)
	}
	if spec := f["tensor"]; spec != "" {
		part, err := importTensor(spec, f["shape"], f["space"])
		if err != nil {
			return nil, err
		}
		body.Parts = append(body.Parts, part)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, mp.ErrBody
	}
	if _, err := mp.ParseBody(raw); err != nil {
		if len(raw) > mp.MaxBody {
			return nil, fail("too_large", "body exceeds protocol limit")
		}
		return nil, err
	}
	// At the exact limit, the usual trailing newline would make the
	// output too large to pipe into either profile's seal or send.
	if len(raw) == mp.MaxBody {
		return raw, nil
	}
	return jsontext.Value(raw), nil
}

// importTensor reads a NumPy file, raw little-endian elements when a shape
// is given, or a JSON array of numbers.
func importTensor(spec, dims, space string) (mp.Part, error) {
	dtype, path, typed := strings.Cut(spec, "=")
	if !typed || !slices.Contains(dtypes, dtype) {
		dtype, path = "", spec
	}
	data, err := attachment(path)
	if err != nil {
		return mp.Part{}, err
	}
	var shape []int
	switch {
	case bytes.HasPrefix(data, []byte(npyMagic)):
		if dims != "" || dtype != "" {
			return mp.Part{}, fail("usage", "a .npy file states its own dtype and shape")
		}
		if dtype, shape, data, err = readNpy(data); err != nil {
			return mp.Part{}, err
		}
	case dims != "":
		if dtype == "" {
			return mp.Part{}, fail("usage", "raw elements need --tensor DTYPE=PATH")
		}
		if dims != "scalar" {
			for _, d := range strings.Split(dims, ",") {
				n, err := strconv.Atoi(d)
				if err != nil {
					return mp.Part{}, fail("usage", "expected --shape as comma-separated dimensions such as 2,768, or scalar")
				}
				shape = append(shape, n)
			}
		}
	default:
		if dtype == "" {
			dtype = "float32"
		}
		if strings.HasSuffix(dtype, "float16") {
			// Rounding to 16 bits is left to the caller's numeric library.
			return mp.Part{}, fail("unsupported", "pass "+dtype+" as a .npy file or as raw elements with --shape")
		}
		if shape, data, err = encodeTensor(data, dtype); err != nil {
			return mp.Part{}, err
		}
	}
	return mp.NewTensor(dtype, shape, space, data, nil)
}

var dtypes = []string{"bool", "int8", "uint8", "int16", "uint16", "float16", "bfloat16", "int32", "uint32", "float32", "int64", "uint64", "float64"}

func readNpy(file []byte) (string, []int, []byte, error) {
	bad := fail("invalid_body", "expected a little-endian, C-order .npy array of a supported dtype")
	if len(file) < 12 {
		return "", nil, nil, bad
	}
	start, size := 10, uint64(binary.LittleEndian.Uint16(file[8:]))
	if file[6] > 1 {
		start, size = 12, uint64(binary.LittleEndian.Uint32(file[8:]))
	}
	// Compare before converting. As an int on a 32-bit machine, a large
	// size is negative and would pass a signed check.
	if file[6] < 1 || file[6] > 3 || size > 4096 || uint64(len(file)-start) < size {
		return "", nil, nil, bad
	}
	end := start + int(size)
	m := npyHeader.FindSubmatch(file[start:end])
	if m == nil || npyTypes[string(m[1])] == "" {
		return "", nil, nil, bad
	}
	shape := []int{}
	for _, d := range strings.Split(string(m[2]), ",") {
		if d = strings.TrimSpace(d); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil {
				return "", nil, nil, bad
			}
			shape = append(shape, n)
		}
	}
	return npyTypes[string(m[1])], shape, file[end:], nil
}

func writeNpy(t *mp.Tensor) ([]byte, error) {
	descr := ""
	for d, name := range npyTypes {
		if name == t.DType {
			descr = d
		}
	}
	if descr == "" {
		return nil, fail("unsupported", t.DType+" has no .npy form, use --format raw or json")
	}
	dims := make([]string, len(t.Shape))
	for i, n := range t.Shape {
		dims[i] = strconv.Itoa(n)
	}
	shape := strings.Join(dims, ", ")
	if len(dims) == 1 {
		shape += ","
	}
	header := fmt.Sprintf("{'descr': '%s', 'fortran_order': False, 'shape': (%s), }", descr, shape)
	// NumPy aligns the data to 64 bytes and ends the header with a newline.
	header += strings.Repeat(" ", 63-(10+len(header))%64) + "\n"
	out := append([]byte(npyMagic+"\x01\x00"), byte(len(header)), byte(len(header)>>8))
	return append(append(out, header...), t.Data...), nil
}

// encodeTensor flattens a rectangular JSON array into little-endian elements.
func encodeTensor(raw []byte, dtype string) ([]int, []byte, error) {
	bad := fail("invalid_body", "expected a rectangular JSON array of "+dtype+" values")
	var out bytes.Buffer
	shape, rank := []int{}, -1
	var walk func(v jsontext.Value, depth int) bool
	walk = func(v jsontext.Value, depth int) bool {
		if v.Kind() != '[' {
			if rank == -1 {
				rank = depth
			}
			return depth == rank && encodeElement(&out, strings.TrimSpace(string(v)), dtype) && out.Len() <= mp.MaxBody
		}
		var items []jsontext.Value
		if rank != -1 && depth >= rank || depth >= 8 || json.Unmarshal(v, &items) != nil || len(items) == 0 {
			return false
		}
		if depth == len(shape) {
			shape = append(shape, len(items))
		}
		if shape[depth] != len(items) {
			return false
		}
		for _, item := range items {
			if !walk(item, depth+1) {
				return false
			}
		}
		return true
	}
	if !jsontext.Value(raw).IsValid() || !walk(jsontext.Value(bytes.TrimSpace(raw)), 0) {
		return nil, nil, bad
	}
	return shape, out.Bytes(), nil
}

func encodeElement(out *bytes.Buffer, s, dtype string) bool {
	var bits uint64
	var err error
	width := 0
	// The same bound as a number in a body. Past it the float parser can
	// misplace the decimal point.
	if len(s) > mp.MaxNumber {
		return false
	}
	switch {
	case dtype == "bool":
		if width = 1; s == "true" || s == "1" {
			bits = 1
		} else if s != "false" && s != "0" {
			return false
		}
	case dtype == "float32":
		var f float64
		f, err = strconv.ParseFloat(s, 32)
		bits, width = uint64(math.Float32bits(float32(f))), 4
	case dtype == "float64":
		var f float64
		f, err = strconv.ParseFloat(s, 64)
		bits, width = math.Float64bits(f), 8
	case strings.HasPrefix(dtype, "int"):
		var n int64
		width, _ = strconv.Atoi(dtype[3:])
		n, err = strconv.ParseInt(s, 10, width)
		bits, width = uint64(n), width/8
	case strings.HasPrefix(dtype, "uint"):
		width, _ = strconv.Atoi(dtype[4:])
		bits, err = strconv.ParseUint(s, 10, width)
		width /= 8
	default:
		return false
	}
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], bits)
	out.Write(le[:width])
	return err == nil
}

// decodeTensor returns nested arrays in the tensor's shape.
func decodeTensor(t *mp.Tensor) any {
	size := len(t.Data)
	for _, n := range t.Shape {
		size /= n
	}
	next := 0
	element := func() any {
		v := t.Data[next:]
		next += size
		switch t.DType {
		case "bool":
			return v[0] == 1
		case "int8":
			return int8(v[0])
		case "uint8":
			return v[0]
		case "int16":
			return int16(binary.LittleEndian.Uint16(v))
		case "uint16":
			return binary.LittleEndian.Uint16(v)
		case "int32":
			return int32(binary.LittleEndian.Uint32(v))
		case "uint32":
			return binary.LittleEndian.Uint32(v)
		case "int64":
			return int64(binary.LittleEndian.Uint64(v))
		case "uint64":
			return binary.LittleEndian.Uint64(v)
		case "float16":
			h := binary.LittleEndian.Uint16(v)
			f := math.Ldexp(float64(h&0x3ff|0x400), int(h>>10&0x1f)-25)
			if h>>10&0x1f == 0 {
				f = math.Ldexp(float64(h&0x3ff), -24)
			}
			if h>>15 == 1 {
				f = -f
			}
			return f
		case "bfloat16":
			return math.Float32frombits(uint32(binary.LittleEndian.Uint16(v)) << 16)
		case "float32":
			return math.Float32frombits(binary.LittleEndian.Uint32(v))
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(v))
	}
	var build func(shape []int) any
	build = func(shape []int) any {
		if len(shape) == 0 {
			return element()
		}
		list := make([]any, shape[0])
		for i := range list {
			list[i] = build(shape[1:])
		}
		return list
	}
	return build(t.Shape)
}

// extract lists the parts of a message or body, or returns one part's content.
func extract(f map[string]string, stdin io.Reader) (any, error) {
	raw, err := input(stdin, mp.MaxPacket)
	if err != nil {
		return nil, err
	}
	// Accept the output of open, read or receive as well as a bare body.
	var message struct {
		Body jsontext.Value `json:"body"`
	}
	if json.Unmarshal(raw, &message) == nil && message.Body != nil {
		raw = message.Body
	}
	body, err := mp.ParseBody(raw)
	if err != nil {
		return nil, err
	}
	if f["index"] == "" {
		if f["format"] != "" {
			return nil, fail("usage", "--format needs --index")
		}
		list := []object{}
		for i, p := range body.Parts {
			kind, content := "bytes", p.Bytes
			if content == nil {
				kind, content = "text", []byte(p.Text)
			}
			sum := sha256.Sum256(content)
			entry := object{"index": i, "type": p.Type, "kind": kind, "size": len(content), "sha256": hex.EncodeToString(sum[:])}
			if p.Meta != nil {
				entry["meta"] = p.Meta
			}
			list = append(list, entry)
		}
		return object{"parts": list}, nil
	}
	i, err := strconv.Atoi(f["index"])
	if err != nil || i < 0 || i >= len(body.Parts) {
		return nil, fail("not_found", "no part at this index, list them without --index")
	}
	part := body.Parts[i]
	switch f["format"] {
	case "", "raw":
		if part.Bytes == nil {
			return []byte(part.Text), nil
		}
		return part.Bytes, nil
	case "json", "npy":
		t, err := part.Tensor()
		if err != nil {
			return nil, fail("unsupported", "--format json and npy apply to "+mp.TensorType+" parts")
		}
		if f["format"] == "npy" {
			return writeNpy(t)
		}
		return decodeTensor(t), nil
	}
	return nil, fail("usage", "expected --format raw, json or npy")
}
