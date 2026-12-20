package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mp "github.com/jonwiggins/motepost"
)

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// content returns exactly what a command writes, including any final newline.
func content(t *testing.T, stdin string, args ...string) []byte {
	t.Helper()
	v, err := run(args, strings.NewReader(stdin))
	if err != nil {
		t.Fatal(args, err)
	}
	var out bytes.Buffer
	if err := output(&out, v); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestComposeAtLimit(t *testing.T) {
	t.Setenv("MOTEPOST_HOME", filepath.Join(t.TempDir(), "agent"))
	text := strings.Repeat("x", mp.MaxBody-len(`{"text":""}`))
	body := content(t, "", "body", "--text", text)
	if len(body) != mp.MaxBody || body[len(body)-1] != '}' {
		t.Fatalf("body at limit emitted %d bytes", len(body))
	}
	shorter := content(t, "", "body", "--text", text[1:])
	if len(shorter) != mp.MaxBody || shorter[len(shorter)-1] != '\n' {
		t.Error("body below limit should still end with a newline")
	}
	addr := field(t, execute(t, "", "init"), "address")
	execute(t, string(body), "seal", "--to", addr)
}

func TestComposeAndExtract(t *testing.T) {
	t.Setenv("MOTEPOST_HOME", filepath.Join(t.TempDir(), "agent"))
	code := "def last(xs):\r\n\treturn xs[-1]  # “quoted” \\ \"\n"
	image := []byte("\x89PNG\r\n\x1a\n\x00\xff")
	py, png := write(t, "last.py", []byte(code)), write(t, "dot.PNG", image)
	body := execute(t, "", "body", "--text", "A fix and a picture.", "--attach", py, "--attach", png, "--attach", "text/x-diff="+py,
		"--data", `{"n":1}`, "--reply-to", strings.Repeat("0", 32), "--accept", `{"types":["text/*"],"future":1}`)
	parsed, err := mp.ParseBody([]byte(body))
	if err != nil || len(parsed.Parts) != 3 || parsed.Text != "A fix and a picture." || string(parsed.Data) != `{"n":1}` ||
		parsed.ReplyTo != strings.Repeat("0", 32) || parsed.Accept == nil || parsed.Accept.Types[0] != "text/*" || !strings.Contains(body, `"future":1`) {
		t.Fatal(body, err)
	}
	for i, want := range []mp.Part{{Type: "text/x-python", Text: code}, {Type: "image/png", Bytes: image}, {Type: "text/x-diff", Text: code}} {
		got := parsed.Parts[i]
		if got.Type != want.Type || got.Text != want.Text || !bytes.Equal(got.Bytes, want.Bytes) || !strings.Contains(string(got.Meta), `"name":"`) {
			t.Error(i, got.Type, string(got.Meta))
		}
	}
	if strings.Contains(body, filepath.Dir(py)) {
		t.Error("body reveals a local directory")
	}

	// A sealed and opened message yields the same parts as the bare body.
	addr := field(t, execute(t, "", "init"), "address")
	message := execute(t, execute(t, body, "seal", "--to", addr), "open", "--from", addr)
	for _, in := range []string{body, message} {
		list := execute(t, in, "part")
		if strings.Count(list, `"index"`) != 3 || !strings.Contains(list, `"kind":"bytes"`) || !strings.Contains(list, `"size":10,`) ||
			!strings.Contains(list, `"sha256":"`) || strings.Contains(list, "iVBOR") || strings.Contains(list, "def last") {
			t.Error(list)
		}
		if got := content(t, in, "part", "--index", "0"); string(got) != code {
			t.Errorf("text part changed: %q", got)
		}
		if got := content(t, in, "part", "--index", "1", "--format", "raw"); !bytes.Equal(got, image) {
			t.Errorf("bytes part changed: %q", got)
		}
	}
	if got := execute(t, `{"text":"plain"}`, "part"); got != `{"parts":[]}` {
		t.Error(got)
	}

	// Unknown extensions fall back on the content.
	for name, want := range map[string]string{"notes": "text/plain", "blob": "application/octet-stream"} {
		data := []byte("words\n")
		if name == "blob" {
			data = []byte{0xff, 0, 1}
		}
		if got := execute(t, "", "body", "--text", "x", "--attach", write(t, name, data)); !strings.Contains(got, `"type":"`+want+`"`) {
			t.Error(name, got)
		}
	}
}

func TestTensorCommands(t *testing.T) {
	matrix := write(t, "m.json", []byte(" [[0.25, -0.5], [0.5, 1]]\n"))
	body := execute(t, "", "body", "--text", "Four scores.", "--tensor", matrix, "--space", "example/encoder-v1#embedding")
	parsed, err := mp.ParseBody([]byte(body))
	if err != nil {
		t.Fatal(body, err)
	}
	tensor, err := parsed.Parts[0].Tensor()
	if err != nil || tensor.DType != "float32" || len(tensor.Shape) != 2 || tensor.Shape[0] != 2 || tensor.Shape[1] != 2 ||
		tensor.Space != "example/encoder-v1#embedding" || binary.LittleEndian.Uint32(tensor.Data[4:]) != 0xbf000000 {
		t.Fatal(tensor, err)
	}
	if got := execute(t, body, "part", "--index", "0", "--format", "json"); got != "[[0.25,-0.5],[0.5,1]]" {
		t.Error(got)
	}

	// NumPy writes exactly this file for the same array.
	npy := content(t, body, "part", "--index", "0", "--format", "npy")
	header := "{'descr': '<f4', 'fortran_order': False, 'shape': (2, 2), }"
	want := append([]byte("\x93NUMPY\x01\x00\x76\x00"+header+strings.Repeat(" ", 118-len(header)-1)+"\n"), tensor.Data...)
	if !bytes.Equal(npy, want) || len(npy)-len(tensor.Data) != 128 {
		t.Fatalf("unexpected .npy: %q", npy)
	}
	again := execute(t, "", "body", "--text", "Four scores.", "--tensor", write(t, "m.npy", npy), "--space", "example/encoder-v1#embedding")
	if again != body {
		t.Error(again)
	}
	raw := write(t, "m.bin", tensor.Data)
	if got := execute(t, "", "body", "--text", "Four scores.", "--tensor", "float32="+raw, "--shape", "2,2", "--space", "example/encoder-v1#embedding"); got != body {
		t.Error(got)
	}

	for _, tc := range []struct{ dtype, in, out string }{
		{"float64", "2.5", "2.5"},
		{"float64", "[1e-320, -0.0]", "[1e-320,-0]"},
		{"bool", "[true, false, 1, 0]", "[true,false,true,false]"},
		{"int8", "[-128, 127]", "[-128,127]"},
		{"uint8", "[0, 255]", "[0,255]"},
		{"int16", "[-32768, 32767]", "[-32768,32767]"},
		{"uint16", "[65535]", "[65535]"},
		{"int32", "[[-2147483648], [2147483647]]", "[[-2147483648],[2147483647]]"},
		{"uint32", "[1, 15339, 4294967295]", "[1,15339,4294967295]"},
		{"int64", "[-9223372036854775808, 9223372036854775807]", "[-9223372036854775808,9223372036854775807]"},
		{"uint64", "[18446744073709551615]", "[18446744073709551615]"},
		{"float32", "[[[[[[[[1]]]]]]]]", "[[[[[[[[1]]]]]]]]"},
	} {
		made := execute(t, "", "body", "--text", "x", "--tensor", tc.dtype+"="+write(t, "t.json", []byte(tc.in)))
		if got := execute(t, made, "part", "--index", "0", "--format", "json"); got != tc.out {
			t.Error(tc.dtype, tc.in, got)
		}
		// Every dtype that NumPy has survives a round trip through .npy.
		file := write(t, "t.npy", content(t, made, "part", "--index", "0", "--format", "npy"))
		if got := execute(t, "", "body", "--text", "x", "--tensor", file); got != made {
			t.Error(tc.dtype, got)
		}
	}

	// Sixteen-bit floats arrive as raw elements and decode exactly.
	halves := write(t, "h.bin", []byte{0x00, 0x3c, 0x01, 0x00, 0x00, 0xc0, 0xff, 0x7b})
	made := execute(t, "", "body", "--text", "x", "--tensor", "float16="+halves, "--shape", "4")
	if got := execute(t, made, "part", "--index", "0", "--format", "json"); got != "[1,5.960464477539063e-8,-2,65504]" {
		t.Error(got)
	}
	made = execute(t, "", "body", "--text", "x", "--tensor", "bfloat16="+write(t, "b.bin", []byte{0x80, 0x3f, 0x00, 0xc0}), "--shape", "2")
	if got := execute(t, made, "part", "--index", "0", "--format", "json"); got != "[1,-2]" {
		t.Error(got)
	}
	scalar := execute(t, "", "body", "--text", "x", "--tensor", "uint8="+write(t, "s.bin", []byte{7}), "--shape", "scalar")
	if got := execute(t, scalar, "part", "--index", "0", "--format", "json"); got != "7" || !strings.Contains(scalar, `"shape":[]`) {
		t.Error(got, scalar)
	}
}

func TestContentErrors(t *testing.T) {
	text := write(t, "a.txt", []byte("a"))
	array := write(t, "a.json", []byte("[1,2]"))
	npy := func(header string, data string) string {
		header += strings.Repeat(" ", 63-(10+len(header))%64) + "\n"
		return write(t, "x.npy", []byte("\x93NUMPY\x01\x00"+string([]byte{byte(len(header)), byte(len(header) >> 8)})+header+data))
	}
	tensor := `{"text":"t","parts":[{"type":"application/vnd.motepost.tensor","bytes":"AQI","meta":{"dtype":"bfloat16","shape":[1]}}]}`
	for _, tc := range []struct {
		args  []string
		input string
		code  string
	}{
		{[]string{"body"}, "", "invalid_body"},
		{[]string{"body", "--text", " "}, "", "invalid_body"},
		{[]string{"body", "--attach", text}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--text", "b"}, "", "usage"},
		{[]string{"body", "--text", "a", "--data", "{"}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--reply-to", "r_" + strings.Repeat("0", 32)}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--accept", `["text/*"]`}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--space", "x"}, "", "usage"},
		{[]string{"body", "--text", "a", "--shape", "2"}, "", "usage"},
		{[]string{"body", "--text", "a", "--attach", filepath.Join(t.TempDir(), "SecretPayload")}, "", "io"},
		{[]string{"body", "--text", "a", "--attach", write(t, "empty", nil)}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--attach", write(t, "big", bytes.Repeat([]byte("x"), mp.MaxBody+1))}, "", "too_large"},
		{[]string{"body", "--text", "a", "--attach", write(t, "full", bytes.Repeat([]byte("x"), mp.MaxBody))}, "", "too_large"},
		{[]string{"body", "--text", "a", "--attach", "application/vnd.motepost.tensor=" + text}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", array, "--shape", "2"}, "", "usage"},
		{[]string{"body", "--text", "a", "--tensor", "float32=" + array, "--shape", "two"}, "", "usage"},
		{[]string{"body", "--text", "a", "--tensor", "float32=" + array, "--shape", "3"}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", "float16=" + array}, "", "unsupported"},
		{[]string{"body", "--text", "a", "--tensor", array, "--space", "a b"}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "r.json", []byte("[[1,2],[3]]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "d.json", []byte("[1,[2]]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "e.json", []byte("[]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "o.json", []byte("[1e39]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "n.json", []byte("[NaN]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "s.json", []byte(`["1"]`))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "9.json", []byte("[[[[[[[[[1]]]]]]]]]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", "int8=" + write(t, "f.json", []byte("[1.0]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", "uint8=" + write(t, "u.json", []byte("[256]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", "uint8=" + write(t, "m.json", []byte("[-1]"))}, "", "invalid_body"},
		// One spelled with more than 800 characters. This is 9007199254740993 and a little. Go's parser reads it as 9.007e-221.
		{[]string{"body", "--text", "a", "--tensor", "float64=" + write(t, "long.json", []byte("[9007199254740993"+strings.Repeat("0", 19)+"1"+strings.Repeat("0", 1000)+"e-1020]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "long0.json", []byte("[0."+strings.Repeat("0", 799)+"]"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", npy("{'descr': '>i4', 'fortran_order': False, 'shape': (1,), }", "\x00\x00\x00\x01")}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", npy("{'descr': '<i4', 'fortran_order': True, 'shape': (1,), }", "\x01\x00\x00\x00")}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", npy("{'descr': '|O', 'fortran_order': False, 'shape': (1,), }", "\x80\x04N.")}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", npy("{'descr': '<i4', 'fortran_order': False, 'shape': (2,), }", "\x01\x00\x00\x00")}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", "int32=" + npy("{'descr': '<i4', 'fortran_order': False, 'shape': (1,), }", "\x01\x00\x00\x00")}, "", "usage"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "short.npy", []byte("\x93NUMPY\x01\x00\xff\xff"))}, "", "invalid_body"},
		// A version 2 header states its size in four bytes. These sizes are negative as a 32-bit int.
		{[]string{"body", "--text", "a", "--tensor", write(t, "huge.npy", []byte("\x93NUMPY\x02\x00\xff\xff\xff\xff{'descr': '<i4', 'fortran_order': False, 'shape': (1,), }\n\x01\x00\x00\x00"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "sign.npy", []byte("\x93NUMPY\x02\x00\x00\x00\x00\x80{'descr': '<i4', 'fortran_order': False, 'shape': (1,), }\n\x01\x00\x00\x00"))}, "", "invalid_body"},
		{[]string{"body", "--text", "a", "--tensor", write(t, "wrap.npy", []byte("\x93NUMPY\x03\x00\xf8\xff\xff\xff{'descr': '<i4', 'fortran_order': False, 'shape': (1,), }\n\x01\x00\x00\x00"))}, "", "invalid_body"},
		{[]string{"part"}, `{"SecretPayload":1}`, "invalid_body"},
		{[]string{"part"}, `{"body":{"SecretPayload":1}}`, "invalid_body"},
		{[]string{"part", "--format", "json"}, tensor, "usage"},
		{[]string{"part", "--index", "1"}, tensor, "not_found"},
		{[]string{"part", "--index", "-1"}, tensor, "not_found"},
		{[]string{"part", "--index", "0", "--format", "csv"}, tensor, "usage"},
		{[]string{"part", "--index", "0", "--format", "npy"}, tensor, "unsupported"},
		{[]string{"part", "--index", "0", "--format", "json"}, `{"text":"t","parts":[{"type":"text/plain","text":"x"}]}`, "unsupported"},
		{[]string{"part"}, strings.Repeat(" ", mp.MaxPacket+1), "too_large"},
	} {
		_, err := run(tc.args, strings.NewReader(tc.input))
		f := classify(err)
		if err == nil || f.Code != tc.code || strings.Contains(f.Message, "SecretPayload") || strings.Contains(f.Message, os.TempDir()) {
			t.Error(tc.args, tc.code, err, f.Code)
		}
	}
}
