package motepost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The corpus is the shared contract for every implementation. This file is
// its only author. Run MOTEPOST_UPDATE=1 go test -run TestCorpus . after
// changing a case, then review the diff of interop/corpus.json.
const corpusPath = "interop/corpus.json"

type gen struct {
	Prefix string `json:"prefix"`
	Fill   string `json:"fill"`
	Count  int    `json:"count"`
	Suffix string `json:"suffix"`
}

type bodyCase struct {
	Note  string `json:"note"`
	Body  string `json:"body,omitzero"`
	B64   string `json:"body_b64,omitzero"`
	Gen   *gen   `json:"gen,omitzero"`
	Valid bool   `json:"valid"`
}

func (c bodyCase) bytes() []byte {
	switch {
	case c.Gen != nil:
		return []byte(c.Gen.Prefix + strings.Repeat(c.Gen.Fill, c.Gen.Count) + c.Gen.Suffix)
	case c.B64 != "":
		raw, _ := decode(c.B64)
		return raw
	}
	return []byte(c.Body)
}

type addressCase struct {
	Note    string `json:"note"`
	Address string `json:"address"`
	Valid   bool   `json:"valid"`
}

type packetCase struct {
	Note   string `json:"note"`
	Now    int64  `json:"now"`
	Result string `json:"result"`
	Signed string `json:"signed_json,omitzero"`
	Packet string `json:"packet"`
	// Pin is the sender address to pin when it is not the fixture sender's.
	Pin string `json:"pin,omitzero"`
}

type corpus struct {
	About     string         `json:"about"`
	Clock     int64          `json:"clock"`
	Sender    jsontext.Value `json:"sender"`
	Recipient jsontext.Value `json:"recipient"`
	Addresses []addressCase  `json:"addresses"`
	Bodies    []bodyCase     `json:"bodies"`
	Packets   []packetCase   `json:"packets"`
}

// ordered visits a case table by note, so the corpus is reproducible.
func ordered(m map[string]string) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, note := range slices.Sorted(maps.Keys(m)) {
			if !yield(note, m[note]) {
				return
			}
		}
	}
}

func le(values ...any) string {
	var b bytes.Buffer
	for _, v := range values {
		binary.Write(&b, binary.LittleEndian, v)
	}
	return b64.EncodeToString(b.Bytes())
}

func tensor(dtype, shape, data string) string {
	return fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":%q,"meta":{"dtype":%q,"shape":%s}}]}`, TensorType, data, dtype, shape)
}

func partsOf(n int) string {
	return `{"text":"many","parts":[` + strings.TrimSuffix(strings.Repeat(`{"type":"text/plain","text":"x"},`, n), ",") + `]}`
}

func listOf(n int, item string) string {
	return "[" + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + "]"
}

func bodyCases() []bodyCase {
	var cases []bodyCase
	add := func(valid bool, note, body string) {
		c := bodyCase{Note: note, Valid: valid}
		// Keep byte-exact inputs out of JSON strings, which cannot hold them.
		if !utf8.ValidString(body) || strings.ContainsRune(body, '\ufeff') {
			c.B64 = b64.EncodeToString([]byte(body))
		} else {
			c.Body = body
		}
		cases = append(cases, c)
	}
	ok := func(note, body string) { add(true, note, body) }
	no := func(note, body string) { add(false, note, body) }
	big := func(valid bool, note, prefix, fill string, count int, suffix string) {
		cases = append(cases, bodyCase{Note: note, Valid: valid, Gen: &gen{prefix, fill, count, suffix}})
	}
	f32 := tensor("float32", "[2]", le(float32(0.25), float32(-0.5)))

	ok("text only", `{"text":"hello"}`)
	ok("text and data, any language", `{"text":"こんにちは 🔭","data":{"answer":42,"cost":0.015}}`)
	ok("data may be null", `{"data":null}`)
	ok("data may be false", `{"data":false}`)
	ok("data may be zero", `{"data":0}`)
	ok("data may be an empty string", `{"data":""}`)
	ok("data may be an empty array", `{"data":[]}`)
	ok("data may be an empty object", `{"data":{}}`)
	ok("largest safe integer", `{"data":[true,false,0,1.5e4,9007199254740991,-9007199254740991]}`)
	ok("a fraction that rounds to the largest safe integer", `{"data":9007199254740991.4}`)
	ok("underflow rounds to zero", `{"data":1e-400}`)
	ok("negative zero", `{"data":-0}`)
	ok("exponent with leading zeros", `{"data":[1e0000000001,5E-000000,0e99999]}`)
	ok("exponent forms", `{"data":[1E3,1e+3,1e-3,0.0]}`)
	ok("exponents of five digits", `{"data":[1e-99999,0E+99999,-0e-99999,1e-0000099999]}`)
	ok("surrounding JSON whitespace", " \t\r\n{ \"text\" : \"padded\" } \n")
	ok("reply to a message ID", `{"text":"hello","reply_to":"00112233445566778899aabbccddeeff"}`)
	ok("U+FEFF is not whitespace", `{"text":"\ufeff"}`)
	ok("U+001C is not whitespace", `{"text":"\u001c"}`)
	ok("U+200B is not whitespace", `{"text":"\u200b"}`)
	ok("escaped member name", `{"te\u0078t":"x"}`)
	ok("escaped surrogate pair", `{"text":"\ud83d\ude00"}`)
	ok("escaped control characters in a string", `{"text":"a\u0000b\tc"}`)
	ok("empty member name under data", `{"data":{"":1}}`)
	ok("member named __proto__", `{"data":{"__proto__":{"a":1}}}`)
	big(true, "32 nested containers", `{"data":`+strings.Repeat("[", 31), "", 0, "0"+strings.Repeat("]", 31)+"}")
	big(true, "largest body", `{"text":"`, "x", MaxBody-11, `"}`)

	ok("code as a text part", `{"text":"A fix.","parts":[{"type":"text/x-python","text":"print(1)\n"}]}`)
	ok("text part with meta", `{"text":"One file.","parts":[{"type":"text/x-go","text":"package main\n","meta":{"path":"main.go"}}]}`)
	ok("text part of only whitespace", `{"text":"A blank line.","parts":[{"type":"text/plain","text":"\n"}]}`)
	ok("text part with any media type", `{"text":"x","parts":[{"type":"image/svg+xml","text":"<svg/>"}]}`)
	ok("bytes part", `{"text":"vector","parts":[{"type":"application/octet-stream","bytes":"AQI","meta":{"shape":[2]}}]}`)
	ok("empty meta", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ","meta":{}}]}`)
	ok("text and bytes parts together", `{"text":"x","data":1,"parts":[{"type":"text/x-diff","text":"--- a\n+++ b\n"},{"type":"image/png","bytes":"iVBORw"}]}`)
	ok("16 parts", partsOf(16))
	ok("float32 tensor", f32)
	ok("tensor with a space and extra meta", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":%q,"meta":{"dtype":"float32","shape":[1,2],"space":"nomic-ai/nomic-embed-text-v1.5#embedding","normalized":true}}]}`, TensorType, le(float32(1), float32(0))))
	ok("rank 0 tensor", tensor("float32", "[]", le(float32(1))))
	ok("rank 8 tensor", tensor("uint8", "[1,1,1,1,1,1,1,2]", le(uint8(1), uint8(2))))
	ok("integral shape written as a fraction", tensor("uint8", "[2.0,1e0]", le(uint8(1), uint8(2))))
	ok("uint8 tensor", tensor("uint8", "[3]", le(uint8(1), uint8(2), uint8(255))))
	ok("int8 tensor", tensor("int8", "[1]", le(int8(-128))))
	ok("int16 tensor", tensor("int16", "[1]", le(int16(-2))))
	ok("uint16 tensor", tensor("uint16", "[1]", le(uint16(65535))))
	ok("int32 tensor", tensor("int32", "[1]", le(int32(-2))))
	ok("uint32 token IDs", tensor("uint32", "[3]", le(uint32(1), uint32(15339), uint32(4294967295))))
	ok("int64 tensor", tensor("int64", "[1]", le(int64(math.MinInt64))))
	ok("uint64 tensor", tensor("uint64", "[1]", le(uint64(math.MaxUint64))))
	ok("bool tensor", tensor("bool", "[2]", le(uint8(0), uint8(1))))
	ok("float16 tensor, largest finite", tensor("float16", "[2]", le(uint16(0x3c00), uint16(0x7bff))))
	ok("bfloat16 tensor, largest finite", tensor("bfloat16", "[2]", le(uint16(0x3f80), uint16(0x7f7f))))
	ok("float64 tensor with subnormal and negative zero", tensor("float64", "[3]", le(1.0, math.SmallestNonzeroFloat64, math.Copysign(0, -1))))
	ok("float32 largest finite", tensor("float32", "[1]", le(float32(math.MaxFloat32))))
	ok("empty accept", `{"text":"hi","accept":{}}`)
	ok("accept with every hint", `{"text":"hi","accept":{"types":["text/*","application/vnd.motepost.tensor","*/*"],"spaces":["nomic-ai/nomic-embed-text-v1.5#embedding","a"],"langs":["en","pt-BR","zh-Hant-TW"]}}`)
	ok("accept nothing beyond text", `{"data":1,"accept":{"types":[],"spaces":[],"langs":[]}}`)
	ok("unknown accept member is carried", `{"text":"hi","accept":{"future":{"x":[1]},"types":["a/b"]}}`)
	ok("64 hints", `{"text":"hi","accept":{"langs":`+listOf(64, `"en"`)+`}}`)

	no("empty object", `{}`)
	no("null", `null`)
	no("array", `[]`)
	no("string", `"text"`)
	no("number", `1`)
	no("empty input", ``)
	no("whitespace only", ` `)
	no("null text", `{"text":null}`)
	no("empty text", `{"text":""}`)
	no("text of one space", `{"text":" "}`)
	no("numeric text", `{"text":5}`)
	no("text of U+0085 only", `{"text":"\u0085"}`)
	no("text of Unicode spaces only", `{"text":"\u00a0\u1680\u2000\u200a\u2028\u2029\u202f\u205f\u3000\u000b\u000c"}`)
	no("accept alone", `{"accept":{}}`)
	no("reply alone", `{"reply_to":"00112233445566778899aabbccddeeff"}`)
	no("uppercase member", `{"data":1,"TEXT":"x"}`)
	no("capitalized member", `{"Text":"x"}`)
	no("unknown member", `{"data":1,"extra":true}`)
	no("duplicate member", `{"data":1,"data":2}`)
	no("duplicate member after unescaping", `{"data":{"a":1,"\u0061":2}}`)
	no("duplicate nested deep", `{"data":[{"k":{"x":1,"x":1}}]}`)
	no("duplicate member named __proto__", `{"data":{"__proto__":1,"__proto__":2}}`)
	no("unpaired high surrogate", `{"data":"\ud800"}`)
	no("unpaired low surrogate", `{"data":"\udc00"}`)
	no("reversed surrogates", `{"data":"\udc00\ud800"}`)
	no("unpaired surrogate in a member name", `{"data":{"\ud800":1}}`)
	no("invalid UTF-8", "{\"text\":\"\xff\"}")
	no("overlong UTF-8", "{\"text\":\"\xc0\xaf\"}")
	no("UTF-8 encoded surrogate", "{\"text\":\"\xed\xa0\x80\"}")
	no("byte order mark", "\ufeff{\"text\":\"x\"}")
	no("integer above the safe range", `{"data":9007199254740992}`)
	no("integer below the safe range", `{"data":-9007199254740992}`)
	no("fraction that rounds above the safe range", `{"data":9007199254740991.5}`)
	no("overflow", `{"data":1e900}`)
	no("negative overflow", `{"data":-1e900}`)
	no("zero with an exponent of 100000", `{"data":0e100000}`)
	no("exponent of -100000", `{"data":1e-100000}`)
	no("exponent of 100000 behind leading zeros", `{"data":0e+000100000}`)
	no("leading zero", `{"data":01}`)
	no("missing integer part", `{"data":.5}`)
	no("missing fraction", `{"data":1.}`)
	no("plus sign", `{"data":+1}`)
	no("NaN", `{"data":NaN}`)
	no("Infinity", `{"data":Infinity}`)
	no("hexadecimal", `{"data":0x10}`)
	no("second value", `{"data":1}{}`)
	no("trailing text", `{"data":1} x`)
	no("trailing comma in object", `{"data":1,}`)
	no("trailing comma in array", `{"data":[1,]}`)
	no("single quotes", `{'data':1}`)
	no("unquoted name", `{data:1}`)
	no("raw newline in a string", "{\"data\":\"a\nb\"}")
	no("raw tab in a string", "{\"data\":\"a\tb\"}")
	no("unknown escape", `{"data":"\x41"}`)
	no("short unicode escape", `{"data":"\u12"}`)
	no("truncated", `{"data":`)
	no("comment", `{"data":1}//x`)
	no("uppercase literal", `{"data":True}`)
	no("form feed as whitespace", "{\"data\":1}\f")
	no("malformed reply", `{"text":"hi","reply_to":"bad"}`)
	no("uppercase reply", `{"text":"hi","reply_to":"00112233445566778899AABBCCDDEEFF"}`)
	no("reply ending in a line feed", `{"text":"hi","reply_to":"00112233445566778899aabbccddeeff\n"}`)
	no("short reply", `{"text":"hi","reply_to":"00112233445566778899aabbccddeef"}`)
	no("null reply", `{"text":"hi","reply_to":null}`)
	no("relay handle as reply", `{"text":"hi","reply_to":"r_00112233445566778899aabbccddeeff"}`)
	no("no parts", `{"text":"hi","parts":[]}`)
	no("null parts", `{"text":"hi","parts":null}`)
	no("parts as object", `{"text":"hi","parts":{}}`)
	no("parts without text", `{"data":1,"parts":[{"type":"a/b","bytes":"YQ"}]}`)
	no("17 parts", partsOf(17))
	no("null part", `{"text":"x","parts":[null]}`)
	no("string part", `{"text":"x","parts":["a"]}`)
	no("padded bytes", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ=="}]}`)
	no("nonzero trailing bits", `{"text":"x","parts":[{"type":"a/b","bytes":"YR"}]}`)
	no("impossible base64 length", `{"text":"x","parts":[{"type":"a/b","bytes":"Y"}]}`)
	no("standard alphabet", `{"text":"x","parts":[{"type":"a/b","bytes":"+/8"}]}`)
	no("space in bytes", `{"text":"x","parts":[{"type":"a/b","bytes":"Y Q"}]}`)
	no("newline in bytes", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ\n"}]}`)
	no("empty bytes", `{"text":"x","parts":[{"type":"a/b","bytes":""}]}`)
	no("null bytes", `{"text":"x","parts":[{"type":"a/b","bytes":null}]}`)
	no("type without a slash", `{"text":"x","parts":[{"type":"x","bytes":"YQ"}]}`)
	no("uppercase type", `{"text":"x","parts":[{"type":"Text/Plain","text":"x"}]}`)
	no("type with a parameter", `{"text":"x","parts":[{"type":"text/plain;charset=utf-8","text":"x"}]}`)
	no("type ending in a line feed", `{"text":"x","parts":[{"type":"text/plain\n","text":"x"}]}`)
	no("type with a wildcard", `{"text":"x","parts":[{"type":"text/*","text":"x"}]}`)
	no("missing type", `{"text":"x","parts":[{"text":"x"}]}`)
	no("null type", `{"text":"x","parts":[{"type":null,"text":"x"}]}`)
	no("null meta", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ","meta":null}]}`)
	no("array meta", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ","meta":[]}]}`)
	no("unknown part member", `{"text":"x","parts":[{"type":"a/b","bytes":"YQ","name":"f"}]}`)
	no("part with text and bytes", `{"text":"x","parts":[{"type":"a/b","text":"a","bytes":"YQ"}]}`)
	no("part with neither text nor bytes", `{"text":"x","parts":[{"type":"a/b","meta":{}}]}`)
	no("empty part text", `{"text":"x","parts":[{"type":"text/plain","text":""}]}`)
	no("null part text", `{"text":"x","parts":[{"type":"text/plain","text":null}]}`)
	no("numeric part text", `{"text":"x","parts":[{"type":"text/plain","text":5}]}`)
	no("part text with null bytes member", `{"text":"x","parts":[{"type":"text/plain","text":"a","bytes":null}]}`)
	big(false, "33 nested containers", `{"data":`+strings.Repeat("[", 32), "", 0, "0"+strings.Repeat("]", 32)+"}")
	// A number is spelled in at most 800 characters. The value is 1 in the
	// first four, and digits offset the exponent in each.
	big(true, "number of 800 characters: 1, 794 zeros, e-794", `{"data":1`, "0", 794, `e-794}`)
	big(false, "number of 801 characters: 1, 795 zeros, e-795", `{"data":1`, "0", 795, `e-795}`)
	big(true, "number of 800 characters: 0., 793 zeros, 1e794", `{"data":0.`, "0", 793, `1e794}`)
	big(false, "number of 801 characters: 0., 794 zeros, 1e795", `{"data":0.`, "0", 794, `1e795}`)
	big(true, "number of 800 characters that rounds to zero", `{"data":0.`, "0", 797, `1}`)
	big(false, "number of 801 characters that rounds to zero", `{"data":0.`, "0", 798, `1}`)
	big(true, "negative number of 800 characters", `{"data":-0.`, "0", 796, `1}`)
	big(false, "negative number of 801 characters", `{"data":-0.`, "0", 797, `1}`)
	big(false, "integer of 800 digits", `{"data":1`, "0", 799, `}`)
	// Within the limit, every digit still counts toward the rounding.
	big(false, "800 characters just above the midpoint over the safe range", `{"data":9007199254740991.5`, "0", 781, `1}`)
	big(true, "800 characters just below the midpoint over the safe range", `{"data":9007199254740991.4`, "9", 782, `}`)
	big(true, "800 characters just above the midpoint under the largest safe integer", `{"data":9007199254740990.5`, "0", 781, `1}`)
	big(true, "largest safe integer behind 777 leading zeros", `{"data":0.`, "0", 777, `9007199254740991e793}`)
	big(false, "one above the largest safe integer behind 777 leading zeros", `{"data":0.`, "0", 777, `9007199254740992e793}`)
	// The value is 9007199254740993 and a little. A parser that stops
	// counting digits before the point after the 800th reads almost zero.
	big(false, "1035 digits before the point brought back by e-1019", `{"data":90071992547409930000000000000000001`, "0", 1000, `e-1019}`)
	// These two were valid before the length rule, with the value 1.
	big(false, "exponent of 99999 offset by 99998 leading zeros", `{"data":0.`, "0", 99998, `1e99999}`)
	big(false, "exponent of -99999 offset by 99999 trailing zeros", `{"data":1`, "0", 99999, `e-99999}`)
	big(false, "one byte over the largest body", `{"text":"`, "x", MaxBody-10, `"}`)

	no("tensor as text", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"text":"[1,2]","meta":{"dtype":"uint8","shape":[2]}}]}`, TensorType))
	no("tensor without meta", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":"AQI"}]}`, TensorType))
	no("tensor without dtype", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":"AQI","meta":{"shape":[2]}}]}`, TensorType))
	no("tensor without shape", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":"AQI","meta":{"dtype":"uint8"}}]}`, TensorType))
	no("null shape", tensor("uint8", "null", "AQI"))
	no("scalar shape", tensor("uint8", "2", "AQI"))
	no("zero dimension", tensor("uint8", "[0]", "AQI"))
	no("zero dimension among others", tensor("uint8", "[2,0]", "AQI"))
	no("negative dimension", tensor("uint8", "[-2]", "AQI"))
	no("fractional dimension", tensor("uint8", "[1.5]", "AQ"))
	no("string dimension", tensor("uint8", `["2"]`, "AQI"))
	no("nested shape", tensor("uint8", "[[2]]", "AQI"))
	no("rank 9", tensor("uint8", "[1,1,1,1,1,1,1,1,2]", "AQI"))
	no("shape too small for the bytes", tensor("uint8", "[1]", "AQI"))
	no("shape too large for the bytes", tensor("uint8", "[3]", "AQI"))
	no("bytes not a multiple of the element size", tensor("float32", "[1]", le(uint8(1), uint8(2), uint8(3))))
	no("element count beyond any body", tensor("uint8", "[262144,262144]", "AQI"))
	no("product that wraps 64 bits", tensor("uint8", "[65536,65536,65536,65536]", "AQI"))
	no("dimension beyond the body limit", tensor("uint8", "[9007199254740991]", "AQI"))
	no("unknown dtype", tensor("float128", "[1]", le(uint64(0), uint64(0))))
	no("abbreviated dtype", tensor("f32", "[1]", le(float32(1))))
	no("uppercase dtype", tensor("FLOAT32", "[1]", le(float32(1))))
	no("dtype ending in a line feed", tensor("float32\n", "[1]", le(float32(1))))
	no("null dtype", strings.Replace(tensor("x", "[1]", "AQ"), `"x"`, `null`, 1))
	no("float32 NaN", tensor("float32", "[2]", le(float32(1), uint32(0x7fc00000))))
	no("float32 infinity", tensor("float32", "[1]", le(uint32(0x7f800000))))
	no("float32 negative infinity", tensor("float32", "[1]", le(uint32(0xff800000))))
	no("float16 infinity", tensor("float16", "[1]", le(uint16(0x7c00))))
	no("float16 NaN", tensor("float16", "[1]", le(uint16(0xfe01))))
	no("bfloat16 infinity", tensor("bfloat16", "[1]", le(uint16(0x7f80))))
	no("float64 NaN", tensor("float64", "[1]", le(math.NaN())))
	no("float64 infinity", tensor("float64", "[1]", le(math.Inf(-1))))
	no("bool other than 0 or 1", tensor("bool", "[2]", le(uint8(1), uint8(2))))
	for note, space := range ordered(map[string]string{
		"space with whitespace": `"a b"`, "empty space": `""`, "numeric space": `5`, "null space": `null`, "space ending in a line feed": `"a/b\n"`,
		"space starting with punctuation": `"#x"`, "space with a quote": `"a\"b"`, "non-ASCII space": `"modèle"`,
		"space of 201 characters": `"` + strings.Repeat("a", 201) + `"`,
	}) {
		no(note, fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":"AQ","meta":{"dtype":"uint8","shape":[1],"space":%s}}]}`, TensorType, space))
	}
	ok("space of 200 characters", fmt.Sprintf(`{"text":"t","parts":[{"type":%q,"bytes":"AQ","meta":{"dtype":"uint8","shape":[1],"space":%q}}]}`, TensorType, strings.Repeat("a", 200)))

	for note, accept := range ordered(map[string]string{
		"accept as array": `[]`, "null accept": `null`, "accept as string": `"text/plain"`,
		"types as string": `{"types":"text/plain"}`, "null types": `{"types":null}`, "uppercase accepted type": `{"types":["TEXT/plain"]}`,
		"accepted type without a slash": `{"types":["text"]}`, "numeric accepted type": `{"types":[5]}`,
		"wildcard type with a subtype": `{"types":["*/plain"]}`, "65 hints": `{"types":` + listOf(65, `"a/b"`) + `}`,
		"accepted space with whitespace": `{"spaces":["a b"]}`, "one-letter language": `{"langs":["e"]}`,
		"language with an underscore": `{"langs":["en_US"]}`, "empty language": `{"langs":[""]}`,
		"language ending in a line feed": `{"langs":["en\n"]}`, "accepted type ending in a line feed": `{"types":["text/*\n"]}`,
		"accepted space ending in a line feed": `{"spaces":["a/b\n"]}`,
	}) {
		no(note, `{"text":"hi","accept":`+accept+`}`)
	}
	return cases
}

func addressCases(valid ...string) []addressCase {
	var cases []addressCase
	for i, a := range valid {
		cases = append(cases, addressCase{fmt.Sprintf("valid %d", i+1), a, true})
	}
	a := valid[0]
	for note, s := range ordered(map[string]string{
		"empty": "", "one character short": a[:89], "one character long": a + "A", "wrong prefix": "mp2_" + a[4:],
		"dot instead of underscore": "mp1." + a[4:], "uppercase prefix": "MP1_" + a[4:], "padding": a[:88] + "==",
		"standard alphabet": "mp1_" + strings.Repeat("+", 86), "nonzero trailing bits": a[:89] + "B",
		"embedded newline": a[:50] + "\n" + a[51:], "leading space": " " + a[:89],
	}) {
		cases = append(cases, addressCase{note, s, false})
	}

	// Three separate questions about a key. Is its coordinate canonical, that
	// is below the field prime? Does it have low order? Is it a curve point at
	// all? An address answers the first two by comparing bytes. The third is
	// left to signature verification, which no off-curve key can pass.
	// A coordinate is 32 little-endian bytes. In a signing key the top bit is
	// the sign of x and no part of the coordinate.
	raw, _ := decode(a[4:])
	coordinate := func(hexadecimal string, top byte) []byte {
		k, err := hex.DecodeString(hexadecimal)
		if err != nil || len(k) != 32 {
			panic("bad coordinate")
		}
		k[31] |= top
		return k
	}
	small := func(n byte) string { return fmt.Sprintf("%02x%062x", n, 0) }
	const (
		prime   = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
		primeUp = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
		largest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
		below   = "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	)
	signing := func(valid bool, note string, k []byte) {
		cases = append(cases, addressCase{note, "mp1_" + b64.EncodeToString(append(k, raw[32:]...)), valid})
	}
	encryption := func(valid bool, note string, k []byte) {
		cases = append(cases, addressCase{note, "mp1_" + b64.EncodeToString(append(bytes.Clone(raw[:32]), k...)), valid})
	}
	other := bytes.Clone(raw[:32])
	other[31] ^= 0x80
	signing(true, "signing key with the other sign of x", other)
	if onCurve(coordinate(small(2), 0)) || !onCurve(coordinate(small(3), 0)) || !onCurve(raw[:32]) {
		panic("the notes below name the wrong coordinates")
	}
	for _, top := range []byte{0, 0x80} {
		bit := fmt.Sprintf(", sign bit %d", top>>7)
		// Canonical and not of low order. Whether it is a point is not an address question.
		signing(true, "signing key off the curve, y = 2"+bit, coordinate(small(2), top))
		signing(true, "signing key on the curve, y = 3"+bit, coordinate(small(3), top))
		signing(true, "signing key coordinate two below the field prime"+bit, coordinate(below, top))
		// Low order: five coordinates. With the sign bit they make eight points
		// and two encodings that no point has but lenient decoders accept.
		for i, name := range []string{"y = 0, order 4", "y = 1, the neutral point", "order 8", "order 8, the other coordinate", "y = p - 1, order 2"} {
			if !onCurve(coordinate(lowOrderY[i*64:i*64+64], 0)) {
				panic("a listed low-order coordinate is off the curve")
			}
			signing(false, "low-order signing key, "+name+bit, coordinate(lowOrderY[i*64:i*64+64], top))
		}
		// Not canonical: the coordinate is not below the field prime.
		signing(false, "signing key coordinate equal to the field prime"+bit, coordinate(prime, top))
		signing(false, "signing key coordinate one above the field prime"+bit, coordinate(primeUp, top))
		signing(false, "largest signing key coordinate"+bit, coordinate(largest, top))
	}
	encryption(true, "encryption key of 2", coordinate(small(2), 0))
	encryption(true, "encryption key two below the field prime", coordinate(below, 0))
	for i, name := range []string{"u = 0", "u = 1", "order 8", "order 8, the other coordinate", "u = p - 1"} {
		encryption(false, "low-order encryption key, "+name, coordinate(lowOrderU[i*64:i*64+64], 0))
	}
	encryption(false, "encryption key equal to the field prime", coordinate(prime, 0))
	encryption(false, "encryption key one above the field prime", coordinate(primeUp, 0))
	encryption(false, "encryption key with the top bit set", coordinate(hex.EncodeToString(raw[32:]), 0x80))
	encryption(false, "largest encryption key", coordinate(largest, 0x80))
	return cases
}

func fixtureKeys(t *testing.T) (*Identity, *Identity, jsontext.Value, jsontext.Value) {
	t.Helper()
	raw, err := os.ReadFile("interop/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Sender    jsontext.Value `json:"sender"`
		Recipient jsontext.Value `json:"recipient"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	load := func(v jsontext.Value) *Identity {
		var k struct {
			Seed    string `json:"ed25519_seed"`
			X       string `json:"x25519_test_scalar"`
			Address string `json:"address"`
		}
		if err := json.Unmarshal(v, &k); err != nil {
			t.Fatal(err)
		}
		seed, _ := decode(k.Seed)
		x, _ := decode(k.X)
		id, err := ParseIdentity(append(seed, x...))
		if err != nil || id.Address() != k.Address {
			t.Fatal("bad fixture key", err)
		}
		return id
	}
	return load(fixture.Sender), load(fixture.Recipient), fixture.Sender, fixture.Recipient
}

func wrap(signer, recipient *Identity, signed []byte) string {
	sig := ed25519.Sign(signer.sign, append([]byte(signDomain), signed...))
	ct, err := hpke.Seal(recipient.box.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), append(sig, signed...))
	if err != nil {
		panic(err)
	}
	return "mp1." + b64.EncodeToString(ct)
}

// packetCases signs each message with public test keys. Encryption is
// randomized, so stored packets are kept until a case changes.
func packetCases(a, b *Identity, clock int64) []packetCase {
	var cases []packetCase
	envelope := func(body string) string {
		return fmt.Sprintf(`{"v":1,"id":"000102030405060708090a0b0c0d0e0f","from":%q,"to":%q,"created":%d,"expires":%d,"body":%s}`,
			a.Address(), b.Address(), clock, clock+3600, body)
	}
	plain := envelope(`{"text":"hello"}`)
	add := func(result, note string, now int64, signed string) {
		c := packetCase{Note: note, Now: now, Result: result, Packet: wrap(a, b, []byte(signed))}
		if result == "ok" {
			c.Signed = signed
		}
		cases = append(cases, c)
	}
	ok := func(note, signed string) { add("ok", note, clock+1, signed) }
	no := func(note, signed string) { add("invalid_packet", note, clock+1, signed) }
	edit := func(old, new string) string {
		if !strings.Contains(plain, old) {
			panic("stale edit " + old)
		}
		return strings.Replace(plain, old, new, 1)
	}

	ok("compact, no padding", plain)
	ok("padded to 256 bytes", plain+strings.Repeat(" ", (-len(plain))&255))
	ok("other member order and whitespace", fmt.Sprintf("\n{\n \"body\": {\"data\": {\"ok\": true}, \"text\": \"hello, κόσμε\"},\n \"expires\": %d, \"created\": %d,\n \"to\": %q, \"from\": %q,\n \"id\": \"ffffffffffffffffffffffffffffffff\", \"v\": 1\n}\n",
		clock+3600, clock, b.Address(), a.Address()))
	ok("code part", envelope(`{"text":"A fix.","parts":[{"type":"text/x-python","text":"def f(x):\n    return x + 1\n","meta":{"path":"f.py"}}]}`))
	ok("tensor part and accept", envelope(fmt.Sprintf(`{"text":"Two scores, 0.25 and -0.5.","parts":[{"type":%q,"bytes":%q,"meta":{"dtype":"float32","shape":[2],"space":"example/encoder-v1#embedding"}}],"accept":{"types":["text/*",%q],"spaces":["example/encoder-v1#embedding"]}}`,
		TensorType, le(float32(0.25), float32(-0.5)), TensorType)))
	ok("reply with data only", envelope(`{"data":[null,0,"κ"],"reply_to":"00112233445566778899aabbccddeeff"}`))
	ok("longest lifetime", edit(fmt.Sprint(clock+3600), fmt.Sprint(clock+MaxTTL)))
	add("ok", "created 120 seconds ahead", clock-120, plain)
	add("ok", "last valid second", clock+3599, plain)
	add("future", "created 121 seconds ahead", clock-121, plain)
	add("expired", "at expiry", clock+3600, plain)
	add("expired", "long after expiry", clock+1_000_000, plain)

	no("addressed to someone else", strings.Replace(plain, b.Address(), a.Address(), 1))
	no("claims another sender", strings.Replace(plain, a.Address(), b.Address(), 1))
	cases = append(cases, packetCase{Note: "signed by the wrong key", Now: clock + 1, Result: "invalid_packet", Packet: wrap(b, b, []byte(plain))})

	// The sender's address is a pin and is compared as a whole string. Each
	// pin here is a well-formed address that the fixture sender does not hold.
	// The packet itself is the valid one above.
	sent, _ := decode(a.Address()[4:])
	held, _ := decode(b.Address()[4:])
	pinned := func(note string, sign, box []byte) {
		pin := "mp1_" + b64.EncodeToString(append(bytes.Clone(sign), box...))
		if !ValidAddress(pin) || pin == a.Address() {
			panic("a pin case needs another well-formed address: " + note)
		}
		cases = append(cases, packetCase{Note: note, Now: clock + 1, Result: "invalid_packet", Packet: wrap(a, b, []byte(plain)), Pin: pin})
	}
	for _, top := range []byte{0, 0x80} {
		offCurve := append([]byte{2}, make([]byte, 31)...)
		offCurve[31] = top
		if onCurve(offCurve) {
			panic("the pinned key is a curve point")
		}
		pinned(fmt.Sprintf("pinned signing key is not a curve point, sign bit %d", top>>7), offCurve, sent[32:])
	}
	mirror := bytes.Clone(sent[:32])
	mirror[31] ^= 0x80
	pinned("pinned signing key has the other sign of x", mirror, sent[32:])
	pinned("pinned address has the sender's signing key and another encryption key", sent[:32], held[32:])
	no("version 2", edit(`"v":1`, `"v":2`))
	no("version as a fraction", edit(`"v":1`, `"v":1.0`))
	no("version with an exponent", edit(`"v":1`, `"v":1e0`))
	no("version as a string", edit(`"v":1`, `"v":"1"`))
	no("version as true", edit(`"v":1`, `"v":true`))
	no("null version", edit(`"v":1`, `"v":null`))
	no("duplicate version", edit(`"v":1`, `"v":1,"v":1`))
	no("missing version", edit(`"v":1,`, ``))
	no("unknown member", edit(`"v":1`, `"v":1,"extra":true}`[:len(`"v":1,"extra":true`)]))
	no("null offer_id from another profile", edit(`"v":1`, `"v":1,"offer_id":null`))
	no("capitalized member", edit(`"id"`, `"ID"`))
	no("uppercase id", edit("0a0b0c0d0e0f", "0A0B0C0D0E0F"))
	no("short id", edit("0a0b0c0d0e0f", "0a0b0c0d0e"))
	no("null id", edit(`"000102030405060708090a0b0c0d0e0f"`, `null`))
	no("zero created", edit(fmt.Sprintf(`"created":%d`, clock), `"created":0`))
	no("negative created", edit(fmt.Sprintf(`"created":%d`, clock), `"created":-1`))
	no("created as negative zero", edit(fmt.Sprintf(`"created":%d`, clock), `"created":-0`))
	no("created as a fraction", edit(fmt.Sprintf(`"created":%d`, clock), fmt.Sprintf(`"created":%d.0`, clock)))
	no("created as a string", edit(fmt.Sprintf(`"created":%d`, clock), fmt.Sprintf(`"created":"%d"`, clock)))
	no("expires equals created", edit(fmt.Sprint(clock+3600), fmt.Sprint(clock)))
	no("expires before created", edit(fmt.Sprint(clock+3600), fmt.Sprint(clock-1)))
	no("lifetime one second too long", edit(fmt.Sprint(clock+3600), fmt.Sprint(clock+MaxTTL+1)))
	no("expires beyond 64 bits", edit(fmt.Sprint(clock+3600), "18446744073709551616"))
	// Envelope integers are exact up to 63 bits, beyond what a binary64 holds.
	far := strings.Replace(edit(fmt.Sprint(clock+3600), "9223372036854775807"), fmt.Sprintf(`"created":%d`, clock), `"created":9223372036854775800`, 1)
	add("future", "created near the largest 64-bit integer", clock+1, far)
	no("created beyond 63 bits", strings.Replace(far, "9223372036854775800", "9223372036854775808", 1))
	no("missing body", edit(`,"body":{"text":"hello"}`, ``))
	no("null body", edit(`{"text":"hello"}`, `null`))
	no("body of whitespace text", edit(`"hello"`, `" "`))
	no("body with an unknown member", edit(`"text":"hello"`, `"text":"hello","urgent":true`))
	no("body with a bad tensor", edit(`{"text":"hello"}`, tensor("float32", "[3]", le(float32(1)))))
	no("second value after the message", plain+"{}")
	no("trailing text", plain+"x")
	no("array instead of object", "["+plain+"]")
	no("empty message", "")
	no("byte order mark", "\ufeff"+plain)
	// A malformed message is invalid whatever its times say.
	add("invalid_packet", "malformed and past its expiry", clock+1_000_000, edit(`"v":1`, `"v":2`))
	add("invalid_packet", "malformed and created in the future", clock-1_000_000, edit(`"v":1`, `"v":2`))

	good := wrap(a, b, []byte(plain))
	raw, _ := decode(good[4:])
	flip := func(i int) string {
		c := bytes.Clone(raw)
		c[i] ^= 1
		return "mp1." + b64.EncodeToString(c)
	}
	// Two unused bits follow the data when its length is 2 mod 3. Set one of them.
	odd := plain
	for (32+ed25519.SignatureSize+len(odd)+16)%3 != 2 {
		odd += " "
	}
	trailing := wrap(a, b, []byte(odd))
	last := strings.IndexByte(alphabet, trailing[len(trailing)-1]) ^ 1
	trailing = trailing[:len(trailing)-1] + alphabet[last:last+1]
	standard := base64.RawStdEncoding.EncodeToString(raw)
	for !strings.ContainsAny(standard, "+/") {
		standard = base64.RawStdEncoding.EncodeToString(mustDecode(wrap(a, b, []byte(plain))))
	}
	for note, p := range ordered(map[string]string{
		"standard base64 alphabet": "mp1." + standard, "nonzero trailing bits": trailing,
		"padding appended": good + "=", "wrong prefix": "mp2." + good[4:], "no prefix": good[4:], "empty": "", "prefix only": "mp1.",
		"embedded newline": good[:16] + "\n" + good[16:], "trailing newline": good + "\n", "truncated": good[:len(good)-4],
		"flipped encapsulation bit": flip(0), "flipped ciphertext bit": flip(40), "flipped tag bit": flip(len(raw) - 1),
		"too short for a signature": "mp1." + b64.EncodeToString(raw[:32+16+64]),
	}) {
		cases = append(cases, packetCase{Note: note, Now: clock + 1, Result: "invalid_packet", Packet: p})
	}
	for note, p := range ordered(crafted(a, b, []byte(plain))) {
		cases = append(cases, packetCase{Note: note, Now: clock + 1, Result: "invalid_packet", Packet: p})
	}
	// Go refuses to compute this one. It was sealed with the public, all-zero
	// shared secret of the low-order encapsulated key u = 1, and it holds a
	// correctly signed message. A receiver that skips the zero check accepts it.
	cases = append(cases, packetCase{Note: "encapsulated key of low order", Now: clock + 1, Result: "invalid_packet", Packet: lowOrderPacket})
	return cases
}

const (
	alphabet       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lowOrderPacket = "mp1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB_p6ddHowhA_G6PEyMgq75hyQtrNDUYOSgm7XnSIWWoKHPPM4NspEPOdt-97y0vAaL03tVSqz9lJATo5dOXQsw46qrQ2bW9i4KIMBVDBiesat84EH43SL67A8EqNnH-xHlKl_7JpFQDE5cWZpY1cpAnQ_Cu3EoqF9yXGQubBW7-ooFR-99bl0oadZyE8TddgekI2msLccw3LzKvZnQbvoH-l1ki4HoRzcX7kZOGLwCWdAv-hGuUkgm6Dd4T9giWB2L-zkpckhTRWIjeZQZqzcp-S3OCUOd4g9qXmOnau0K2YAJ_L2TVvPqy17rJBHdBntAqX_LcmhQhG8oN22ekQ_Z4yGZ79XGG3dQ4h_0dm9stZWYiAaxhWPjlH9057dtXt3ZNcqfyQSefJXHJmE8FFpQw2PSaK0EYmBV6JOZ5dUPTMNC3gpN1ndPcsOlXnGZ7mK2diVrToJ9LawJwmDylZcEvpzUOJU7r4FvzNs2riTKT6kJF59MoH-1n-zwXsYVmAl2rnbY4hq1"
)

func mustDecode(packet string) []byte {
	raw, ok := decode(packet[4:])
	if !ok {
		panic("undecodable packet")
	}
	return raw
}

// crafted seals signatures that only a hostile sender can produce. Each
// satisfies the verification equation, so a verifier that decodes loosely
// accepts it. Exact verification refuses all three.
func crafted(a, b *Identity, signed []byte) map[string]string {
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	number := func(le []byte) *big.Int {
		be := bytes.Clone(le)
		slices.Reverse(be)
		return new(big.Int).SetBytes(be)
	}
	scalar := func(n *big.Int) []byte {
		le := n.FillBytes(make([]byte, 32))
		slices.Reverse(le)
		return le
	}
	public := a.sign.Public().(ed25519.PublicKey)
	message := append([]byte(signDomain), signed...)
	seal := func(note string, sig []byte, valid bool) string {
		if ed25519.Verify(public, message, sig) != valid {
			panic("crafted signature misbehaves: " + note)
		}
		ct, err := hpke.Seal(b.box.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), append(sig, signed...))
		if err != nil {
			panic(err)
		}
		return "mp1." + b64.EncodeToString(ct)
	}
	out := map[string]string{}
	// S and S plus the group order satisfy the same equation.
	sig := ed25519.Sign(a.sign, message)
	out["signature scalar not reduced"] = seal("scalar", append(bytes.Clone(sig[:32]), scalar(new(big.Int).Add(number(sig[32:]), order))...), false)
	// With a zero nonce, R is the neutral point (0, 1). It has one canonical
	// encoding and two others: y not reduced, and a sign bit on x = 0.
	digest := sha512.Sum512(a.sign.Seed())
	digest[0] &= 248
	digest[31] = digest[31]&127 | 64
	secret := number(digest[:32])
	neutral := func(fill, first, last byte) []byte {
		r := bytes.Repeat([]byte{fill}, 32)
		r[0], r[31] = first, last
		return r
	}
	zeroNonce := func(r []byte) []byte {
		k := sha512.Sum512(slices.Concat(r, public, message))
		s := new(big.Int).Mul(new(big.Int).Mod(number(k[:]), order), secret)
		return append(bytes.Clone(r), scalar(s.Mod(s, order))...)
	}
	seal("canonical neutral point", zeroNonce(neutral(0x00, 0x01, 0x00)), true)
	out["signature point with an unreduced coordinate"] = seal("unreduced", zeroNonce(neutral(0xff, 0xee, 0x7f)), false)
	out["signature point with a stray sign bit"] = seal("sign bit", zeroNonce(neutral(0x00, 0x01, 0x80)), false)
	return out
}

// onCurve reports whether a signing key's coordinate y belongs to a point of
// edwards25519, that is whether (y^2 - 1) / (d y^2 + 1) is a square modulo
// the field prime. The cases use it to keep their notes true. No address
// check does this: see "Identity and addressing" in docs/protocol.md.
func onCurve(key []byte) bool {
	p, _ := new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
	d, _ := new(big.Int).SetString("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3", 16)
	k := bytes.Clone(key)
	k[31] &= 0x7f
	slices.Reverse(k)
	yy := new(big.Int).SetBytes(k)
	yy.Mul(yy, yy).Mod(yy, p)
	u := new(big.Int).Sub(yy, big.NewInt(1))
	v := new(big.Int).Mul(d, yy)
	v.Add(v, big.NewInt(1)).Mod(v, p)
	x2 := u.Mul(u, v.ModInverse(v, p))
	return new(big.Int).ModSqrt(x2.Mod(x2, p), p) != nil
}

// pinOf is the sender address a packet case is opened with.
func pinOf(c packetCase, sender *Identity) string {
	if c.Pin != "" {
		return c.Pin
	}
	return sender.Address()
}

func result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrFuture):
		return "future"
	case errors.Is(err, ErrPacket):
		return "invalid_packet"
	}
	return err.Error()
}

func TestCorpus(t *testing.T) {
	a, b, sender, recipient := fixtureKeys(t)
	clock := instant.Unix() - 1
	want := corpus{
		About:     "MotePost conformance cases. All keys are public test material. See interop/README.md.",
		Clock:     clock,
		Sender:    sender,
		Recipient: recipient,
		Addresses: addressCases(a.Address(), b.Address()),
		Bodies:    bodyCases(),
	}
	var have corpus
	stored, err := os.ReadFile(corpusPath)
	if err == nil {
		err = json.Unmarshal(stored, &have)
	}
	if os.Getenv("MOTEPOST_UPDATE") != "" {
		// Reuse a stored packet while its case is unchanged.
		kept := map[string]packetCase{}
		for _, c := range have.Packets {
			kept[c.Note] = c
		}
		for _, c := range packetCases(a, b, clock) {
			if old, ok := kept[c.Note]; ok && old.Now == c.Now && old.Result == c.Result && old.Signed == c.Signed && old.Pin == c.Pin {
				if _, err := b.Verify(pinOf(old, a), old.Packet, time.Unix(old.Now, 0)); result(err) == c.Result {
					c = old
				}
			}
			want.Packets = append(want.Packets, c)
		}
		out, err := json.Marshal(want, jsontext.Multiline(true), jsontext.WithIndent(" "))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(corpusPath, append(out, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
		have = want
	} else if err != nil {
		t.Fatal("unreadable corpus, regenerate with MOTEPOST_UPDATE=1:", err)
	}

	notes := map[string]bool{}
	unique := func(kind, note string) {
		if notes[kind+note] {
			t.Errorf("duplicate %s case %q", kind, note)
		}
		notes[kind+note] = true
	}
	for _, c := range have.Addresses {
		unique("address", c.Note)
		if ValidAddress(c.Address) != c.Valid {
			t.Errorf("address %q: want valid=%v", c.Note, c.Valid)
		}
	}
	for _, c := range have.Bodies {
		unique("body", c.Note)
		raw := c.bytes()
		if validBody(raw) != c.Valid {
			t.Errorf("body %q: want valid=%v", c.Note, c.Valid)
		}
		if _, err := a.Seal(b.Address(), raw, 60, instant); (err == nil) != c.Valid {
			t.Errorf("body %q: seal disagrees: %v", c.Note, err)
		}
		// A typed round trip must keep every valid body valid.
		if parsed, err := ParseBody(raw); c.Valid {
			if err != nil {
				t.Errorf("body %q: parse: %v", c.Note, err)
			} else if _, err := parsed.Encode(); err != nil && !strings.Contains(c.Note, "largest body") {
				t.Errorf("body %q: encode: %v", c.Note, err)
			}
		}
	}
	for _, c := range have.Packets {
		unique("packet", c.Note)
		m, err := b.Verify(pinOf(c, a), c.Packet, time.Unix(c.Now, 0))
		if got := result(err); got != c.Result {
			t.Errorf("packet %q: got %s, want %s", c.Note, got, c.Result)
			continue
		}
		if err != nil {
			continue
		}
		signed, opened := jsontext.Value(c.Signed), jsontext.Value(nil)
		if opened, err = json.Marshal(m); err != nil || signed.Canonicalize() != nil || opened.Canonicalize() != nil || !bytes.Equal(signed, opened) {
			t.Errorf("packet %q: opened message differs from signed JSON", c.Note)
		}
	}

	// The committed file must hold exactly the cases authored above.
	a1, _ := json.Marshal(want.Addresses)
	a2, _ := json.Marshal(have.Addresses)
	b1, _ := json.Marshal(want.Bodies)
	b2, _ := json.Marshal(have.Bodies)
	if !bytes.Equal(a1, a2) || !bytes.Equal(b1, b2) || have.Clock != clock {
		t.Error("interop/corpus.json is stale, regenerate with MOTEPOST_UPDATE=1")
	}
	current := map[string]packetCase{}
	for _, c := range have.Packets {
		current[c.Note] = c
	}
	fresh := packetCases(a, b, clock)
	if len(fresh) != len(have.Packets) {
		t.Error("interop/corpus.json has stale packet cases, regenerate with MOTEPOST_UPDATE=1")
	}
	for _, c := range fresh {
		if old, ok := current[c.Note]; !ok || old.Now != c.Now || old.Result != c.Result || old.Signed != c.Signed || old.Pin != c.Pin {
			t.Errorf("packet case %q is stale, regenerate with MOTEPOST_UPDATE=1", c.Note)
		}
	}
}
