package motepost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

var instant = time.Unix(1700000001, 0)

func identity(t testing.TB) *Identity {
	t.Helper()
	key, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestFrozenPacket(t *testing.T) {
	raw, err := os.ReadFile("interop/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	type keys struct {
		Seed    string `json:"ed25519_seed"`
		X       string `json:"x25519_test_scalar"`
		Address string `json:"address"`
	}
	var fixture struct {
		Sender    keys   `json:"sender"`
		Recipient keys   `json:"recipient"`
		Packet    string `json:"packet"`
		Signed    string `json:"signed_json"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	a, _ := decode(fixture.Recipient.Seed)
	b, _ := decode(fixture.Recipient.X)
	key, err := ParseIdentity(append(a, b...))
	if err != nil || key.Address() != fixture.Recipient.Address {
		t.Fatal("wrong recipient", err)
	}
	m, err := key.Verify(fixture.Sender.Address, fixture.Packet, instant)
	if err != nil {
		t.Fatal(err)
	}
	signed := jsontext.Value(fixture.Signed)
	actual, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	got := jsontext.Value(actual)
	if signed.Canonicalize() != nil || got.Canonicalize() != nil || !bytes.Equal(got, signed) {
		t.Fatal("wire mismatch")
	}
}

func TestBody(t *testing.T) {
	a, b := identity(t), identity(t)
	for _, body := range []string{
		`{"text":"🔭","data":{"answer":42,"cost":0.015}}`,
		`{"data":null}`, `{"data":[true,false,0,1.5e4,9007199254740991]}`,
		`{"text":"vector","parts":[{"type":"application/octet-stream","bytes":"AQI","meta":{"shape":[2]}}]}`,
		`{"text":"hello","reply_to":"00112233445566778899aabbccddeeff"}`,
		`{"text":"` + strings.Repeat("x", MaxBody-11) + `"}`,
	} {
		packet, err := a.Seal(b.Address(), []byte(body), MaxTTL, instant)
		if err != nil {
			t.Fatalf("valid body (size %d): %v", len(body), err)
		}
		if len(packet) > MaxPacket || strings.Contains(packet, "vector") {
			t.Fatal("bad packet")
		}
		m, err := b.Verify(a.Address(), packet, instant)
		if err != nil || m.From != a.Address() || m.To != b.Address() || !ValidID(m.ID) {
			t.Fatal("verify", err)
		}
		expected := jsontext.Value(body)
		if m.Body.Canonicalize() != nil || expected.Canonicalize() != nil || !bytes.Equal(m.Body, expected) {
			t.Fatal("body changed")
		}
	}
	for _, body := range []string{
		`{}`, `null`, `{"text":null}`, `{"text":" "}`, `{"data":1,"TEXT":"x"}`, `{"Text":"x"}`,
		`{"data":1,"data":2}`, `{"data":{"a":1,"\u0061":2}}`, `{"data":"\ud800"}`, "{\"text\":\"\xff\"}",
		`{"data":9007199254740992}`, `{"data":1e900}`, `{"data":1}{}`, `{"text":"hi","reply_to":"bad"}`,
		`{"text":"hi","parts":[]}`, `{"text":"hi","parts":null}`, `{"data":1,"parts":[{"type":"a/b","bytes":"YQ"}]}`,
		`{"text":"x","parts":[{"type":"a/b","bytes":"YQ=="}]}`, `{"text":"x","parts":[{"type":"x","bytes":"YQ"}]}`,
		`{"text":"x","parts":[{"type":"a/b","bytes":"YR"}]}`, `{"text":"x","parts":[{"type":"a/b","bytes":"YQ","meta":null}]}`,
		`{"data":` + strings.Repeat("[", 32) + "0" + strings.Repeat("]", 32) + "}",
		`{"text":"` + strings.Repeat("x", MaxBody-10) + `"}`,
	} {
		if validBody([]byte(body)) {
			t.Errorf("accepted %.100s", body)
		}
	}
}

func TestRejection(t *testing.T) {
	a, b, c := identity(t), identity(t), identity(t)
	body := []byte(`{"text":"never expose this"}`)
	for _, ttl := range []int{-1, 0, MaxTTL + 1} {
		if _, err := a.Seal(b.Address(), body, ttl, instant); !errors.Is(err, ErrTTL) {
			t.Fatal("ttl")
		}
	}
	p, err := a.Seal(b.Address(), body, 60, instant)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := a.Seal(b.Address(), body, 60, instant)
	if again == p {
		t.Fatal("deterministic packet")
	}
	mutated, _ := decode(p[4:])
	mutated[35] ^= 1
	for _, test := range []struct {
		key     *Identity
		peer, p string
		delta   int
		want    error
	}{
		{c, a.Address(), p, 0, ErrPacket}, {b, c.Address(), p, 0, ErrPacket}, {b, "", p, 0, ErrAddress},
		{b, a.Address(), p, 60, ErrExpired}, {b, a.Address(), p, -121, ErrFuture},
		{b, a.Address(), p + "=", 0, ErrPacket}, {b, a.Address(), "mp2." + p[4:], 0, ErrPacket},
		{b, a.Address(), p[:16] + "\n" + p[16:], 0, ErrPacket},
		{b, a.Address(), "mp1." + b64.EncodeToString(mutated), 0, ErrPacket},
	} {
		if m, err := test.key.Verify(test.peer, test.p, instant.Add(time.Duration(test.delta)*time.Second)); m != nil || !errors.Is(err, test.want) {
			t.Errorf("got %v want %v", err, test.want)
		}
	}
}

// Anyone can sign for a low-order signing key, and anyone can read what is
// sealed to a low-order encryption key. Neither may pass as an address.
// Only the recipient can open a packet, so SealID is how a sender learns the
// ID that a reply will name.
func TestSealID(t *testing.T) {
	a, b := identity(t), identity(t)
	packet, id, err := a.SealID(b.Address(), []byte(`{"text":"question"}`), 60, instant)
	if err != nil || !ValidID(id) {
		t.Fatal(id, err)
	}
	if m, err := b.Verify(a.Address(), packet, instant); err != nil || m.ID != id {
		t.Fatal("SealID reported an ID that is not the message's", err)
	}
	reply, err := b.Seal(a.Address(), []byte(`{"text":"answer","reply_to":"`+id+`"}`), 60, instant)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := a.Verify(b.Address(), reply, instant); err != nil || !strings.Contains(string(m.Body), id) {
		t.Fatal("the reply lost the ID", err)
	}
	_, other, _ := a.SealID(b.Address(), []byte(`{"text":"question"}`), 60, instant)
	if other == id {
		t.Fatal("two messages share an ID")
	}
	for _, bad := range []struct {
		to, body string
		ttl      int
		want     error
	}{{"mp1_x", `{"text":"x"}`, 60, ErrAddress}, {b.Address(), `{}`, 60, ErrBody}, {b.Address(), `{"text":"x"}`, 0, ErrTTL}} {
		if packet, id, err := a.SealID(bad.to, []byte(bad.body), bad.ttl, instant); packet != "" || id != "" || !errors.Is(err, bad.want) {
			t.Errorf("SealID(%q, %q, %d) = %q, %q, %v", bad.to, bad.body, bad.ttl, packet, id, err)
		}
	}
}

// An address check answers two questions by comparing bytes: is each key
// canonically encoded, and does it have low order? Whether a signing key is
// a curve point at all is a third question, left to signature verification.
func TestWeakKeys(t *testing.T) {
	a, b := identity(t), identity(t)
	honest, _ := decode(a.Address()[4:])
	address := func(sign, box []byte) string {
		return "mp1_" + b64.EncodeToString(append(bytes.Clone(sign), box...))
	}
	// claimed is mail to b that names from as its sender and carries
	// signature in place of a real one. It also returns the signed bytes.
	claimed := func(from string, signature []byte) (string, []byte) {
		m := Message{1, strings.Repeat("f", 32), from, b.Address(), instant.Unix(), instant.Unix() + 300, []byte(`{"text":"forged"}`), ""}
		raw, _ := json.Marshal(m)
		ct, err := hpke.Seal(b.box.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), append(bytes.Clone(signature), raw...))
		if err != nil {
			t.Fatal(err)
		}
		return "mp1." + b64.EncodeToString(ct), append([]byte(signDomain), raw...)
	}

	// Low order. With the neutral point as the key, this one signature fits every message.
	neutral := append([]byte{1}, make([]byte, 31)...)
	forged := append(bytes.Clone(neutral), make([]byte, 32)...)
	from := address(neutral, honest[32:])
	packet, signed := claimed(from, forged)
	if !ed25519.Verify(neutral, signed, forged) {
		t.Fatal("the forgery this test guards against no longer verifies")
	}
	if m, err := b.Verify(from, packet, instant); m != nil || !errors.Is(err, ErrAddress) {
		t.Error("opened mail forged for a low-order signing key:", err)
	}

	// Not a curve point. y = 2 is canonical and not of low order, so it is an
	// address. No signature verifies against it, so no mail opens from it.
	offCurve := append([]byte{2}, make([]byte, 31)...)
	for _, top := range []byte{0, 0x80} {
		offCurve[31] = top
		from := address(offCurve, honest[32:])
		if !ValidAddress(from) {
			t.Error("an address check decided whether a key is a curve point")
		}
		for _, signature := range [][]byte{forged, make([]byte, 64), bytes.Repeat([]byte{0xff}, 64)} {
			packet, signed := claimed(from, signature)
			if ed25519.Verify(offCurve, signed, signature) {
				t.Fatal("a signature verified against a key that is no curve point")
			}
			if m, err := b.Verify(from, packet, instant); m != nil || !errors.Is(err, ErrPacket) {
				t.Error("mail from a key that is no curve point:", err)
			}
		}
	}

	for i := 0; i < len(lowOrderY); i += 64 {
		for _, top := range []byte{0, 0x80} {
			key, _ := hex.DecodeString(lowOrderY[i : i+64])
			key[31] |= top
			if ValidAddress(address(key, honest[32:])) {
				t.Errorf("low-order signing key %x is an address", key)
			}
		}
		key, _ := hex.DecodeString(lowOrderU[i : i+64])
		if _, err := a.Seal(address(honest[:32], key), []byte(`{"text":"x"}`), 60, instant); !errors.Is(err, ErrAddress) {
			t.Errorf("sealed to low-order encryption key %x: %v", key, err)
		}
	}
	// Canonical encoding. A coordinate at or above the field prime is another
	// spelling of a smaller one, and the library would accept it.
	prime, _ := hex.DecodeString(fieldPrime)
	top := bytes.Clone(honest[32:])
	top[31] |= 0x80
	for _, weak := range []string{address(prime, honest[32:]), address(honest[:32], prime), address(honest[:32], top)} {
		if ValidAddress(weak) {
			t.Error("unreduced coordinate is an address:", weak)
		}
	}
	// y = p + 3 spells the curve point y = 3, and the library takes it for one.
	// Only the canonical check stands between that spelling and a second
	// address for the same key.
	respelled, _ := hex.DecodeString("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if ValidAddress(address(respelled, honest[32:])) {
		t.Error("a second spelling of a signing key is an address")
	}

	// The top bit of a signing key is the sign of x. Its mirror image is another honest key.
	mirror := bytes.Clone(honest[:32])
	mirror[31] ^= 0x80
	if !ValidAddress(address(mirror, honest[32:])) {
		t.Error("refused an honest signing key")
	}
	for range 2000 {
		if !ValidAddress(identity(t).Address()) {
			t.Fatal("refused a generated address")
		}
	}
}

// A legitimate signer can still emit malformed messages. Exercise the
// authenticated parser independently from Seal, including recipient binding.
func TestSignedInvalid(t *testing.T) {
	a, b := identity(t), identity(t)
	m := Message{1, strings.Repeat("f", 32), a.Address(), b.Address(), instant.Unix(), instant.Unix() + 300, []byte(`{"text":"hi"}`), ""}
	raw, _ := json.Marshal(m)
	for _, change := range [][2]string{
		{b.Address(), a.Address()}, {a.Address(), b.Address()}, {`"v":1`, `"v":2`}, {`"v":1`, `"v":1,"v":1`},
		{`"v":1`, `"v":1,"extra":true`}, {"1700000301", "1800000301"}, {"1700000301", "1700000001"}, {m.ID, "invalid"},
		{`"text":"hi"`, `"text":" "`},
	} {
		altered := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		sig := ed25519.Sign(a.sign, append([]byte(signDomain), altered...))
		ct, err := hpke.Seal(b.box.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), append(sig, altered...))
		if err != nil {
			t.Fatal(err)
		}
		if m, err := b.Verify(a.Address(), "mp1."+b64.EncodeToString(ct), instant); m != nil || !errors.Is(err, ErrPacket) {
			t.Error(change, err)
		}
	}
}

func FuzzBody(f *testing.F) {
	f.Add([]byte(`{"text":"hello"}`))
	f.Add([]byte(`{"data":[null,1]}`))
	for _, c := range bodyCases() {
		if c.Gen == nil {
			f.Add(c.bytes())
		}
	}
	a, b := identity(f), identity(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		body, err := ParseBody(raw)
		if err != nil {
			return
		}
		// A consumer may allocate from any tensor layout that was accepted.
		for _, part := range body.Parts {
			if (part.Text == "") == (part.Bytes == nil) {
				t.Fatal("part with both or neither content")
			}
			if part.Type == TensorType {
				if layout, err := part.Tensor(); err != nil || len(layout.Data) > MaxBody {
					t.Fatal("accepted tensor has no layout")
				}
			}
		}
		p, err := a.Seal(b.Address(), raw, 10, instant)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = b.Verify(a.Address(), p, instant); err != nil {
			t.Fatal(err)
		}
		// The typed form loses nothing: an accepted body encodes, and what
		// it writes holds the same content and is accepted again.
		first, err := body.Encode()
		if err != nil {
			t.Fatalf("an accepted body does not encode: %s", raw)
		}
		var before, after any
		if json.Unmarshal(raw, &before) != nil || json.Unmarshal(first, &after) != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("the typed form changed the content:\n%s\n%s", raw, first)
		}
		if _, err := ParseBody(first); err != nil {
			t.Fatalf("Encode wrote a body that ParseBody refuses: %s", first)
		}
	})
}

// "Carry and ignore unknown members" holds for the typed form too.
func TestAcceptCarriesUnknownMembers(t *testing.T) {
	const raw = `{"text":"x","accept":{"future":{"a":[1, 2]},"types":["text/*"],"\u006dore":true,"langs":[]}}`
	body, err := ParseBody([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(body.Accept.Other); got != `{"future":{"a":[1, 2]},"\u006dore":true}` {
		t.Fatalf("unknown members %s", got)
	}
	if len(body.Accept.Types) != 1 || body.Accept.Langs == nil || len(body.Accept.Langs) != 0 || body.Accept.Spaces != nil {
		t.Fatalf("known members %+v", body.Accept)
	}
	out, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"text":"x","accept":{"types":["text/*"],"langs":[],"future":{"a":[1,2]},"more":true}}`; string(out) != want {
		t.Fatalf("typed round trip:\n got %s\nwant %s", out, want)
	}
	for _, plain := range []string{`{"text":"x","accept":{}}`, `{"text":"x","accept":{"types":["*/*"]}}`} {
		body, err := ParseBody([]byte(plain))
		if err != nil || body.Accept.Other != nil {
			t.Fatalf("%s: %v %s", plain, err, body.Accept.Other)
		}
		if out, err := body.Encode(); err != nil || string(out) != plain {
			t.Fatalf("%s became %s (%v)", plain, out, err)
		}
	}
	// A caller that fills Other by hand cannot produce a body the wire refuses.
	for _, other := range []string{`{"types":[]}`, `[1]`, `{"a":1,"a":2}`, `{"a":1e400}`, `null`, `"x"`} {
		b := &Body{Text: "x", Accept: &Accept{Types: []string{"text/*"}, Other: jsontext.Value(other)}}
		if out, err := b.Encode(); err != ErrBody {
			t.Errorf("encoded unknown members %s as %s", other, out)
		}
	}
}
