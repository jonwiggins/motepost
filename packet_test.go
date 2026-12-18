package motepost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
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
	a, b := identity(f), identity(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if !validBody(raw) {
			return
		}
		p, err := a.Seal(b.Address(), raw, 10, instant)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = b.Verify(a.Address(), p, instant); err != nil {
			t.Fatal(err)
		}
	})
}
