package motepost

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func newSigner(t testing.TB) *pqIdentity {
	t.Helper()
	i, err := newPQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestPQProfile(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	old := identity(t)
	if ValidAddress(a.Address()) || ValidPQAddress(old.Address()) || ValidPQAddress(a.Address()+"=") {
		t.Fatal("ambiguous pin")
	}
	o, seed, err := b.Offer(a.Address(), 30, instant)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(o)
	packet, sentID, verified, err := a.Seal(b.Address(), raw, []byte(`{"data":{"ok":true}}`), DefaultTTL, instant)
	if err != nil || verified.ID != o.ID {
		t.Fatal(err)
	}
	if _, err := old.Verify(old.Address(), packet, instant); err != ErrPacket {
		t.Fatal("v1 downgrade")
	}
	key, err := parsePQIdentity(b.Secret())
	if err != nil || key.Address() != b.Address() {
		t.Fatal(err)
	}
	if _, err := key.Verify(a.Address(), packet, b.Secret()[:32], instant); err != ErrPacket {
		t.Fatal("signing key decrypted")
	}
	m, err := key.Verify(a.Address(), packet, seed, instant)
	if err != nil || m.Version != 2 || m.ID != sentID || m.OfferID != o.ID || m.Expires != instant.Unix()+30 || m.From != a.Address() || m.To != b.Address() {
		t.Fatal("binding", err)
	}
	if _, err := b.Verify(a.Address(), packet, seed, instant.Add(30*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if _, err := b.Verify(b.Address(), packet, seed, instant); err != ErrPacket {
		t.Fatal("wrong sender")
	}
	if _, err := a.Verify(a.Address(), packet, seed, instant); err != ErrPacket {
		t.Fatal("wrong recipient")
	}
	p, _ := decode(packet[4:])
	for _, pos := range []int{0, 16, 16 + 1088, len(p) - 1} {
		modified := bytes.Clone(p)
		modified[pos] ^= 1
		if m, err := b.Verify(a.Address(), pqPrefix+b64.EncodeToString(modified), seed, instant); m != nil || err != ErrPacket {
			t.Errorf("tamper at %d", pos)
		}
	}
	for _, bad := range []string{"", "mp1." + packet[4:], packet + "=", packet + "\n", packet[:32], strings.Repeat("x", MaxPacket+1)} {
		if _, err := PacketOfferID(bad); err != ErrPacket {
			t.Fatal("bad frame")
		}
	}
}

func TestOfferAndDualSignatures(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	o, _, err := b.Offer(a.Address(), 60, instant)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(o)
	check := func(x []byte, at time.Time, want error) {
		t.Helper()
		if _, err := CheckOffer(x, b.Address(), a.Address(), at); err != want {
			t.Fatalf("expected %v got %v", want, err)
		}
	}
	check(raw, instant, nil)
	check(raw, instant.Add(-120*time.Second), nil)
	var reordered map[string]any
	if json.Unmarshal(raw, &reordered) != nil {
		t.Fatal("invalid offer")
	}
	otherOrder, _ := json.Marshal(reordered, json.Deterministic(true))
	check(append([]byte(" \n"), otherOrder...), instant, nil)
	check(bytes.Replace(raw, []byte(`"peer"`), []byte(`"Peer"`), 1), instant, ErrOffer)
	check(raw, instant.Add(time.Minute), ErrExpired)
	check(raw, instant.Add(-121*time.Second), ErrFuture)
	check(append([]byte(`{"v":2,`), raw[1:]...), instant, ErrOffer)
	check(append([]byte(`{"origin":"x",`), raw[1:]...), instant, ErrOffer)
	check(append(raw, '{', '}'), instant, ErrOffer)
	check(bytes.Repeat([]byte(" "), MaxOffer+1), instant, ErrOffer)
	if _, err := CheckOffer(raw, a.Address(), a.Address(), instant); err != ErrOffer {
		t.Fatal("wrong issuer")
	}
	if _, err := CheckOffer(raw, b.Address(), b.Address(), instant); err != ErrOffer {
		t.Fatal("wrong authorized peer")
	}
	changed := *o
	changed.Expires++
	bad, _ := json.Marshal(changed)
	check(bad, instant, ErrOffer)
	auth, _ := decode(o.Auth)
	pubSize := len(b.public())
	// Verify that each individual signature and each public key matters.
	for _, offset := range []int{0, 32, pubSize, pubSize + 64} {
		copyAuth := bytes.Clone(auth)
		copyAuth[offset] ^= 1
		changed = *o
		changed.Auth = b64.EncodeToString(copyAuth)
		bad, _ = json.Marshal(changed)
		check(bad, instant, ErrOffer)
	}
	proof, err := a.sign("message", raw)
	if err != nil || verifyAuth("offer", a.Address(), raw, proof) {
		t.Error("domain confusion")
	}
}

func TestContactCard(t *testing.T) {
	a := newSigner(t)
	c, err := a.Card("https://example.org:8443", 60, instant)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	if _, err = CheckCard(b, a.Address(), instant); err != nil {
		t.Fatal(err)
	}
	if _, err = CheckCard(b, a.Address(), instant.Add(time.Minute)); err != ErrExpired {
		t.Fatal("stale card")
	}
	if _, err = CheckCard(bytes.ReplaceAll(b, []byte("8443"), []byte("8444")), a.Address(), instant); err != ErrCard {
		t.Fatal("changed origin")
	}
	for _, bad := range []string{"https://a..b", "https://-", "https://[fake]", "http://host", "https://a@host", "https://example.org/", "https://host?token=foo", "https://a:0", "https://a:65536", "https://a#b", "https://host\\path"} {
		if _, err := a.Card(bad, 60, instant); err != ErrCard {
			t.Error("unsafe origin", bad)
		}
	}
}

func FuzzPQ(f *testing.F) {
	a, b := newSigner(f), newSigner(f)
	o, _, err := b.Offer(a.Address(), 60, instant)
	if err != nil {
		f.Fatal(err)
	}
	raw, _ := json.Marshal(o)
	f.Add(raw)
	f.Add([]byte(`{"v":2}`))
	f.Add([]byte("mp2.AAAA"))
	from, peer := b.Address(), a.Address()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = CheckOffer(data, from, peer, instant)
		_, _ = CheckCard(data, from, instant)
		_, _ = PacketOfferID(string(data))
	})
}

func TestFrozenPQExchange(t *testing.T) {
	var f struct {
		Offer   jsontext.Value `json:"offer"`
		Packet  string         `json:"packet"`
		Message Message        `json:"message"`
	}
	data, err := os.ReadFile("interop/v2.json")
	if err != nil || json.Unmarshal(data, &f) != nil {
		t.Fatal("fixture unavailable", err)
	}
	seeds := make([]byte, 160)
	for i := range seeds {
		seeds[i] = byte(i)
	}
	a, err := parsePQIdentity(seeds[:64])
	if err != nil {
		t.Fatal(err)
	}
	b, err := parsePQIdentity(seeds[64:128])
	if err != nil {
		t.Fatal(err)
	}
	o, err := CheckOffer(f.Offer, b.Address(), a.Address(), instant)
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.Verify(a.Address(), f.Packet, seeds[128:], instant)
	if err != nil || o.ID != m.OfferID {
		t.Fatal("frozen packet mismatch", err)
	}
	got, err := canonical(m)
	want, e := canonical(f.Message)
	if err != nil || e != nil || !bytes.Equal(got, want) {
		t.Fatal("altered message")
	}
}
