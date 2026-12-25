// Package motepost seals and verifies direct messages and group posts. Callers must pin
// peer addresses independently. Use LoadPQ for the one-time hybrid profile
// or LoadInbox for the recoverable v1 inbox. Both persist state locally.
package motepost

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
)

const (
	MaxPacket  = 524288
	MaxBody    = 262144
	MaxTTL     = 7 * 24 * 60 * 60
	DefaultTTL = 24 * 60 * 60
	boxInfo    = "motepost/1/box"
	signDomain = "motepost/1/sign\x00"
)

var (
	ErrAddress = errors.New("expected a pinned mp1_ address")
	ErrKey     = errors.New("invalid identity key")
	ErrPacket  = errors.New("invalid packet, recipient, or pinned sender")
	ErrBody    = errors.New("invalid message body, see motepost describe")
	ErrTTL     = errors.New("ttl must be 1 to 604800 seconds")
	ErrExpired = errors.New("message has expired")
	ErrFuture  = errors.New("message created too far in the future")
	kem        = hpke.DHKEM(ecdh.X25519())
	b64        = base64.RawURLEncoding.Strict()
)

// Identity holds secret keys. Its address is safe to share.
type Identity struct {
	sign ed25519.PrivateKey
	box  hpke.PrivateKey
}

// NewIdentity generates independent signing and decryption keys.
func NewIdentity() (*Identity, error) {
	var secret [64]byte
	rand.Read(secret[:])
	return ParseIdentity(secret[:])
}

// ParseIdentity loads a raw Ed25519 seed followed by an X25519 private key.
func ParseIdentity(secret []byte) (*Identity, error) {
	if len(secret) != 64 || allZero(secret[:32]) || allZero(secret[32:]) {
		return nil, ErrKey
	}
	box, err := kem.NewPrivateKey(secret[32:])
	if err != nil {
		return nil, ErrKey
	}
	return &Identity{ed25519.NewKeyFromSeed(secret[:32]), box}, nil
}

// Secret returns private identity material. Never transmit it.
func (i *Identity) Secret() ([]byte, error) {
	x, err := i.box.Bytes()
	if err != nil {
		return nil, ErrKey
	}
	return append(i.sign.Seed(), x...), nil
}

func (i *Identity) Address() string {
	pub := i.sign.Public().(ed25519.PublicKey)
	return "mp1_" + b64.EncodeToString(append(pub, i.box.PublicKey().Bytes()...))
}

func allZero(b []byte) bool {
	var v byte
	for _, x := range b {
		v |= x
	}
	return v == 0
}

func decode(s string) ([]byte, bool) {
	// Go's decoder ignores CR/LF even in strict mode.
	raw, err := b64.DecodeString(s)
	return raw, err == nil && !strings.ContainsAny(s, "\r\n")
}

// ValidAddress checks address syntax. Ownership must be verified separately.
func ValidAddress(s string) bool {
	_, _, err := parseAddress(s)
	return err == nil
}

func parseAddress(s string) (ed25519.PublicKey, hpke.PublicKey, error) {
	if len(s) != 90 || !strings.HasPrefix(s, "mp1_") {
		return nil, nil, ErrAddress
	}
	raw, ok := decode(s[4:])
	if !ok || len(raw) != 64 || allZero(raw[:32]) || allZero(raw[32:]) {
		return nil, nil, ErrAddress
	}
	box, err := kem.NewPublicKey(raw[32:])
	if err != nil {
		return nil, nil, ErrAddress
	}
	return ed25519.PublicKey(raw[:32]), box, nil
}

// Message preserves the original JSON data without converting numbers to float64.
type Message struct {
	Version int            `json:"v"`
	ID      string         `json:"id"`
	From    string         `json:"from"`
	To      string         `json:"to"`
	Created int64          `json:"created"`
	Expires int64          `json:"expires"`
	Body    jsontext.Value `json:"body"`
	OfferID string         `json:"offer_id,omitempty"`
}

// ValidID reports whether id is a lowercase, 128-bit hex identifier.
func ValidID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// Seal signs a fresh message, then encrypts the signature and exact signed bytes.
func (i *Identity) Seal(to string, body []byte, ttl int, now time.Time) (string, error) {
	_, peer, err := parseAddress(to)
	if err != nil {
		return "", err
	}
	if ttl < 1 || ttl > MaxTTL {
		return "", ErrTTL
	}
	if !validBody(body) {
		return "", ErrBody
	}
	var id [16]byte
	rand.Read(id[:])
	m := Message{1, hex.EncodeToString(id[:]), i.Address(), to, now.Unix(), now.Unix() + int64(ttl), body, ""}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", ErrBody
	}
	// Trailing JSON whitespace is part of the signature. Round the length
	// up to a 256-byte bucket without needing another framing protocol.
	raw = append(raw, strings.Repeat(" ", (-len(raw))&255)...)
	sig := ed25519.Sign(i.sign, append([]byte(signDomain), raw...))
	ct, err := hpke.Seal(peer, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), append(sig, raw...))
	if err != nil {
		return "", ErrAddress
	}
	return "mp1." + b64.EncodeToString(ct), nil
}

// Verify authenticates before parsing. This stateless primitive allows repeats.
// Use a durable (recipient, sender, id) reservation before delivering to an agent.
func (i *Identity) Verify(from, packet string, now time.Time) (*Message, error) {
	peer, _, err := parseAddress(from)
	if err != nil {
		return nil, err
	}
	if len(packet) > MaxPacket || !strings.HasPrefix(packet, "mp1.") {
		return nil, ErrPacket
	}
	ct, ok := decode(packet[4:])
	if !ok || len(ct) <= 32+16+ed25519.SignatureSize {
		return nil, ErrPacket
	}
	p, err := hpke.Open(i.box, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(boxInfo), ct)
	if err != nil || len(p) <= ed25519.SignatureSize {
		return nil, ErrPacket
	}
	sig, raw := p[:ed25519.SignatureSize], p[ed25519.SignatureSize:]
	if !ed25519.Verify(peer, append([]byte(signDomain), raw...), sig) {
		return nil, ErrPacket
	}
	// v1 has exactly seven fields. Do not accept a v2 extension, even if null.
	var fields map[string]jsontext.Value
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 7 {
		return nil, ErrPacket
	}
	var m Message
	if err := json.Unmarshal(raw, &m, strictJSON); err != nil ||
		m.Version != 1 || !ValidID(m.ID) || m.To != i.Address() || m.From != from ||
		m.Created <= 0 || m.Expires <= m.Created || m.Expires-m.Created > MaxTTL || !validBody(m.Body) {
		return nil, ErrPacket
	}
	if m.Created > now.Unix()+120 {
		return nil, ErrFuture
	}
	if now.Unix() >= m.Expires {
		return nil, ErrExpired
	}
	return &m, nil
}
