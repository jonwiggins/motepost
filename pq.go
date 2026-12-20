// The v2 profile keeps identity (two signing keys) separate from decryption
// (a fresh X-Wing key per offer). No signing seed derives a decryption key.
package motepost

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
)

const (
	// PQSuite is fixed. New suites require a distinct wire version.
	PQSuite           = "motepost/2/xwing-647a/hkdf-sha256/chacha20poly1305/ed25519+mldsa65"
	MaxOffer          = 16384
	encapsulationSize = 1088 + 32 // ML-KEM-768 encapsulation and X25519 public key
	offerIDSize       = 16
	pqPrefix          = "mp2."
)

var (
	ErrPQAddress = errors.New("expected a pinned mp2_ address")
	ErrOffer     = errors.New("invalid offer, issuer, or intended peer")
	ErrCard      = errors.New("invalid contact card or issuer")
	pqKEM        = hpke.MLKEM768X25519()
	pqSig        = mldsa.MLDSA65()
)

// pqIdentity authenticates messages and offers. Protect its seeds separately
// from pending one-use private keys. It cannot itself decrypt packets.
type pqIdentity struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

func newPQIdentity() (*pqIdentity, error) {
	var seeds [64]byte
	rand.Read(seeds[:])
	defer clear(seeds[:])
	return parsePQIdentity(seeds[:])
}

func parsePQIdentity(raw []byte) (*pqIdentity, error) {
	if len(raw) != 64 || allZero(raw[:32]) || allZero(raw[32:]) {
		return nil, ErrKey
	}
	key, err := mldsa.NewPrivateKey(pqSig, raw[32:])
	if err != nil {
		return nil, ErrKey
	}
	return &pqIdentity{ed25519.NewKeyFromSeed(raw[:32]), key}, nil
}

// Secret returns the two independent private signing seeds. Never transmit.
func (i *pqIdentity) Secret() []byte {
	return append(i.ed.Seed(), i.ml.Bytes()...)
}

func (i *pqIdentity) public() []byte {
	return append(i.ed.Public().(ed25519.PublicKey), i.ml.PublicKey().Bytes()...)
}

func pqAddress(public []byte) string {
	h := sha3.Sum384(append([]byte(PQSuite+"/id\x00"), public...))
	return "mp2_" + b64.EncodeToString(h[:])
}

func (i *pqIdentity) Address() string { return pqAddress(i.public()) }

func ValidPQAddress(s string) bool {
	if len(s) != 68 || !strings.HasPrefix(s, "mp2_") {
		return false
	}
	raw, ok := decode(s[4:])
	return ok && len(raw) == 48 && !allZero(raw)
}

func authSize() int {
	return ed25519.PublicKeySize + pqSig.PublicKeySize() + ed25519.SignatureSize + pqSig.SignatureSize()
}

// Both signatures are mandatory over the same domain-separated bytes. A
// verifier pins both public keys together, before attempting verification.
func (i *pqIdentity) sign(kind string, raw []byte) ([]byte, error) {
	payload := append([]byte(PQSuite+"/"+kind+"\x00"), raw...)
	sig, err := i.ml.Sign(rand.Reader, payload, &mldsa.Options{Context: PQSuite})
	if err != nil {
		return nil, ErrKey
	}
	out := append(i.public(), ed25519.Sign(i.ed, payload)...)
	return append(out, sig...), nil
}

func verifyAuth(kind, issuer string, raw, auth []byte) bool {
	n := ed25519.PublicKeySize + pqSig.PublicKeySize()
	if len(auth) != authSize() || pqAddress(auth[:n]) != issuer {
		return false
	}
	payload := append([]byte(PQSuite+"/"+kind+"\x00"), raw...)
	if !ed25519.Verify(auth[:ed25519.PublicKeySize], payload, auth[n:n+ed25519.SignatureSize]) {
		return false
	}
	pk, err := mldsa.NewPublicKey(pqSig, auth[ed25519.PublicKeySize:n])
	return err == nil && mldsa.Verify(pk, payload, auth[n+ed25519.SignatureSize:], &mldsa.Options{Context: PQSuite}) == nil
}

// Offer is a signed, single-use encryption key addressed to Peer. From is
// the future recipient. Distribute it only to the intended sender.
type Offer struct {
	Version int    `json:"v"`
	ID      string `json:"id"`
	From    string `json:"from"`
	Peer    string `json:"peer"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	Key     string `json:"key"`
	Auth    string `json:"auth,omitempty"`
}

// Offers and cards use canonical JSON for a closed set of small, typed
// claims. This permits whitespace or member order changes during transport.
func canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	raw := jsontext.Value(b)
	if err := raw.Canonicalize(); err != nil {
		return nil, err
	}
	return raw, nil
}

func offerID(key []byte) string {
	h := sha3.Sum384(append([]byte(PQSuite+"/offer-id\x00"), key...))
	return hex.EncodeToString(h[:offerIDSize])
}

func timeBounds(created, expires int64, now time.Time, invalid error) error {
	if created <= 0 || expires <= created || expires > 253402300799 || expires-created > MaxTTL {
		return invalid
	}
	if created > now.Unix()+120 {
		return ErrFuture
	}
	if expires <= now.Unix() {
		return ErrExpired
	}
	return nil
}

// Offer returns the public offer and a separate secret seed. Store the seed
// exactly once, together with the authorized peer and expiry, before sharing.
func (i *pqIdentity) Offer(peer string, ttl int, now time.Time) (*Offer, []byte, error) {
	if !ValidPQAddress(peer) {
		return nil, nil, ErrPQAddress
	}
	if ttl < 1 || ttl > MaxTTL {
		return nil, nil, ErrTTL
	}
	sk, err := pqKEM.GenerateKey()
	if err != nil {
		return nil, nil, ErrKey
	}
	pub := sk.PublicKey().Bytes()
	o := &Offer{Version: 2, ID: offerID(pub), From: i.Address(), Peer: peer, Created: now.Unix(), Expires: now.Unix() + int64(ttl), Key: b64.EncodeToString(pub)}
	raw, err := canonical(o)
	if err != nil {
		return nil, nil, ErrOffer
	}
	auth, err := i.sign("offer", raw)
	if err != nil {
		return nil, nil, err
	}
	o.Auth = b64.EncodeToString(auth)
	seed, err := sk.Bytes()
	if err != nil || len(seed) != 32 {
		return nil, nil, ErrKey
	}
	return o, seed, nil
}

// CheckOffer checks issuer and peer against independent local pins, along
// with both signatures, suite, key, key identifier and time bounds.
func CheckOffer(raw []byte, issuer, peer string, now time.Time) (*Offer, error) {
	if !ValidPQAddress(issuer) || !ValidPQAddress(peer) {
		return nil, ErrPQAddress
	}
	var o Offer
	if len(raw) > MaxOffer || json.Unmarshal(raw, &o, strictJSON) != nil || o.Version != 2 || o.From != issuer || o.Peer != peer || !ValidID(o.ID) {
		return nil, ErrOffer
	}
	key, ok := decode(o.Key)
	if !ok || o.ID != offerID(key) {
		return nil, ErrOffer
	}
	if _, err := pqKEM.NewPublicKey(key); err != nil {
		return nil, ErrOffer
	}
	claims := o
	claims.Auth = ""
	data, err := canonical(claims)
	auth, ok := decode(o.Auth)
	if err != nil || !ok || !verifyAuth("offer", issuer, data, auth) {
		return nil, ErrOffer
	}
	if err := timeBounds(o.Created, o.Expires, now, ErrOffer); err != nil {
		return nil, err
	}
	return &o, nil
}

// Seal verifies a one-time offer before encrypting. The caller must atomically
// mark the offer spent before releasing any ciphertext to the transport.
func (i *pqIdentity) Seal(to string, offer, body []byte, ttl int, now time.Time) (string, string, *Offer, error) {
	if ttl < 1 || ttl > MaxTTL {
		return "", "", nil, ErrTTL
	}
	if !validBody(body) {
		return "", "", nil, ErrBody
	}
	o, err := CheckOffer(offer, to, i.Address(), now)
	if err != nil {
		return "", "", nil, err
	}
	key, _ := decode(o.Key)
	pk, err := pqKEM.NewPublicKey(key)
	if err != nil {
		return "", "", nil, ErrOffer
	}
	var id [16]byte
	rand.Read(id[:])
	m := Message{Version: 2, ID: hex.EncodeToString(id[:]), From: i.Address(), To: to, Created: now.Unix(), Expires: min(o.Expires, now.Unix()+int64(ttl)), Body: body, OfferID: o.ID}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", "", nil, ErrBody
	}
	raw = append(raw, strings.Repeat(" ", (-len(raw))&255)...)
	auth, err := i.sign("message", raw)
	if err != nil {
		return "", "", nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(PQSuite))
	if err != nil || len(enc) != encapsulationSize {
		return "", "", nil, ErrOffer
	}
	header, _ := hex.DecodeString(o.ID)
	ct, err := s.Seal(append([]byte(pqPrefix), header...), append(auth, raw...))
	if err != nil {
		return "", "", nil, ErrPacket
	}
	return pqPrefix + b64.EncodeToString(append(append(header, enc...), ct...)), m.ID, o, nil
}

func splitPQ(packet string) ([]byte, error) {
	if len(packet) > MaxPacket || !strings.HasPrefix(packet, pqPrefix) {
		return nil, ErrPacket
	}
	p, ok := decode(packet[len(pqPrefix):])
	if !ok || len(p) <= offerIDSize+encapsulationSize+16+authSize() {
		return nil, ErrPacket
	}
	return p, nil
}

// PacketOfferID extracts an UNAUTHENTICATED routing identifier for local lookup.
func PacketOfferID(packet string) (string, error) {
	p, err := splitPQ(packet)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(p[:offerIDSize]), nil
}

// Verify checks a v2 packet. The stateful caller must also enforce the peer
// and expiry recorded at issue, and consume the private key before delivery.
func (i *pqIdentity) Verify(from, packet string, seed []byte, now time.Time) (*Message, error) {
	if !ValidPQAddress(from) {
		return nil, ErrPQAddress
	}
	p, err := splitPQ(packet)
	if err != nil {
		return nil, err
	}
	header := p[:offerIDSize]
	id := hex.EncodeToString(header)
	sk, err := pqKEM.NewPrivateKey(seed)
	if err != nil || offerID(sk.PublicKey().Bytes()) != id {
		return nil, ErrPacket
	}
	enc := p[offerIDSize : offerIDSize+encapsulationSize]
	r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(PQSuite))
	if err != nil {
		return nil, ErrPacket
	}
	plain, err := r.Open(append([]byte(pqPrefix), header...), p[offerIDSize+encapsulationSize:])
	if err != nil || len(plain) <= authSize() {
		return nil, ErrPacket
	}
	raw := plain[authSize():]
	if len(raw)%256 != 0 || !verifyAuth("message", from, raw, plain[:authSize()]) {
		return nil, ErrPacket
	}
	var m Message
	if json.Unmarshal(raw, &m, strictJSON) != nil || m.Version != 2 || !ValidID(m.ID) || m.From != from || m.To != i.Address() || m.OfferID != id || !validBody(m.Body) {
		return nil, ErrPacket
	}
	if err := timeBounds(m.Created, m.Expires, now, ErrPacket); err != nil {
		return nil, err
	}
	return &m, nil
}
