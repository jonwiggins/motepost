package motepost

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"time"
)

const (
	boardDomain = "motepost/board/1/sign\x00"
	boardBox    = "motepost/board/1/key\x00"
	slotSize    = 32 + 32 + 16 // X25519 encapsulation, encrypted key, AEAD tag
)

// Post is verified against the local group. ID is derived from the exact
// signed bytes, so another member cannot choose the same ID for a new post.
type Post struct {
	ID string `json:"id"`
	PostClaims
}

type PostClaims struct {
	Version int            `json:"v"`
	Group   string         `json:"group"`
	Channel string         `json:"channel"`
	From    string         `json:"from"`
	Nonce   string         `json:"nonce"`
	Created int64          `json:"created"`
	Body    jsontext.Value `json:"body"`
}

func postID(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:16])
}

func (b *Board) keyInfo(addr string) []byte {
	return []byte(boardBox + b.group.ID + addr)
}

func boardCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal signs once, encrypts the post once, and wraps a fresh content key
// separately for each member. No shared signing key or online authority.
func (b *Board) Seal(channel string, body []byte, now time.Time) (string, error) {
	if !slug.MatchString(channel) {
		return "", ErrChannel
	}
	if !validBody(body) {
		return "", ErrBody
	}
	if parent := replyID(body); parent != "" {
		p, _, err := b.Read(parent, now)
		if err != nil || p.Channel != channel {
			return "", ErrParent
		}
	}
	m := PostClaims{1, b.group.ID, channel, b.inbox.Address(), randomID(), now.Unix(), body}
	raw, err := json.Marshal(m)
	if err != nil || now.Unix() <= 0 {
		return "", ErrBoard
	}
	raw = append(raw, strings.Repeat(" ", (-len(raw))&255)...)
	sig := ed25519.Sign(b.inbox.sign, append([]byte(boardDomain), raw...))
	plain := append([]byte{byte(b.index)}, sig...)
	return b.encrypt(append(plain, raw...))
}

func (b *Board) encrypt(plain []byte) (string, error) {
	var key [32]byte
	rand.Read(key[:])
	aead, err := boardCipher(key[:])
	if err != nil {
		return "", err
	}
	slots := make([]byte, 0, len(b.group.Members)*slotSize)
	for _, addr := range b.group.Members {
		_, box, err := parseAddress(addr)
		if err != nil {
			return "", ErrGroup
		}
		slot, err := hpke.Seal(box, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), b.keyInfo(addr), key[:])
		if err != nil || len(slot) != slotSize {
			return "", ErrGroup
		}
		slots = append(slots, slot...)
	}
	ct := aead.Seal(nil, nil, plain, slots)
	packet := "mpb." + b64.EncodeToString(append(slots, ct...))
	if len(packet) > MaxPacket {
		return "", ErrBoard
	}
	return packet, nil
}

// Verify authenticates the original member before parsing the signed JSON.
// This stateless operation permits repeat reads. Import deduplicates on disk.
func (b *Board) Verify(packet string, now time.Time) (*Post, error) {
	if len(packet) > MaxPacket || !strings.HasPrefix(packet, "mpb.") {
		return nil, ErrBoard
	}
	wire, ok := decode(packet[4:])
	n := slotSize * len(b.group.Members)
	if !ok || len(wire) <= n {
		return nil, ErrBoard
	}
	slot := wire[b.index*slotSize : (b.index+1)*slotSize]
	key, err := hpke.Open(b.inbox.box, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), b.keyInfo(b.inbox.Address()), slot)
	if err != nil || len(key) != 32 {
		return nil, ErrBoard
	}
	aead, err := boardCipher(key)
	if err != nil {
		return nil, ErrBoard
	}
	plain, err := aead.Open(nil, nil, wire[n:], wire[:n])
	if err != nil || len(plain) <= 1+ed25519.SignatureSize || int(plain[0]) >= len(b.group.Members) {
		return nil, ErrBoard
	}
	from := b.group.Members[plain[0]]
	pub, _, err := parseAddress(from)
	const start = 1 + ed25519.SignatureSize
	sig, raw := plain[1:start], plain[start:]
	data := append([]byte(boardDomain), raw...)
	if err != nil || !ed25519.Verify(pub, data, sig) {
		return nil, ErrBoard
	}
	var m PostClaims
	if json.Unmarshal(raw, &m, strictJSON) != nil || m.Version != 1 || m.Group != b.group.ID || m.From != from ||
		!slug.MatchString(m.Channel) || !ValidID(m.Nonce) || m.Created <= 0 || !validBody(m.Body) {
		return nil, ErrBoard
	}
	if m.Created > now.Unix()+120 {
		return nil, ErrFuture
	}
	return &Post{postID(data), m}, nil
}
