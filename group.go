package motepost

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

const (
	MaxGroup    = 32768
	MaxMembers  = 256
	groupDomain = "motepost/group/1\x00"
)

var (
	ErrGroup   = errors.New("invalid group, membership, signature or pin")
	ErrBoard   = errors.New("invalid board packet, group or author")
	ErrChannel = errors.New("expected a lowercase channel slug of 1 to 64 characters")
	ErrParent  = errors.New("reply parent missing from this channel")
	slug       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	groupID    = regexp.MustCompile(`^g_[0-9a-f]{64}$`)
)

// ValidChannel checks a channel slug.
func ValidChannel(name string) bool { return slug.MatchString(name) }

// Group is an immutable, owner-signed snapshot. Changing the audience
// requires a new group and independent distribution of its pin.
type Group struct {
	Version   int      `json:"v"`
	Name      string   `json:"name"`
	Nonce     string   `json:"nonce"`
	Owner     string   `json:"owner"`
	Members   []string `json:"members"`
	ID        string   `json:"id,omitempty"`
	Signature string   `json:"signature,omitempty"`
}

func randomID() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

// Never allow two agents in a roster to share a signing or encryption key.
func (g Group) claims() ([]byte, string, error) {
	if g.Version != 1 || !slug.MatchString(g.Name) || !ValidID(g.Nonce) ||
		len(g.Members) < 2 || len(g.Members) > MaxMembers ||
		!slices.IsSorted(g.Members) || !slices.Contains(g.Members, g.Owner) {
		return nil, "", ErrGroup
	}
	signers, boxes := map[string]bool{}, map[string]bool{}
	for _, addr := range g.Members {
		pub, box, err := parseAddress(addr)
		if err != nil || signers[string(pub)] || boxes[string(box.Bytes())] {
			return nil, "", ErrGroup
		}
		signers[string(pub)], boxes[string(box.Bytes())] = true, true
	}
	g.ID, g.Signature = "", ""
	raw, err := canonical(g)
	if err != nil {
		return nil, "", ErrGroup
	}
	data := append([]byte(groupDomain), raw...)
	h := sha256.Sum256(data)
	return data, "g_" + hex.EncodeToString(h[:]), nil
}

// sealable tries every member's encryption key. Some malformed public keys
// parse but can never receive a message. The roster is immutable, so one of
// them would make every later post fail for the whole group.
func (g Group) sealable() error {
	for _, addr := range g.Members {
		_, box, err := parseAddress(addr)
		if err != nil {
			return ErrGroup
		}
		if _, err = hpke.Seal(box, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil, nil); err != nil {
			return ErrGroup
		}
	}
	return nil
}

// CreateGroup includes the local identity automatically and pins the result.
func (s *Inbox) CreateGroup(name string, peers []string) (*Group, error) {
	members := append([]string{s.Address()}, peers...)
	slices.Sort(members)
	g := Group{Version: 1, Name: name, Nonce: randomID(), Owner: s.Address(), Members: members}
	data, id, err := g.claims()
	if err != nil {
		return nil, err
	}
	if err = g.sealable(); err != nil {
		return nil, err
	}
	g.ID, g.Signature = id, b64.EncodeToString(ed25519.Sign(s.sign, data))
	return &g, s.saveGroup(&g)
}

func (s *Inbox) checkGroup(raw []byte, owner, id string) (*Group, error) {
	var g Group
	if len(raw) > MaxGroup || json.Unmarshal(raw, &g, strictJSON) != nil ||
		owner != "" && g.Owner != owner || g.ID != id || !slices.Contains(g.Members, s.Address()) {
		return nil, ErrGroup
	}
	data, want, err := g.claims()
	pub, _, keyErr := parseAddress(g.Owner)
	sig, ok := decode(g.Signature)
	if err != nil || id != want || keyErr != nil || !ok || !ed25519.Verify(pub, data, sig) {
		return nil, ErrGroup
	}
	return &g, nil
}

// JoinGroup requires both pins from a trusted source outside the invitation.
func (s *Inbox) JoinGroup(raw []byte, owner, id string) error {
	if !ValidAddress(owner) {
		return ErrGroup
	}
	g, err := s.checkGroup(raw, owner, id)
	if err != nil {
		return err
	}
	if err = g.sealable(); err != nil {
		return err
	}
	return s.saveGroup(g)
}

func (s *Inbox) saveGroup(g *Group) error {
	dir := filepath.Join(s.home, g.ID)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := private(dir, true); err != nil {
		return err
	}
	if err := syncDir(s.home); err != nil {
		return err
	}
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	err = publish(filepath.Join(dir, "group.json"), data)
	if errors.Is(err, os.ErrExist) {
		_, err = s.Board(g.ID)
	}
	return err
}

// Board keeps its verified membership private. A caller cannot add a
// recipient by modifying the public snapshot returned by Group.
type Board struct {
	inbox *Inbox
	dir   string
	group Group
	index int
}

func (b *Board) Group() Group {
	g := b.group
	g.Members = slices.Clone(g.Members)
	return g
}

// Board opens a locally pinned group. The ID commits to the owner as well
// as the full roster, so an on-disk replacement cannot change either.
func (s *Inbox) Board(id string) (*Board, error) {
	if !groupID.MatchString(id) {
		return nil, ErrGroup
	}
	dir := filepath.Join(s.home, id)
	path := filepath.Join(dir, "group.json")
	if private(dir, true) != nil || private(path, false) != nil {
		return nil, ErrGroup
	}
	raw, err := read(path, MaxGroup)
	if err != nil {
		return nil, err
	}
	g, err := s.checkGroup(raw, "", id)
	if err != nil {
		return nil, err
	}
	b := &Board{inbox: s, dir: dir, group: *g, index: slices.Index(g.Members, s.Address())}
	if _, err = b.store(); err != nil {
		return nil, err
	}
	return b, nil
}
