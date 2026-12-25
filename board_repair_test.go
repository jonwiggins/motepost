package motepost

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The point u=1 parses as a public key, but every exchange with it is zero.
func TestUnusableMemberKey(t *testing.T) {
	s := boardAgent(t)
	low := make([]byte, 32)
	low[0] = 1
	pub, _, _ := ed25519.GenerateKey(nil)
	bad := "mp1_" + b64.EncodeToString(append(slices.Clone([]byte(pub)), low...))
	if !ValidAddress(bad) {
		t.Fatal("fixture no longer parses")
	}
	if _, err := s.CreateGroup("lab", []string{bad}); err != ErrGroup {
		t.Fatal("created a group that cannot post", err)
	}
	owner := boardAgent(t)
	members := []string{owner.Address(), s.Address(), bad}
	slices.Sort(members)
	g := Group{Version: 1, Name: "lab", Nonce: randomID(), Owner: owner.Address(), Members: members}
	data, id, err := g.claims()
	if err != nil {
		t.Fatal(err)
	}
	g.ID, g.Signature = id, b64.EncodeToString(ed25519.Sign(owner.sign, data))
	raw, _ := json.Marshal(g)
	if err = s.JoinGroup(raw, owner.Address(), id); err != ErrGroup {
		t.Fatal("joined a group that cannot post", err)
	}
	if entries, _ := filepath.Glob(filepath.Join(s.home, "g_*")); len(entries) != 0 {
		t.Fatal("left a group behind", entries)
	}
}

// deliver runs one mailbox sync and one stream sync of the same packet.
func deliver(b *Board, packet string) map[string]error {
	_, mailbox := b.Sync([]string{"r_" + randomID()}, func(string) (string, error) { return packet, nil })
	_, stream := b.SyncStream(randomID(), func(after int64) (StreamPage, error) {
		return StreamPage{After: after, Packets: []string{packet}}, nil
	})
	return map[string]error{"mailbox": mailbox, "stream": stream}
}

func TestSyncReportsDamagedFile(t *testing.T) {
	a, b := boardPair(t)
	packet, err := a.Seal("ops", []byte(`{"text":"kept"}`), instant)
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := b.Import(packet, instant)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(b.dir, p.ID), []byte("mpb.damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, err := range deliver(b, packet) {
		if !errors.Is(err, ErrArchive) {
			t.Fatal(name, err)
		}
	}
	// Someone else's broken packet still counts as skipped.
	r, err := b.Sync([]string{"r_" + randomID()}, func(string) (string, error) { return "mpb.bad", nil })
	if err != nil || r.Skipped != 1 {
		t.Fatal(r, err)
	}
}
