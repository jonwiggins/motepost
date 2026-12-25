package motepost

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestContextTrail(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		t.Run(fmt.Sprint("indexed=", indexed), func(t *testing.T) {
			if indexed && migrateArchive == nil {
				t.Skip("requires -tags indexed")
			}
			a, b := boardPair(t)
			if indexed {
				if err := b.Index(instant); err != nil {
					t.Fatal(err)
				}
			}
			var ids, sealed []string
			for i := range 4 {
				body := `{"text":"post"}`
				if i > 0 {
					body = `{"text":"post","reply_to":"` + ids[i-1] + `"}`
				}
				packet, err := a.Seal("runs", []byte(body), instant)
				if err != nil {
					t.Fatal(err)
				}
				p, _, err := a.Import(packet, instant)
				if err != nil {
					t.Fatal(err)
				}
				ids, sealed = append(ids, p.ID), append(sealed, packet)
			}
			// Everything except the second post reaches the reader.
			for _, i := range []int{3, 2, 0} {
				if _, _, err := b.Import(sealed[i], instant); err != nil {
					t.Fatal(err)
				}
			}
			check := func(id string, limit int, want string) {
				t.Helper()
				trail, err := b.Context("runs", id, limit, instant)
				if err != nil {
					t.Fatal(err)
				}
				posts := len(trail.Posts)
				trail.Posts = []*Post{}
				raw, _ := json.Marshal(trail)
				if got := fmt.Sprint(posts, string(raw)); got != want {
					t.Fatalf("got %s want %s", got, want)
				}
			}
			missing := `{"posts":[],"incomplete":true,"missing_parent":"` + ids[1] + `"}`
			check(ids[3], 5, "2"+missing)
			check(ids[3], 2, "2"+missing)
			check(ids[3], 1, `1{"posts":[],"next":"`+ids[2]+`","incomplete":true}`)
			check(ids[2], 5, "1"+missing)
			check(ids[0], 5, `1{"posts":[]}`)
			if _, _, err := b.Import(sealed[1], instant); err != nil {
				t.Fatal(err)
			}
			check(ids[3], 5, `4{"posts":[]}`)
			check(ids[3], 4, `4{"posts":[]}`)
			if _, err := b.Context("other", ids[3], 5, instant); err != ErrQuery {
				t.Fatal(err)
			}
			// A member can sign a reply that names a post in another channel.
			raw, _ := json.Marshal(PostClaims{1, a.group.ID, "other", a.inbox.Address(), randomID(), instant.Unix(), []byte(`{"text":"x","reply_to":"` + ids[0] + `"}`)})
			packet := signRaw(t, a, raw)
			p, _, err := b.Import(packet, instant)
			if err != nil {
				t.Fatal(err)
			}
			trail, err := b.Context("other", p.ID, 5, instant)
			if err != nil || len(trail.Posts) != 1 || !trail.Incomplete || trail.MissingParent != ids[0] {
				t.Fatal(trail, err)
			}
			// Damage is an error, never a shorter trail.
			if !indexed {
				if err := os.WriteFile(filepath.Join(b.dir, ids[1]), []byte(sealed[0]), 0600); err != nil {
					t.Fatal(err)
				}
				if trail, err := b.Context("runs", ids[3], 5, instant); err != ErrBoard {
					t.Fatal(trail, err)
				}
			}
		})
	}
}

func signRaw(t *testing.T, b *Board, raw []byte) string {
	t.Helper()
	sig := ed25519.Sign(b.inbox.sign, append([]byte(boardDomain), raw...))
	packet, err := b.encrypt(append(append([]byte{byte(b.index)}, sig...), raw...))
	if err != nil {
		t.Fatal(err)
	}
	return packet
}
