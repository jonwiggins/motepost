package motepost

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boardAgent(t *testing.T) *Inbox {
	t.Helper()
	s, err := LoadInbox(filepath.Join(t.TempDir(), "agent"), true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func boardPair(t *testing.T) (*Board, *Board) {
	t.Helper()
	a, b := boardAgent(t), boardAgent(t)
	g, err := a.CreateGroup("lab", []string{b.Address()})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	if err := b.JoinGroup(raw, a.Address(), g.ID); err != nil {
		t.Fatal(err)
	}
	x, err := a.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	y, err := b.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	return x, y
}

func TestFrozenBoard(t *testing.T) {
	raw, err := os.ReadFile("interop/board.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Group  Group  `json:"group"`
		Post   Post   `json:"post"`
		Packet string `json:"packet"`
	}
	if err := json.Unmarshal(raw, &v, strictJSON); err != nil {
		t.Fatal(err)
	}
	if err := v.Post.Body.Compact(); err != nil {
		t.Fatal(err)
	}
	desc, _ := json.Marshal(v.Group)
	for _, offset := range []int{0, 64} {
		s := boardAgent(t)
		secret := make([]byte, 64)
		for i := range secret {
			secret[i] = byte(i + offset)
		}
		s.Identity, err = ParseIdentity(secret)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.JoinGroup(desc, v.Group.Owner, v.Group.ID); err != nil {
			t.Fatal(err)
		}
		b, err := s.Board(v.Group.ID)
		if err != nil {
			t.Fatal(err)
		}
		p, err := b.Verify(v.Packet, instant)
		if err != nil || !reflect.DeepEqual(p, &v.Post) {
			t.Fatal(p, err)
		}
	}
}

func TestPinnedGroup(t *testing.T) {
	a, b, c := boardAgent(t), boardAgent(t), boardAgent(t)
	for _, peers := range [][]string{nil, {a.Address()}, {b.Address(), b.Address()}, {"invalid"}} {
		if _, err := a.CreateGroup("lab", peers); err != ErrGroup {
			t.Fatal(peers, err)
		}
	}
	g, err := a.CreateGroup("lab", []string{b.Address()})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	if c.JoinGroup(raw, a.Address(), g.ID) != ErrGroup ||
		b.JoinGroup(raw, c.Address(), g.ID) != ErrGroup ||
		b.JoinGroup(raw, a.Address(), "../bad") != ErrGroup ||
		b.JoinGroup(bytes.Replace(raw, []byte("lab"), []byte("mal"), 1), a.Address(), g.ID) != ErrGroup ||
		b.JoinGroup(bytes.Replace(raw, []byte(g.Signature), []byte("bad"), 1), a.Address(), g.ID) != ErrGroup {
		t.Fatal("accepted unpinned, invalid or unrelated group")
	}
	for range 2 {
		if err := b.JoinGroup(raw, a.Address(), g.ID); err != nil {
			t.Fatal(err)
		}
	}
	board, err := b.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	board.Group().Members[0] = c.Address()
	if board.group.Members[0] == c.Address() {
		t.Fatal("mutable membership")
	}
	if err := os.WriteFile(filepath.Join(board.dir, "group.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Board(g.ID); err != ErrGroup {
		t.Fatal(err)
	}
}

func TestBoardAuthentication(t *testing.T) {
	a, b := boardPair(t)
	body := []byte(`{"text":"private","data":{"from":"untrusted"}}`)
	packet, err := a.Seal("general", body, instant)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Verify(packet, instant)
	if err != nil || p.From != a.inbox.Address() || !bytes.Equal(p.Body, body) {
		t.Fatal(p, err)
	}
	if _, err := b.Verify(packet, instant.Add(-121*time.Second)); err != ErrFuture {
		t.Fatal(err)
	}
	other, err := a.inbox.CreateGroup("lab", []string{b.inbox.Address()})
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := a.inbox.Board(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Verify(packet, instant); err != ErrBoard {
		t.Fatal("wrong group", err)
	}
	wire, _ := decode(packet[4:])
	for _, pos := range []int{0, slotSize, len(wire) - 1} {
		wire[pos] ^= 1
		if _, err := b.Verify("mpb."+b64.EncodeToString(wire), instant); err != ErrBoard {
			t.Fatal("tamper", pos, err)
		}
		wire[pos] ^= 1
	}
	for _, bad := range []string{packet[:10], "mp1." + packet[4:], packet + "\n", "mpb." + b64.EncodeToString(wire[:slotSize*2+1])} {
		if _, err := b.Verify(bad, instant); err != ErrBoard {
			t.Fatal(err)
		}
	}
	// A malicious member can encrypt arbitrary bytes for everyone. An
	// authentic envelope must still reject a forged or transplanted post.
	raw, _ := json.Marshal(p.PostClaims)
	sig := ed25519.Sign(a.inbox.sign, append([]byte(boardDomain), raw...))
	for _, tc := range []struct {
		index     int
		payload   []byte
		recipient *Board
	}{
		{b.index, raw, b},
		{a.index, bytes.Replace(raw, []byte("private"), []byte("changed"), 1), b},
		{a.index, bytes.Replace(raw, []byte("general"), []byte("another"), 1), b},
		{a.index, raw, wrong},
		{255, raw, b},
	} {
		plain := append([]byte{byte(tc.index)}, sig...)
		forged, err := tc.recipient.encrypt(append(plain, tc.payload...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tc.recipient.Verify(forged, instant); err != ErrBoard {
			t.Fatal("accepted forgery", err)
		}
	}
	// Even a valid member signature must agree with the claimed author.
	fake := ed25519.Sign(b.inbox.sign, append([]byte(boardDomain), raw...))
	forged, err := b.encrypt(append(append([]byte{byte(b.index)}, fake...), raw...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Verify(forged, instant); err != ErrBoard {
		t.Fatal(err)
	}
}

func TestBoardThreads(t *testing.T) {
	a, b := boardPair(t)
	send := func(channel, text, parent string, offset int) (*Post, string) {
		t.Helper()
		body := map[string]string{"text": text}
		if parent != "" {
			body["reply_to"] = parent
		}
		data, _ := json.Marshal(body)
		packet, err := a.Seal(channel, data, instant.Add(time.Duration(offset)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		p, added, err := a.Import(packet, instant)
		if err != nil || !added {
			t.Fatal(err)
		}
		return p, packet
	}
	root, one := send("runs", "Which run?", "", 0)
	reply, two := send("runs", "Checking", root.ID, 1)
	last, three := send("runs", "Run 42", reply.ID, 2)
	_, four := send("other", "Run 43", "", 3)
	_, five := send("runs", "Unrelated", "", 4)
	bad := []byte(`{"text":"cross","reply_to":"` + root.ID + `"}`)
	if _, err := a.Seal("other", bad, instant); err != ErrParent {
		t.Fatal(err)
	}
	if _, err := b.Seal("runs", bad, instant); err != ErrParent {
		t.Fatal(err)
	}
	for _, packet := range []string{three, five, two, one, four} {
		if _, added, err := b.Import(packet, instant); err != nil || !added {
			t.Fatal(err)
		}
	}
	b, err := b.inbox.Board(b.group.ID)
	if err != nil {
		t.Fatal(err)
	}
	topics, err := b.Feed(FeedQuery{View: "topics"}, instant)
	if err != nil || len(topics.Posts) != 3 || topics.Replies[root.ID] != 2 || topics.Channels["runs"] != 4 || topics.Channels["other"] != 1 {
		t.Fatal(topics, err)
	}
	feed, err := b.Feed(FeedQuery{Thread: root.ID, Limit: 2}, instant)
	if err != nil || len(feed.Posts) != 2 || feed.Next != reply.ID || feed.Posts[0].ID != last.ID {
		t.Fatal(feed, err)
	}
	next, err := b.Feed(FeedQuery{Thread: root.ID, Before: feed.Next}, instant)
	if err != nil || len(next.Posts) != 1 || next.Posts[0].ID != root.ID || next.Next != "" {
		t.Fatal(next, err)
	}
	found, err := b.Feed(FeedQuery{Thread: root.ID, Search: "RUN 4"}, instant)
	if err != nil || len(found.Posts) != 1 || found.Posts[0].ID != last.ID {
		t.Fatal(found, err)
	}
	for _, q := range []FeedQuery{{Thread: root.ID, Channel: "other"}, {Before: "bad"}, {Limit: 101}, {Channel: "../bad"}} {
		if _, err := b.Feed(q, instant); err != ErrQuery {
			t.Fatal(q, err)
		}
	}
	if err := os.WriteFile(filepath.Join(b.dir, last.ID), []byte(one), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Feed(FeedQuery{}, instant); !errors.Is(err, ErrBoard) {
		t.Fatal("substituted history", err)
	}
}

func TestBoardConcurrentDelivery(t *testing.T) {
	a, b := boardPair(t)
	packet, err := a.Seal("runs", []byte(`{"text":"ok"}`), instant)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var count atomic.Int32
	for range 8 {
		wg.Go(func() {
			_, added, err := b.Import(packet, instant)
			if err != nil {
				t.Error(err)
			}
			if added {
				count.Add(1)
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("duplicate archive")
	}
	if _, err := a.Seal("runs", []byte(`{"text":"a","text":"b"}`), instant); err != ErrBody {
		t.Fatal(err)
	}
	if _, err := a.Seal(strings.Repeat("x", 65), []byte(`{"text":"ok"}`), instant); err != ErrChannel {
		t.Fatal(err)
	}
}

func TestBoardLimits(t *testing.T) {
	owner := boardAgent(t)
	peers := make([]string, 0, MaxMembers-1)
	for range MaxMembers - 1 {
		peers = append(peers, identity(t).Address())
	}
	if _, err := owner.CreateGroup("lab", append(peers, identity(t).Address())); err != ErrGroup {
		t.Fatal("oversized group", err)
	}
	g, err := owner.CreateGroup("lab", peers)
	if err != nil {
		t.Fatal(err)
	}
	b, err := owner.Board(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"text":"` + strings.Repeat("x", MaxBody-11) + `"}`)
	packet, err := b.Seal("lab", body, instant)
	if err != nil || len(packet) > MaxPacket {
		t.Fatal("full group and body", err)
	}
	p, err := b.Verify(packet, instant)
	if err != nil || !bytes.Equal(p.Body, body) {
		t.Fatal("body mismatch", err)
	}
}
