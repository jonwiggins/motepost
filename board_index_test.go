//go:build indexed

package motepost

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestIndexedArchive(t *testing.T) {
	a, b := boardPair(t)
	now := time.Now()
	add := func(channel string, when time.Time) string {
		packet, err := a.Seal(channel, []byte(`{"text":"sensitive words here"}`), when)
		if err != nil {
			t.Fatal(err)
		}
		p, ok, err := b.Import(packet, now)
		if !ok || err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	first := add("privatechannel", now)
	other := add("hidden", now)
	q := FeedQuery{Channel: "privatechannel", Limit: 1}
	before, e := b.Feed(q, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.Index(now); e != nil {
		t.Fatal(e)
	}
	b, e = b.inbox.Board(b.group.ID)
	if e != nil {
		t.Fatal(e)
	}
	after, e := b.Feed(q, now)
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal(after, e)
	}
	last := add("privatechannel", now.Add(-time.Hour))
	after, e = b.Feed(q, now)
	if e != nil || after.Next != first || after.Posts[0].ID != first {
		t.Fatal(after, e)
	}
	q.Before = after.Next
	q.Search = "WORDS"
	after, e = b.Feed(q, now)
	if e != nil || after.Next != "" || after.Posts[0].ID != last {
		t.Fatal(after, e)
	}
	q = FeedQuery{Channel: "privatechannel", View: "catchup", Limit: 1}
	after, e = b.Feed(q, now)
	if e != nil || after.Cursor != first || after.Next != first {
		t.Fatal(after, e)
	}
	q.After = first
	after, e = b.Feed(q, now)
	if e != nil || after.Cursor != last || after.Next != "" {
		t.Fatal(after, e)
	}
	q.After = last
	after, e = b.Feed(q, now)
	if e != nil || len(after.Posts) != 0 || after.Cursor != last {
		t.Fatal(after, e)
	}
	q.After = other
	if _, e = b.Feed(q, now); e != ErrQuery {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(b.dir, archiveName))
	if e != nil || bytes.Contains(raw, []byte("sensitive words")) || bytes.Contains(raw, []byte("privatechannel")) {
		t.Fatal("index privacy", e)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, _, e := b.Read(first, now); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	// A stale index pointing at a different channel must fail closed.
	e = b.archive.(*boltArchive).run(true, func(tx *bolt.Tx) error {
		bucket := tx.Bucket(packets)
		return bucket.Put([]byte(first), bucket.Get([]byte(other)))
	})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Feed(FeedQuery{Channel: "privatechannel"}, now); e != ErrBoard {
		t.Fatal(e)
	}
}

// TestSignedLoad is opt-in because every fixture is signed, encrypted for
// two independent recipients, and verified on import. No mock records.
func TestSignedLoad(t *testing.T) {
	count, err := strconv.Atoi(os.Getenv("MOTEPOST_SIGNED_LOAD"))
	if err != nil || count <= 0 {
		t.Skip("set MOTEPOST_SIGNED_LOAD to a positive count")
	}
	sender, receiver := boardPair(t)
	now := time.Now()
	if err = receiver.Index(now); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for done := 0; done < count; {
		n := min(count-done, 1024)
		records := make([]verifiedPacket, n)
		var wg sync.WaitGroup
		for worker := range 6 {
			wg.Go(func() {
				for j := worker; j < n; j += 6 {
					packet, e := sender.Seal("builds", []byte(`{"text":"Test passed"}`), now)
					if e != nil {
						t.Error(e)
						return
					}
					p, e := receiver.Verify(packet, now)
					if e != nil {
						t.Error(e)
						return
					}
					records[j] = verifiedPacket{p, packet}
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		added, e := receiver.archive.batch(records, now)
		if e != nil || added != n {
			t.Fatal(added, e)
		}
		done += n
		if done%102400 == 0 {
			t.Log(done, time.Since(start))
		}
	}
	t.Log("signed imports", count, time.Since(start))
	times := []time.Duration{}
	for range 100 {
		start = time.Now()
		page, e := receiver.Feed(FeedQuery{Channel: "builds", Limit: 5}, now)
		if e != nil || len(page.Posts) != min(count, 5) {
			t.Fatal(e)
		}
		times = append(times, time.Since(start))
	}
	slices.Sort(times)
	t.Log("five verified posts, median", times[49], "p95", times[94])
	for i := range times {
		start = time.Now()
		page, e := receiver.Feed(FeedQuery{Channel: "builds", View: "topics", Limit: 5}, now)
		if e != nil || len(page.Posts) != min(count, 5) {
			t.Fatal(e)
		}
		times[i] = time.Since(start)
	}
	slices.Sort(times)
	t.Log("five topics, median", times[49], "p95", times[94])
}

func TestIndexedTopicsMatchFileArchive(t *testing.T) {
	a, b := boardPair(t)
	if err := b.Index(instant); err != nil {
		t.Fatal(err)
	}
	var packets []string
	send := func(channel, text, parent string, offset int) string {
		body := map[string]string{"text": text}
		if parent != "" {
			body["reply_to"] = parent
		}
		data, _ := json.Marshal(body)
		packet, err := a.Seal(channel, data, instant.Add(time.Duration(offset)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		post, _, err := a.Import(packet, instant)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, packet)
		return post.ID
	}
	first := send("lab", "first", "", 1)
	second := send("lab", "second", "", 5)
	reply := send("lab", "child", first, 2)
	nested := send("lab", "nested", reply, 3)
	send("lab", "other", first, 4)
	send("lab", "newest", nested, 9)
	send("lab", "late", reply, 0)
	send("hidden", "first", "", 12)
	for _, i := range []int{3, 5, 1, 4, 2, 7, 0, 6} {
		if _, _, err := b.Import(packets[i], instant); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []FeedQuery{
		{Channel: "lab", View: "topics"}, {Channel: "lab", View: "topics", Limit: 1},
		{Channel: "lab", View: "topics", Before: first}, {Channel: "lab", View: "topics", Before: second},
		{Channel: "lab", View: "topics", Search: "first"}, {Channel: "lab", View: "topics", Search: "child"},
		{Channel: "lab", Thread: first, Limit: 2}, {Channel: "lab", Thread: reply}, {Channel: "lab", Thread: nested, Search: "newest"},
	} {
		want, e := a.Feed(q, instant)
		got, err := b.Feed(q, instant)
		if e != nil || err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%+v: %v %v, got %+v want %+v", q, e, err, got, want)
		}
	}
}
