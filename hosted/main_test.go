package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jonwiggins/motepost/internal/relay"
)

var testTokens = map[*relay.Client]string{}

func testService(t *testing.T) (service, int64, *relay.Client, *relay.Client) {
	t.Helper()
	ctx := context.Background()
	url := os.Getenv("MOTEPOST_TEST_DATABASE_URL")
	if url == "" && os.Getenv("CI") != "" {
		t.Fatal("CI must set MOTEPOST_TEST_DATABASE_URL")
	}
	if url == "" {
		t.Skip("set MOTEPOST_TEST_DATABASE_URL to a disposable database")
	}
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err = db.Exec(ctx, schema); err != nil {
		t.Fatal(err)
	}
	s := newService(db)
	s.ready.Store(true)
	dir := filepath.Join(t.TempDir(), "private", "box")
	if err = s.provision(ctx, dir, 1<<30); err != nil {
		t.Fatal(err)
	}
	var id int64
	hash, _ := os.ReadFile(filepath.Join(dir, "view.sha256"))
	if err = db.QueryRow(ctx, "SELECT id FROM mp_boxes WHERE viewer=$1", hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec(ctx, "DELETE FROM mp_packets WHERE box=$1", id)
		db.Exec(ctx, "DELETE FROM mp_boxes WHERE id=$1", id)
	})
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	client := func(role string) *relay.Client {
		c, e := relay.NewClient(srv.URL, filepath.Join(dir, role+".token"))
		if e != nil {
			t.Fatal(e)
		}
		token, e := os.ReadFile(filepath.Join(dir, role+".token"))
		if e != nil {
			t.Fatal(e)
		}
		testTokens[c] = strings.TrimSpace(string(token))
		return c
	}
	return s, id, client("view"), client("write")
}
func TestConcurrent(t *testing.T) {
	s, id, v, w := testService(t)
	var wg sync.WaitGroup
	for j := range 8 {
		wg.Go(func() {
			for i := range 40 {
				packet := "mpb." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprint(j, "-", i)))
				first, e := w.Post(packet)
				again, e2 := w.Post(packet)
				if e != nil || e2 != nil || first != again {
					t.Errorf("retry failed %v %v", e, e2)
					return
				}
			}
		})
	}
	wg.Wait()
	seen := map[string]bool{}
	for {
		page, err := v.Stream(int64(len(seen)))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range page.Packets {
			if seen[p] {
				t.Fatal("duplicate")
			}
			seen[p] = true
		}
		if !page.More {
			break
		}
	}
	if len(seen) != 320 {
		t.Fatal(len(seen))
	}
	page, err := v.Stream(320)
	if err != nil || len(page.Packets) != 0 {
		t.Fatal(page, err)
	}
	if _, err = v.Stream(321); err == nil {
		t.Fatal("missed rewind")
	}
	if _, err = s.db.Exec(t.Context(), "UPDATE mp_boxes SET quota=used WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Post("mpb.AAAA"); !errors.Is(err, relay.ErrFull) {
		t.Fatal(err)
	}
	if _, err = w.Post("mp1.AAAA"); err == nil {
		t.Fatal("non-board packet")
	}
	if _, err = v.Post("mpb.AAAA"); err == nil {
		t.Fatal("view wrote")
	}
	if _, err = w.Stream(0); err == nil {
		t.Fatal("writer read")
	}
}

func TestMillion(t *testing.T) {
	if os.Getenv("MOTEPOST_LOAD") != "1" {
		t.Skip("opt-in million-row test")
	}
	s, id, v, _ := testService(t)
	start := time.Now()
	// Synthetic opaque payloads, no signing/decryption in this transport test.
	_, err := s.db.Exec(t.Context(), `INSERT INTO mp_packets(box,seq,digest,packet)
 SELECT $1,i,sha256(int8send(i)),convert_to('mpb.'||repeat('A',768)||encode(int8send(i),'hex'),'UTF8') FROM generate_series(1,1000000) i`, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(t.Context(), "UPDATE mp_boxes SET head=1000000,used=788000000 WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	t.Log("seed", time.Since(start))
	start = time.Now()
	for range 100 {
		page, e := v.Stream(999900)
		if e != nil || len(page.Packets) != 100 || page.More {
			t.Fatal(e)
		}
	}
	t.Log("mean 100-packet tail request", time.Since(start)/100)
}

func TestWaitingReader(t *testing.T) {
	s, box, v, w := testService(t)
	done := make(chan error, 1)
	go func() {
		page, e := v.WaitStream(0)
		if e == nil && (len(page.Packets) != 1 || page.Packets[0] != "mpb.AAAA") {
			e = errors.New("lost notification")
		}
		done <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.events.mu.Lock()
		waiting := s.events.boxes[box] != nil
		s.events.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no subscriber")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := w.Post("mpb.AAAA"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missed wake")
	}
}
