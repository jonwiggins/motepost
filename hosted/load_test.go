package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jonwiggins/motepost/internal/relay"
)

// tally counts health queries and the packet rows the database returns.
type tally struct{ checks, rows atomic.Int64 }

type packetQuery struct{}

func (n *tally) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "transaction_read_only") {
		n.checks.Add(1)
	}
	return context.WithValue(ctx, packetQuery{}, strings.Contains(q.SQL, "SELECT seq, packet"))
}

func (n *tally) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if packets, _ := ctx.Value(packetQuery{}).(bool); packets {
		n.rows.Add(q.CommandTag.RowsAffected())
	}
}

func tracedService(t *testing.T, base service) (service, *tally) {
	t.Helper()
	conf := base.db.Config()
	n := &tally{}
	conf.ConnConfig.Tracer = n
	db, err := pgxpool.NewWithConfig(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	s := newService(db)
	s.ready.Store(true)
	return s, n
}

func TestHealthIsShared(t *testing.T) {
	base, _, _, _ := testService(t)
	s, n := tracedService(t, base)
	call := func(ctx context.Context) int {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", healthPath, nil).WithContext(ctx))
		return w.Code
	}
	if err := s.db.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	opened := s.db.Stat().NewConnsCount()
	// Hold the check inside the database while impatient clients leave.
	tx, err := base.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(t.Context(), "LOCK TABLE mp_boxes IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			if code := call(ctx); code != 503 {
				t.Error("answered without a check", code)
			}
		})
	}
	wg.Wait()
	if err = tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 64 {
		wg.Go(func() {
			if code := call(t.Context()); code != 200 {
				t.Error(code)
			}
		})
	}
	wg.Wait()
	if checks, now := n.checks.Load(), s.db.Stat().NewConnsCount(); checks != 1 || now != opened {
		t.Fatal("checks", checks, "new connections", now-opened)
	}
	time.Sleep(probeAge + 50*time.Millisecond)
	if code := call(t.Context()); code != 200 || n.checks.Load() != 2 {
		t.Fatal("result never refreshed", code, n.checks.Load())
	}
}

func TestPageReadsOnlyWhatItReturns(t *testing.T) {
	base, box, _, _ := testService(t)
	s, n := tracedService(t, base)
	if _, err := s.db.Exec(t.Context(), `INSERT INTO mp_packets(box,seq,digest,packet)
 SELECT $1,i,sha256(int8send(i)),convert_to('mpb.'||repeat('A',100000),'UTF8') FROM generate_series(1,128) i`, box); err != nil {
		t.Fatal(err)
	}
	after, pages := int64(0), 0
	for after < 128 {
		n.rows.Store(0)
		page, err := s.page(t.Context(), box, after, 128)
		if err != nil || len(page.Packets) == 0 {
			t.Fatal(after, err)
		}
		size := 0
		for _, p := range page.Packets {
			size += len(p)
		}
		if got := n.rows.Load(); got != int64(len(page.Packets)) {
			t.Fatalf("read %d packets to return %d", got, len(page.Packets))
		}
		after += int64(len(page.Packets))
		if size > relay.StreamBytes || page.More && size+100004 <= relay.StreamBytes || page.More != (after < 128) {
			t.Fatal("page", len(page.Packets), size, page.More)
		}
		pages++
	}
	if after != 128 || pages != 7 {
		t.Fatal(after, pages)
	}
	// A hole in the stream must fail, wherever it falls.
	for _, hole := range []int64{1, 5} {
		if _, err := s.db.Exec(t.Context(), "DELETE FROM mp_packets WHERE box=$1 AND seq=$2", box, hole); err != nil {
			t.Fatal(err)
		}
		if _, err := s.page(t.Context(), box, hole-1, 128); err == nil {
			t.Fatal("skipped a missing packet", hole)
		}
	}
}

// Post half a packet, ask the real process to stop, then send the rest.
func TestTerminationFinishesRequests(t *testing.T) {
	_, _, v, w := testService(t)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	child := exec.Command(os.Args[0], "serve", address)
	child.Env = append(os.Environ(), "HOSTED_TEST_CHILD=main", "MOTEPOST_DATABASE_URL="+os.Getenv("MOTEPOST_TEST_DATABASE_URL"))
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	defer child.Process.Kill()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if r, err := http.Get("http://" + address + healthPath); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("never ready")
		}
	}
	send := func(c *relay.Client, method, path, wait string, body io.Reader, length int64) (*http.Response, error) {
		req, err := http.NewRequest(method, "http://"+address+path, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+testTokens[c])
		req.ContentLength = length
		if wait != "" {
			req.Header.Set("Prefer", wait)
		}
		return http.DefaultClient.Do(req)
	}
	type answer struct {
		code int
		err  error
	}
	posted, waited := make(chan answer, 1), make(chan answer, 1)
	collect := func(out chan answer, r *http.Response, err error) {
		if err != nil {
			out <- answer{0, err}
			return
		}
		r.Body.Close()
		out <- answer{r.StatusCode, nil}
	}
	reader, writer := io.Pipe()
	go func() {
		r, err := send(w, "POST", "/v1/packets", "", reader, 8)
		collect(posted, r, err)
	}()
	if _, err := io.WriteString(writer, "mpb."); err != nil {
		t.Fatal(err)
	}
	go func() {
		r, err := send(v, "GET", "/v1/packets/stream/0", "wait=8", nil, 0)
		collect(waited, r, err)
	}()
	time.Sleep(500 * time.Millisecond)
	start := time.Now()
	if err := child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if a := <-waited; a.err != nil || a.code != 200 || time.Since(start) > 4*time.Second {
		t.Fatal("waiting reader", a, time.Since(start))
	}
	if c, err := net.Dial("tcp", address); err == nil {
		c.Close()
		t.Fatal("still accepting connections")
	}
	if _, err := io.WriteString(writer, "AAAA"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if a := <-posted; a.err != nil || a.code != 201 {
		t.Fatal("request in flight", a)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatal("exit", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("never exited")
	}
	if page, err := v.Stream(0); err != nil || len(page.Packets) != 1 {
		t.Fatal("lost the accepted post", page, err)
	}
}

func TestStopIsBounded(t *testing.T) {
	base, _, _, _ := testService(t)
	for name, up := range map[string]bool{"stuck request": true, "database down": false} {
		s := newService(base.db)
		if !up {
			conf := base.db.Config()
			conf.ConnConfig.Host, conf.ConnConfig.Port = "127.0.0.1", 1
			db, err := pgxpool.NewWithConfig(t.Context(), conf)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s = newService(db)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.serve(ctx, ln, 300*time.Millisecond) }()
		if up {
			for !s.ready.Load() {
				time.Sleep(10 * time.Millisecond)
			}
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			// Part of a request line. Shutdown must not wait for the rest.
			if _, err = io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n"); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(100 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if up != (err != nil) {
				t.Fatal(name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal(name, "never stopped")
		}
	}
}
