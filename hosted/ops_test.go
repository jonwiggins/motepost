package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	mp "github.com/jonwiggins/motepost"
)

// Child processes run the real command, or a rotation that stops while it
// reads the peer list. By then it holds the lock.
func TestMain(m *testing.M) {
	switch os.Getenv("HOSTED_TEST_CHILD") {
	case "main":
		main()
		os.Exit(0)
	case "rotate":
		db, err := pgxpool.New(context.Background(), os.Getenv("MOTEPOST_DATABASE_URL"))
		if err != nil {
			os.Exit(3)
		}
		s := newService(db)
		_, err = s.rotate(context.Background(), os.Args[1], os.Args[2], os.Args[3], 1<<20, stuck{})
		_, _ = os.Stderr.WriteString(err.Error())
		os.Exit(4)
	}
	os.Exit(m.Run())
}

type stuck struct{}

func (stuck) Read([]byte) (int, error) {
	_, _ = os.Stdout.WriteString("locked\n")
	time.Sleep(time.Minute)
	return 0, io.EOF
}

func rotationFixture(t *testing.T) (s service, home, conf, group string, peers []byte) {
	t.Helper()
	s, _, _, _ = testService(t)
	root := t.TempDir()
	home = filepath.Join(root, "owner")
	owner, err := mp.LoadInbox(home, true)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := mp.LoadInbox(filepath.Join(root, "peer"), true)
	if err != nil {
		t.Fatal(err)
	}
	g, err := owner.CreateGroup("lab", []string{peer.Address()})
	if err != nil {
		t.Fatal(err)
	}
	conf = filepath.Join(root, "config.json")
	raw, _ := json.Marshal(map[string]any{"boards": []map[string]string{{"group": g.ID, "board": "lab", "owner": owner.Address(), "transport": "stream", "origin": "http://127.0.0.1:1", "viewToken": "old"}}})
	if err := os.WriteFile(conf, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		hashes, _ := filepath.Glob(filepath.Join(root, "generations", "*", "view.sha256"))
		for _, path := range hashes {
			hash, _ := os.ReadFile(path)
			s.db.Exec(context.Background(), "DELETE FROM mp_boxes WHERE viewer=$1", hash)
		}
	})
	peers, _ = json.Marshal([]string{peer.Address()})
	return s, home, conf, g.ID, peers
}

func TestKilledRotation(t *testing.T) {
	s, home, conf, group, peers := rotationFixture(t)
	child := exec.Command(os.Args[0], home, conf, group)
	child.Env = append(os.Environ(), "HOSTED_TEST_CHILD=rotate", "MOTEPOST_DATABASE_URL="+os.Getenv("MOTEPOST_TEST_DATABASE_URL"))
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	_, busy := s.rotate(t.Context(), home, conf, group, 1<<20, bytes.NewReader(peers))
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	if line != "locked\n" || !errors.Is(busy, errRotating) {
		t.Fatal("ran beside a live rotation", line, busy)
	}
	if _, err := os.Stat(conf + ".rotate"); err != nil {
		t.Fatal("expected the killed process to leave its file", err)
	}
	id, err := s.rotate(t.Context(), home, conf, group, 1<<20, bytes.NewReader(peers))
	if err != nil || id == group {
		t.Fatal("blocked by a dead rotation", err)
	}
	raw, err := os.ReadFile(conf)
	if err != nil || !bytes.Contains(raw, []byte(id)) {
		t.Fatal(string(raw), err)
	}
}

func TestConcurrentRotations(t *testing.T) {
	s, home, conf, group, peers := rotationFixture(t)
	var wg sync.WaitGroup
	var won atomic.Int32
	for range 8 {
		wg.Go(func() {
			if _, err := s.rotate(t.Context(), home, conf, group, 1<<20, bytes.NewReader(peers)); err == nil {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	made, err := filepath.Glob(filepath.Join(filepath.Dir(conf), "generations", "*"))
	if err != nil || won.Load() != 1 || len(made) != 1 {
		t.Fatal("rotations", won.Load(), "mailboxes", len(made), err)
	}
}

// gate forwards connections to the test database only while open.
type gate struct {
	mu     sync.Mutex
	open   bool
	thaw   chan struct{} // set while frozen
	conns  []net.Conn
	target string
}

func (g *gate) set(open bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open = open
	if !open {
		for _, c := range g.conns {
			c.Close()
		}
		g.conns = nil
	}
}

// freeze keeps every connection up and stops all data until the result runs.
func (g *gate) freeze() func() {
	g.mu.Lock()
	defer g.mu.Unlock()
	thaw := make(chan struct{})
	g.thaw = thaw
	return func() { close(thaw) }
}

type frozen struct {
	io.Reader
	g *gate
}

func (f frozen) Read(b []byte) (int, error) {
	n, err := f.Reader.Read(b)
	f.g.mu.Lock()
	thaw := f.g.thaw
	f.g.mu.Unlock()
	if thaw != nil {
		<-thaw
	}
	return n, err
}

func (g *gate) serve(ln net.Listener) {
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		g.mu.Lock()
		if !g.open {
			in.Close()
			g.mu.Unlock()
			continue
		}
		out, err := net.Dial("tcp", g.target)
		if err != nil {
			in.Close()
			g.mu.Unlock()
			continue
		}
		g.conns = append(g.conns, in, out)
		g.mu.Unlock()
		go func() { _, _ = io.Copy(out, frozen{in, g}); out.Close() }()
		go func() { _, _ = io.Copy(in, frozen{out, g}); in.Close() }()
	}
}

func TestServeOutlivesDatabase(t *testing.T) {
	testService(t)
	dsn, err := url.Parse(os.Getenv("MOTEPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	g := &gate{target: dsn.Host}
	go g.serve(ln)
	defer g.set(false)
	dsn.Host = ln.Addr().String()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	child := exec.Command(os.Args[0], "serve", address)
	child.Env = append(os.Environ(), "HOSTED_TEST_CHILD=main", "MOTEPOST_DATABASE_URL="+dsn.String())
	var logs bytes.Buffer
	child.Stderr = &logs
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
		if s := logs.String(); !strings.Contains(s, "database unreachable") || !strings.Contains(s, "database ready") || strings.Contains(s, dsn.Host) {
			t.Error("logs", s)
		}
	}()
	get := func(path string) int {
		req, err := http.NewRequest("GET", "http://"+address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		// An unknown token needs a lookup, so 401 proves the database answered.
		req.Header.Set("Authorization", "Bearer unknown")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		r.Body.Close()
		return r.StatusCode
	}
	expect := func(step string, health, packets int) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			h, p := get(healthPath), get("/v1/packets/stream/0")
			if h == health && p == packets {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal(step, "health", h, "packets", p)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	expect("database down at startup", 503, 503)
	time.Sleep(time.Second)
	expect("still waiting", 503, 503)
	g.set(true)
	expect("database arrived", 200, 401)
	g.set(false)
	expect("database lost", 503, 503)
	g.set(true)
	expect("database back", 200, 401)
	if code := get(healthPath + "?x"); code != 404 {
		t.Fatal(code)
	}
}

func TestHealthNeedsSchemaAndWrites(t *testing.T) {
	s, _, _, _ := testService(t)
	for option, want := range map[string]string{"search_path=pg_catalog": "tables missing, run hosted init", "default_transaction_read_only=on": errReadOnly.Error()} {
		conf := s.db.Config()
		k, v, _ := strings.Cut(option, "=")
		conf.ConnConfig.RuntimeParams[k] = v
		db, err := pgxpool.NewWithConfig(t.Context(), conf)
		if err != nil {
			t.Fatal(err)
		}
		err = newService(db).check(t.Context())
		db.Close()
		if err == nil || reason(err) != want {
			t.Fatal(option, err)
		}
	}
}

// A frozen database keeps its connections open and never answers, so the
// driver waits on each one it tries to close.
func TestStopWithFrozenDatabase(t *testing.T) {
	testService(t)
	for name, tc := range map[string]struct {
		path  string
		limit time.Duration
	}{
		"probe":   {healthPath, 10 * time.Second},
		"request": {"/v1/packets/stream/0", 20 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dsn, err := url.Parse(os.Getenv("MOTEPOST_TEST_DATABASE_URL"))
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			g := &gate{target: dsn.Host, open: true}
			go g.serve(ln)
			defer g.set(false)
			dsn.Host = ln.Addr().String()
			free, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := free.Addr().String()
			free.Close()
			child := exec.Command(os.Args[0], "serve", address)
			child.Env = append(os.Environ(), "HOSTED_TEST_CHILD=main", "MOTEPOST_DATABASE_URL="+dsn.String())
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan struct{})
			go func() { _ = child.Wait(); close(exited) }()
			defer child.Process.Kill()
			get := func(path string) int {
				req, _ := http.NewRequest("GET", "http://"+address+path, nil)
				req.Header.Set("Authorization", "Bearer unknown")
				r, err := http.DefaultClient.Do(req)
				if err != nil {
					return 0
				}
				r.Body.Close()
				return r.StatusCode
			}
			for deadline := time.Now().Add(20 * time.Second); get(healthPath) != 200; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("never ready")
				}
			}
			time.Sleep(probeAge)
			defer g.freeze()()
			go get(tc.path)
			time.Sleep(300 * time.Millisecond)
			start := time.Now()
			if err := child.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			select {
			case <-exited:
				t.Log("stopped after", time.Since(start), "exit", child.ProcessState.ExitCode())
			case <-time.After(tc.limit):
				t.Fatal("still running after", tc.limit)
			}
		})
	}
}
