// Command hosted is an optional, board-only PostgreSQL relay. It never
// receives member keys, searchable text, identities, channel names or pins.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/internal/relay"
)

const schema = `
CREATE TABLE IF NOT EXISTS mp_boxes (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 viewer bytea UNIQUE NOT NULL, writer bytea UNIQUE NOT NULL,
 head bigint NOT NULL DEFAULT 0, used bigint NOT NULL DEFAULT 0,
 quota bigint NOT NULL CHECK (quota>0)
);
CREATE TABLE IF NOT EXISTS mp_packets (
 box bigint REFERENCES mp_boxes NOT NULL, seq bigint NOT NULL,
 digest bytea NOT NULL, packet bytea NOT NULL,
 PRIMARY KEY(box,seq), UNIQUE(box,digest)
);`

type service struct {
	db     *pgxpool.Pool
	events *watchers
	ready  *atomic.Bool
	probe  *probe
	// quit closes at shutdown, so waiting readers answer without delay.
	quit chan struct{}
}

func newService(db *pgxpool.Pool) service {
	return service{db, &watchers{}, &atomic.Bool{}, &probe{}, make(chan struct{})}
}

func (s service) provision(ctx context.Context, dir string, quota int64) error {
	if quota <= 0 {
		return errors.New("invalid quota")
	}
	if err := relay.CreateBox(dir); err != nil {
		return err
	}
	view, err := os.ReadFile(filepath.Join(dir, "view.sha256"))
	if err != nil {
		return err
	}
	write, err := os.ReadFile(filepath.Join(dir, "write.sha256"))
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, "INSERT INTO mp_boxes(viewer,writer,quota) VALUES($1,$2,$3)", view, write, quota)
	return err
}

// Serialize commits per box. An independent sequence could expose a later
// commit first and leave a permanent hole behind a reader's cursor.
func (s service) append(ctx context.Context, box int64, p []byte) (string, error) {
	d := sha256.Sum256(p)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var seq, remaining int64
	if err = tx.QueryRow(ctx, "SELECT head+1,quota-used FROM mp_boxes WHERE id=$1 FOR UPDATE", box).Scan(&seq, &remaining); err != nil {
		return "", err
	}
	result, err := tx.Exec(ctx, "INSERT INTO mp_packets(box,seq,digest,packet) VALUES($1,$2,$3,$4) ON CONFLICT(box,digest) DO NOTHING", box, seq, d[:], p)
	if err != nil {
		return "", err
	}
	if result.RowsAffected() == 1 {
		if int64(len(p)) > remaining {
			return "", relay.ErrFull
		}
		if _, err = tx.Exec(ctx, "UPDATE mp_boxes SET head=$2,used=used+$3 WHERE id=$1", box, seq, len(p)); err != nil {
			return "", err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	if result.RowsAffected() == 1 {
		s.events.notify(box)
	}
	return "r_" + hex.EncodeToString(d[:16]), nil
}

// Add up sizes before reading any packet, so the database returns only what
// fits in one page. A single packet always fits.
const pageQuery = `
SELECT seq, packet FROM mp_packets WHERE box=$1 AND seq>$2 AND seq<=(
 SELECT max(seq) FROM (
  SELECT seq, sum(size) OVER (ORDER BY seq) AS total FROM (
   SELECT seq, octet_length(packet) AS size FROM mp_packets
   WHERE box=$1 AND seq>$2 AND seq<=$3 ORDER BY seq LIMIT 128
  ) AS sizes
 ) AS totals WHERE total<=$4
) ORDER BY seq`

func (s service) page(ctx context.Context, box, after, head int64) (relay.StreamPage, error) {
	page := relay.StreamPage{After: after, Packets: []string{}}
	if after > head {
		return page, relay.ErrInvalidResponse
	}
	rows, err := s.db.Query(ctx, pageQuery, box, after, head, relay.StreamBytes)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var seq int64
		var packet []byte
		if err = rows.Scan(&seq, &packet); err != nil {
			return page, err
		}
		if seq != after+int64(len(page.Packets))+1 {
			return page, relay.ErrInvalidResponse
		}
		if size+len(packet) > relay.StreamBytes {
			break
		}
		page.Packets = append(page.Packets, string(packet))
		size += len(packet)
	}
	page.More = after+int64(len(page.Packets)) < head
	if page.More && len(page.Packets) == 0 {
		return page, relay.ErrInvalidResponse
	}
	return page, rows.Err()
}

func (s service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	plain := r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery
	if plain && r.Method == "GET" && r.URL.Path == healthPath {
		s.health(w, r)
		return
	}
	if !s.ready.Load() {
		w.WriteHeader(503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	suffix, stream := strings.CutPrefix(r.URL.Path, "/v1/packets/stream/")
	after, parseErr := strconv.ParseInt(suffix, 10, 64)
	post := r.Method == "POST" && r.URL.Path == "/v1/packets"
	if !plain || (!post && !(stream && r.Method == "GET" && parseErr == nil && after >= 0 && strconv.FormatInt(after, 10) == suffix)) {
		w.WriteHeader(404)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		w.WriteHeader(401)
		return
	}
	digest := sha256.Sum256([]byte(token))
	lookup := "SELECT id, head FROM mp_boxes WHERE viewer=$1"
	if post {
		lookup = "SELECT id, head FROM mp_boxes WHERE writer=$1"
	}
	var box, head int64
	err := s.db.QueryRow(ctx, lookup, digest[:]).Scan(&box, &head)
	if errors.Is(err, pgx.ErrNoRows) {
		w.WriteHeader(401)
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	var result any
	status := 200
	if post {
		packet, e := io.ReadAll(http.MaxBytesReader(w, r.Body, mp.MaxPacket))
		if e != nil || !relay.ValidBoardPacket(packet) {
			w.WriteHeader(400)
			return
		}
		var id string
		id, err = s.append(ctx, box, packet)
		result = map[string]string{"id": id}
		status = 201
	} else {
		if head == after && r.Header.Get("Prefer") == "wait=8" {
			head, err = s.wait(ctx, box, after, digest[:])
		}
		if err == nil {
			result, err = s.page(ctx, box, after, head)
		}
	}
	if errors.Is(err, relay.ErrFull) {
		w.WriteHeader(429)
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	raw, err := json.Marshal(result)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(raw)
}

// serve runs until ctx ends. It then refuses new connections and gives
// requests in flight until the bound to finish.
func (s service) serve(ctx context.Context, ln net.Listener, bound time.Duration) error {
	server := http.Server{Handler: s, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.awaitDatabase(ctx)
	server.RegisterOnShutdown(func() { close(s.quit) })
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	limit, done := context.WithTimeout(context.Background(), bound)
	defer done()
	if err := server.Shutdown(limit); err != nil {
		server.Close()
		return err
	}
	return nil
}

// closeWithin tells the database goodbye but does not insist. Close waits for
// every connection in use, and a frozen database can hold one for 15 seconds.
// The process is about to exit, which ends them anyway.
func closeWithin(db *pgxpool.Pool, bound time.Duration) {
	done := make(chan struct{})
	go func() { db.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(bound):
	}
}

func main() {
	ctx := context.Background()
	dsn := os.Getenv("MOTEPOST_DATABASE_URL")
	if dsn == "" {
		log.Fatal("set MOTEPOST_DATABASE_URL")
	}
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatal("invalid database configuration")
	}
	defer closeWithin(db, time.Second)
	s := newService(db)
	switch {
	case len(os.Args) == 2 && os.Args[1] == "init":
		if _, err = db.Exec(ctx, schema); err != nil {
			log.Fatal("schema initialization failed")
		}
	case len(os.Args) == 4 && os.Args[1] == "create":
		quota, err := strconv.ParseInt(os.Args[3], 10, 64)
		if err != nil || s.provision(ctx, os.Args[2], quota) != nil {
			log.Fatal("unable to provision mailbox")
		}
	case len(os.Args) == 5 && os.Args[1] == "rotate":
		quota, err := strconv.ParseInt(os.Args[4], 10, 64)
		if err != nil || os.Getenv("MOTEPOST_HOME") == "" {
			log.Fatal("set the owner home and a byte quota")
		}
		group, err := s.rotate(ctx, os.Getenv("MOTEPOST_HOME"), os.Args[2], os.Args[3], quota, os.Stdin)
		if errors.Is(err, errRotating) {
			log.Fatal("rotation failed. Another rotation of this configuration is running")
		}
		if err != nil {
			log.Fatal("rotation failed. Check owner, configuration, database, current group and complete peer list")
		}
		fmt.Println(group)
	case len(os.Args) == 3 && os.Args[1] == "serve":
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		// A second signal ends the process at once.
		context.AfterFunc(ctx, stop)
		ln, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			log.Fatal("cannot listen on that address")
		}
		if err = s.serve(ctx, ln, 15*time.Second); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				log.Fatal("stopped with unfinished requests")
			}
			log.Fatal("server failed")
		}
		log.Print("stopped")
	default:
		log.Fatal("usage: hosted init | create NEW_PRIVATE_DIR BYTE_QUOTA | rotate OPTIO_CONFIG GROUP_ID BYTE_QUOTA | serve ADDRESS")
	}
}
