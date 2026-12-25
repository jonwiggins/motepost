package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const healthPath = "/healthz"

var errReadOnly = errors.New("database is read-only")

// check fails unless the relay could serve both reads and posts now.
func (s service) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var used bool
	var readOnly string
	err := s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mp_boxes) OR EXISTS(SELECT 1 FROM mp_packets), current_setting('transaction_read_only')").Scan(&used, &readOnly)
	if err == nil && readOnly != "off" {
		err = errReadOnly
	}
	return err
}

// Driver errors can name hosts and users. Log only a fixed reason.
func reason(err error) string {
	if errors.Is(err, errReadOnly) {
		return err.Error()
	}
	if pg, ok := errors.AsType[*pgconn.PgError](err); ok {
		if pg.Code == "42P01" {
			return "tables missing, run hosted init"
		}
		return "database refused the relay, SQLSTATE " + pg.Code
	}
	return "database unreachable"
}

// Keep the process up while the database starts. Until the first success
// every request gets 503, so waiting clients add no connection attempts.
func (s service) awaitDatabase(ctx context.Context) {
	last := ""
	for delay := 500 * time.Millisecond; ; delay = min(2*delay, 10*time.Second) {
		err := s.check(ctx)
		if err == nil {
			s.ready.Store(true)
			log.Print("database ready")
			return
		}
		if r := reason(err); r != last {
			log.Print("waiting: ", r)
			last = r
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// The answer comes from a fresh query, so an outage after startup shows too.
func (s service) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !s.ready.Load() || s.check(r.Context()) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false}`))
		return
	}
	_, _ = w.Write([]byte(`{"ok":true}`))
}
