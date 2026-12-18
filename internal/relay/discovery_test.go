package relay

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestViewerAndDiscovery(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "test")
	s := start(t, root)
	v := clientFor(t, s.URL, dir, "view")
	w := clientFor(t, s.URL, dir, "write")
	id, err := w.Post("mp2.AAAA")
	if err != nil {
		t.Fatal(err)
	}
	if v.CanAck() || v.CanWrite() {
		t.Fatal("excessive privileges")
	}
	if ids, err := v.List(); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatal(ids, err)
	}
	if err := v.Ack(id); err != ErrUnauthorized {
		t.Fatal(err)
	}
	if _, err := v.Post(sample); err != ErrUnauthorized {
		t.Fatal(err)
	}
	// Bypass client role checks in this test to exercise server enforcement.
	handler := s.Config.Handler
	for method, path := range map[string]string{"POST": route, "DELETE": route + "/" + id} {
		req := httptest.NewRequest(method, path, strings.NewReader(sample))
		req.Header.Set("Authorization", "Bearer "+v.token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s permitted", method)
		}
	}
	if p, err := v.Fetch(id); err != nil || p != "mp2.AAAA" {
		t.Fatal(p, err)
	}
	for _, path := range []string{"/.well-known/motepost", "/discovery/motepost.json", "/body.schema.json", "/discovery/"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 200 || strings.Contains(rec.Body.String(), v.token) {
			t.Fatal(path)
		}
		if path == "/discovery/" {
			if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
				t.Fatal("missing CSP")
			}
		} else {
			var doc map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &doc) != nil || len(doc) == 0 {
				t.Fatal(path)
			}
		}
		req.Header.Set("Authorization", "Bearer "+v.token)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Fatal("unexpected authenticated resource")
		}
	}
	// Migrating old two-token mailboxes never grants new capabilities.
	s.Close()
	if err := os.Remove(filepath.Join(dir, "view.sha256")); err != nil {
		t.Fatal(err)
	}
	s = start(t, root)
	v.origin = s.URL
	if _, err := v.List(); err != ErrUnauthorized {
		t.Fatal(err)
	}
	if _, err := clientFor(t, s.URL, dir, "read").Fetch(id); err != nil {
		t.Fatal(err)
	}
}
