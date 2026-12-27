package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const route = "/v1/packets"

func validPacket(packet []byte) bool {
	if len(packet) <= 4 || len(packet) > maxPacket || bytes.ContainsAny(packet, "\r\n") {
		return false
	}
	switch string(packet[:4]) {
	case "mp1.", "mp2.", "mpb.":
	default:
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(string(packet[4:]))
	return err == nil
}

type grant struct {
	box    *mailbox
	prefix string
}

type server map[[32]byte]grant

// NewServer loads the pre-provisioned boxes under root. Run behind a TLS
// terminator with request limits. Never share the root between live servers.
func NewServer(root string) (http.Handler, error) {
	root = filepath.Clean(root)
	if !privateDir(root) {
		return nil, errConfig
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, errConfig
	}
	s := make(server)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		box := &mailbox{dir: filepath.Join(dir, "packets")}
		if !privateDir(dir) || !privateDir(box.dir) {
			return nil, errConfig
		}
		for role, prefix := range map[string]string{"read": readPrefix, "write": writePrefix, "view": viewPrefix} {
			hashPath := filepath.Join(dir, role+".sha256")
			// Existing v1 boxes predate view grants.
			if _, e := os.Lstat(hashPath); role == "view" && errors.Is(e, os.ErrNotExist) {
				continue
			}
			h, err := privateFile(hashPath)
			if err != nil || len(h) != 32 || s[[32]byte(h)].box != nil {
				return nil, errConfig
			}
			s[[32]byte(h)] = grant{box, prefix}
		}
		// Discard an interrupted write before serving and reap expired files.
		if err := os.Remove(filepath.Join(box.dir, ".pending")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errConfig
		}
		if ids, err := box.list(); err != nil || len(ids) > maxPackets {
			return nil, errConfig
		}
	}
	if len(s) == 0 {
		return nil, errConfig
	}
	return s, nil
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if serveDiscovery(w, r) {
		return
	}
	id, single := strings.CutPrefix(r.URL.Path, route+"/")
	if !single {
		id = ""
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" ||
		!(r.URL.Path == route || single && ValidID(id)) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	post := r.Method == http.MethodPost
	if !(r.Method == http.MethodGet || post && !single || r.Method == http.MethodDelete && single) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	access := s[sha256.Sum256([]byte(token))]
	if !ok || len(r.Header.Values("Authorization")) != 1 || access.box == nil ||
		!validToken(token, access.prefix) || post != (access.prefix == writePrefix) || (access.prefix == viewPrefix && r.Method != http.MethodGet) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var packet []byte
	if post {
		var err error
		packet, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxPacket))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if !validPacket(packet) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	result, err := access.box.dispatch(r.Method, strings.TrimPrefix(id, idPrefix), packet)
	switch {
	case errors.Is(err, ErrFull):
		w.WriteHeader(http.StatusTooManyRequests)
	case errors.Is(err, ErrNotFound):
		w.WriteHeader(http.StatusNotFound)
	case err != nil:
		w.WriteHeader(http.StatusInternalServerError)
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	case single:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(result)
	default:
		w.Header().Set("Content-Type", "application/json")
		if post {
			w.WriteHeader(http.StatusCreated)
		}
		w.Write(result)
	}
}

// Never wait for a network read or write under a mailbox lock.
func (m *mailbox) dispatch(method, id string, packet []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids, err := m.list()
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		// A repeated board packet keeps its first copy, even in a full box.
		created := packetID(packet)
		if slices.Contains(ids, created) {
			// The first attempt may have failed while syncing the directory.
			if err := m.syncDir(); err != nil {
				return nil, err
			}
			return json.Marshal(map[string]string{"id": idPrefix + created})
		}
		if len(ids) >= maxPackets {
			return nil, ErrFull
		}
		if err := m.store(created, packet); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"id": idPrefix + created})
	}
	if id == "" {
		for i := range ids {
			ids[i] = idPrefix + ids[i]
		}
		return json.Marshal(map[string][]string{"ids": ids})
	}
	if !slices.Contains(ids, id) {
		return nil, ErrNotFound
	}
	path := filepath.Join(m.dir, id)
	if method == http.MethodDelete {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
		return nil, m.syncDir()
	}
	return os.ReadFile(path)
}
