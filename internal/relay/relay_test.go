package relay

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sample = "mp1.aGVsbG8"

func newBox(t *testing.T, root, name string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := CreateBox(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func start(t *testing.T, root string) *httptest.Server {
	t.Helper()
	h, err := NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func clientFor(t *testing.T, url, dir, role string) *Client {
	t.Helper()
	c, err := NewClient(url, filepath.Join(dir, role+".token"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStoreForward(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	a := newBox(t, root, "a")
	b := newBox(t, root, "b")
	if CreateBox(a) == nil {
		t.Fatal("overwrote mailbox")
	}
	s := start(t, root)
	write := clientFor(t, s.URL, a, "write")
	read := clientFor(t, s.URL, a, "read")
	other := clientFor(t, s.URL, b, "read")
	first, err := write.Post(sample)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Fetch(first); err != ErrNotFound {
		t.Fatalf("cross-box fetch: %v", err)
	}
	if err := other.Ack(first); err != ErrNotFound {
		t.Fatalf("cross-box ACK: %v", err)
	}
	s.Close()
	// Simulate the administrator moving both token files off the server.
	for _, role := range []string{"read", "write"} {
		if err := os.Remove(filepath.Join(a, role+".token")); err != nil {
			t.Fatal(err)
		}
	}
	packets := filepath.Join(a, "packets")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(packets, strings.TrimPrefix(first, idPrefix)), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packets, ".pending"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	s = start(t, root)
	read.origin, write.origin = s.URL, s.URL
	second, err := write.Post(sample)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := read.List()
	if err != nil || !slices.Equal(ids, []string{first, second}) {
		t.Fatalf("list: %v %v", ids, err)
	}
	for range 2 {
		if packet, err := read.Fetch(first); err != nil || packet != sample {
			t.Fatalf("fetch: %q %v", packet, err)
		}
	}
	if err := read.Ack(first); err != nil {
		t.Fatal(err)
	}
	if err := read.Ack(first); err != ErrNotFound {
		t.Fatalf("second ack: %v", err)
	}
	old = time.Now().Add(-retention)
	if err := os.Chtimes(filepath.Join(packets, strings.TrimPrefix(second, idPrefix)), old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := read.Fetch(second); err != ErrNotFound {
		t.Fatalf("expired: %v", err)
	}
	if ids, err := read.List(); err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("empty list: %v %v", ids, err)
	}
	if files, err := os.ReadDir(packets); err != nil || len(files) != 0 {
		t.Fatalf("left files after expiry: %v %v", files, err)
	}
}

func TestAuthorizationAndPacketShape(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	h, err := NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	read := clientFor(t, "https://example.org", dir, "read").token
	write := clientFor(t, "https://example.org", dir, "write").token
	path := route + "/r_" + strings.Repeat("a", 32)
	max := "mp1." + strings.Repeat("A", maxPacket-4)
	for i, tc := range []struct {
		method, path, token, body string
		status                    int
	}{
		{"GET", route, "", "", 401},
		{"GET", route, write, "", 401},
		{"GET", path, write, "", 401},
		{"DELETE", path, write, "", 401},
		{"POST", route, read, sample, 401},
		{"GET", route, readPrefix + randomHex(32), "", 401},
		{"GET", route + "?token=x", read, "", 404},
		{"GET", route + "/" + strings.Repeat("a", 32), read, "", 404},
		{"GET", route + "/../read.token", read, "", 404},
		{"GET", route + "/%2e%2e", read, "", 404},
		{"DELETE", route, read, "", 405},
		{"POST", path, write, sample, 405},
		{"POST", route, write, "mp1.", 400},
		{"POST", route, write, "mp1.YR", 400},
		{"POST", route, write, "mp1.eA==", 400},
		{"POST", route, write, "mp1.e\nA", 400},
		{"POST", route, write, sample + "\r\n", 400},
		{"POST", route, write, "plaintext", 400},
		{"POST", route, write, max + "A", 413},
		{"POST", route, write, max, 201},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || tc.status >= 400 && w.Body.Len() != 0 {
			t.Errorf("case %d: got %d, wanted %d", i, w.Code, tc.status)
		}
	}
}

func TestConcurrentCapacity(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	for i := 0; i < maxPackets-1; i++ {
		path := filepath.Join(dir, "packets", fmt.Sprintf("%032x", i))
		if err := os.WriteFile(path, []byte(sample), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := start(t, root)
	write := clientFor(t, s.URL, dir, "write")
	read := clientFor(t, s.URL, dir, "read")
	results := make(chan error, 8)
	for range cap(results) {
		go func() { _, err := write.Post(sample); results <- err }()
	}
	accepted := 0
	for range cap(results) {
		switch err := <-results; err {
		case nil:
			accepted++
		case ErrFull:
		default:
			t.Fatal(err)
		}
	}
	if ids, err := read.List(); err != nil || len(ids) != maxPackets || accepted != 1 {
		t.Fatalf("accepted %d, stored %d, err %v", accepted, len(ids), err)
	}
}

func TestClientBoundaries(t *testing.T) {
	dir := newBox(t, filepath.Join(t.TempDir(), "boxes"), "a")
	path := filepath.Join(dir, "read.token")
	for _, url := range []string{"http://127.0.0.1:8080", "http://[::1]/", "https://example.org"} {
		if _, err := NewClient(url, path); err != nil {
			t.Errorf("valid URL %q rejected", url)
		}
	}
	for _, url := range []string{"http://localhost", "http://127.0.0.1.example.org", "http://192.0.2.7", "http://[::]", "ftp://example.org", "https://user:pass@example.org", "https://example.org?", "https://example.org#", "https://example.org/v1", "https://example.org:65536", "https://example.org/%2e%2e", "https://:443"} {
		if _, err := NewClient(url, path); err != errOrigin {
			t.Errorf("accepted URL %q", url)
		}
	}
	c := clientFor(t, "https://example.org", dir, "read")
	if _, err := c.Post(sample); err != ErrUnauthorized {
		t.Fatalf("read token used to post: %v", err)
	}
	if err := c.Ack("../x"); err != errID {
		t.Fatalf("invalid id: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewClient("https://example.org", path); err == nil {
			t.Fatal("insecure token accepted")
		}
	}
}

func TestUntrustedServer(t *testing.T) {
	dir := newBox(t, filepath.Join(t.TempDir(), "boxes"), "a")
	id := "r_" + strings.Repeat("a", 32)
	var redirected atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != route && r.URL.Path != route+"/"+id {
			redirected.Store(true)
			return
		}
		switch r.Method {
		case "POST":
			http.Redirect(w, r, "/target", 307)
		case "GET":
			if r.URL.Path == route {
				io.WriteString(w, `{"ids":["../x"],"ids":[]}`)
				return
			}
			io.WriteString(w, "mp1."+strings.Repeat("A", maxPacket))
		case "DELETE":
			http.Error(w, r.Header.Get("Authorization"), 500)
		}
	}))
	defer s.Close()
	read := clientFor(t, s.URL, dir, "read")
	write := clientFor(t, s.URL, dir, "write")
	if _, err := write.Post(sample); err == nil || redirected.Load() {
		t.Fatal("followed redirect")
	}
	if _, err := read.List(); err != ErrInvalidResponse {
		t.Fatalf("ambiguous list: %v", err)
	}
	if _, err := read.Fetch(id); err != ErrInvalidResponse {
		t.Fatalf("oversized packet: %v", err)
	}
	if err := read.Ack(id); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), read.token) {
		t.Fatal("leaked remote error")
	}

	// A refusal that no retry can change must not read as a temporary outage.
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		if _, err := clientFor(t, refuse.URL, dir, "write").Post(sample); err != ErrInvalidPacket {
			t.Fatalf("status %d: %v", status, err)
		}
		refuse.Close()
	}

	// A reply that stops part way is an outage to retry: the relay answered
	// and then the transport failed. One that is too long is the relay's fault.
	release := make(chan struct{})
	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(sample)))
		io.WriteString(w, sample[:len(sample)-7])
		if r.URL.Path == route { // list stalls, fetch is cut
			w.(http.Flusher).Flush()
			<-release
		}
	}))
	defer partial.Close()
	defer close(release) // runs first: Close waits for the stalled handler
	cut := clientFor(t, partial.URL, dir, "read")
	if _, err := cut.Fetch(id); err != ErrUnavailable {
		t.Fatalf("cut reply: %v", err)
	}
	cut.http.Timeout = 300 * time.Millisecond
	started := time.Now()
	if _, err := cut.List(); err != ErrUnavailable || time.Since(started) > 5*time.Second {
		t.Fatalf("stalled reply: %v after %v", err, time.Since(started))
	}

	// Over HTTP/1 a reply must state its length. One that ends where the
	// connection closes could have been cut anywhere, even when it is whole.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var claimed atomic.Value
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body := sample
				if r.URL.Path == route {
					body = `{"ids":[]}`
				}
				io.WriteString(conn, claimed.Load().(string)+" 200 OK\r\nConnection: close\r\n\r\n"+body)
			}()
		}
	}()
	unframed := clientFor(t, "http://"+listener.Addr().String(), dir, "read")
	// The version a status line claims changes nothing: the connection is HTTP/1.
	for _, version := range []string{"HTTP/1.1", "HTTP/1.0", "HTTP/2.0", "HTTP/3.0", "HTTP/0.9"} {
		claimed.Store(version)
		if packet, err := unframed.Fetch(id); err != ErrInvalidResponse {
			t.Fatalf("a packet reply without a length, as %s: %q %v", version, packet, err)
		}
		if ids, err := unframed.List(); err != ErrInvalidResponse {
			t.Fatalf("a list reply without a length, as %s: %v %v", version, ids, err)
		}
	}
}

// A proxy may ask the relay over HTTP/1.0, which has no chunked encoding.
// Unless the relay states a length, such a reply ends where the connection
// closes, and the proxy passes on a cut one as whole.
func TestRepliesStateTheirLength(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	s := start(t, root)
	write := clientFor(t, s.URL, dir, "write")
	long := "mp1." + strings.Repeat("A", 6000)
	id, err := write.Post(long)
	if err != nil {
		t.Fatal(err)
	}
	for range 120 { // enough IDs for a list that the server would not buffer whole
		if _, err := write.Post(sample); err != nil {
			t.Fatal(err)
		}
	}
	token, err := os.ReadFile(filepath.Join(dir, "read.token"))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(version, path string) (*http.Response, []byte) {
		t.Helper()
		conn, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		authorization := ""
		if strings.HasPrefix(path, route) { // the public documents refuse a request that carries a token
			authorization = "Authorization: Bearer " + strings.TrimSpace(string(token)) + "\r\n"
		}
		fmt.Fprintf(conn, "GET %s %s\r\nHost: relay\r\n%s\r\n", path, version, authorization)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}
	for _, version := range []string{"HTTP/1.0", "HTTP/1.1"} {
		for _, path := range []string{route + "/" + id, route, "/body.schema.json", "/discovery/"} {
			resp, body := ask(version, path)
			if resp.StatusCode != http.StatusOK || len(body) < 2048 || resp.ContentLength != int64(len(body)) {
				t.Fatalf("%s %s: status %d, stated length %d, body %d", version, path, resp.StatusCode, resp.ContentLength, len(body))
			}
		}
	}
	if _, body := ask("HTTP/1.0", route+"/"+id); string(body) != long {
		t.Fatal("the packet changed on the way")
	}
}

// A relay that refuses an upload before it has read it closes the
// connection on unread data. That resets the connection, and a client can
// lose the answer and report the relay as unavailable.
func TestRefusedUploadIsReadFirst(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	s := start(t, root)
	reader, err := os.ReadFile(filepath.Join(dir, "read.token"))
	if err != nil {
		t.Fatal(err)
	}
	stranger := writePrefix + strings.Repeat("0", 64)
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	answer := func(conn net.Conn, toTheEnd bool) *http.Response {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		input := bufio.NewReader(conn)
		resp, err := http.ReadResponse(input, nil)
		if err != nil {
			t.Fatal(err)
		}
		if toTheEnd {
			// The connection then ends in order. A reset is an error here.
			if _, err := io.Copy(io.Discard, input); err != nil {
				t.Fatal(err)
			}
		}
		return resp
	}
	half := strings.Repeat("A", 3000)
	for _, tc := range []struct {
		line, token string
		status      int
	}{
		{"POST " + route, stranger, http.StatusUnauthorized},                          // a token the relay does not know
		{"POST " + route, strings.TrimSpace(string(reader)), http.StatusUnauthorized}, // a token that may not post
		{"POST " + route + "/r_" + strings.Repeat("0", 32), stranger, http.StatusMethodNotAllowed},
		{"PUT " + route, stranger, http.StatusMethodNotAllowed},
		{"POST /v1/other", stranger, http.StatusNotFound},
	} {
		conn := dial()
		fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
			tc.line, tc.token, 2*len(half), half)
		// Half of the upload is still to come, and the relay waits for it.
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: the relay answered before the upload had ended", tc.line)
		}
		io.WriteString(conn, half)
		if status := answer(conn, true).StatusCode; status != tc.status {
			t.Fatalf("%s: status %d, want %d", tc.line, status, tc.status)
		}
	}
	// A client that waits for 100 Continue has sent no body yet. The relay
	// refuses at once, does not ask for the upload, and says that it will
	// close the connection.
	conn := dial()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: 6000\r\n\r\n", route, stranger)
	if resp := answer(conn, false); resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("status %d, closing %v, for a client that waits for 100 Continue", resp.StatusCode, resp.Close)
	}
	// Of an upload it refuses, the relay reads no more than a packet may hold.
	conn = dial()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", route, stranger, 4*maxPacket)
	if _, err := io.WriteString(conn, strings.Repeat("A", maxPacket+1)); err != nil {
		t.Fatal(err)
	}
	if status := answer(conn, true).StatusCode; status != http.StatusUnauthorized {
		t.Fatalf("status %d for an upload longer than a packet", status)
	}
}

func TestTLSAndDistinctIDs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	if err := os.WriteFile(filepath.Join(dir, "packets", ".DS_Store"), []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewTLSServer(h)
	defer s.Close()
	read := clientFor(t, s.URL, dir, "read")
	write := clientFor(t, s.URL, dir, "write")
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	for _, c := range []*Client{read, write} {
		c.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	if read.CanWrite() || !write.CanWrite() {
		t.Fatal("unexpected client role")
	}
	if _, err := write.Post("bad"); err != ErrInvalidPacket {
		t.Fatalf("bad packet: %v", err)
	}
	id, err := write.Post(sample)
	if err != nil || !ValidID(id) || !strings.HasPrefix(id, "r_") || len(id) != 34 {
		t.Fatalf("invalid relay id: %q %v", id, err)
	}
	if err := read.Ack(id[2:]); err != errID {
		t.Fatalf("ack accepted message id: %v", err)
	}
	if _, err := read.Fetch(id[2:]); err != errID {
		t.Fatalf("fetch accepted message id: %v", err)
	}
	if ids, err := read.List(); err != nil || !slices.Equal(ids, []string{id}) {
		t.Fatalf("got %v %v", ids, err)
	}
}

func TestPrivateRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions")
	}
	root := filepath.Join(t.TempDir(), "boxes")
	newBox(t, root, "a")
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(root); err == nil {
		t.Fatal("accepted open root directory")
	}
	if err := CreateBox(filepath.Join(root, "b")); err == nil {
		t.Fatal("created box under open root directory")
	}
}
