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
	"testing/iotest"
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

func TestInterruptedUploadIsRetryable(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	h, err := NewServer(root)
	if err != nil {
		t.Fatal(err)
	}
	token := clientFor(t, "https://example.org", dir, "write").token
	for _, interrupted := range []error{io.ErrUnexpectedEOF, os.ErrDeadlineExceeded} {
		// Even a syntactically complete packet must not be stored when
		// the transport reported an interrupted upload.
		body := io.MultiReader(strings.NewReader(sample), iotest.ErrReader(interrupted))
		r := httptest.NewRequest(http.MethodPost, route, body)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusRequestTimeout || w.Header().Get("Connection") != "close" || w.Body.Len() != 0 {
			t.Errorf("upload interrupted by %v: got status %d, headers %v", interrupted, w.Code, w.Header())
		}
	}
	if files, err := os.ReadDir(filepath.Join(dir, "packets")); err != nil || len(files) != 0 {
		t.Fatalf("interrupted upload left files: %v %v", files, err)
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

	// An interrupted upload can be retried. Malformed or oversized packets cannot.
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusBadRequest, ErrInvalidPacket},
		{http.StatusRequestEntityTooLarge, ErrInvalidPacket},
		{http.StatusRequestTimeout, ErrUnavailable},
	} {
		refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status) }))
		if _, err := clientFor(t, refuse.URL, dir, "write").Post(sample); err != tc.want {
			t.Errorf("status %d: got %v, want %v", tc.status, err, tc.want)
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

// A relay that refuses an upload answers at once and then reads the rest of
// it. If it closed the connection on unread data, the connection would be
// reset, and a client that reads the answer only after its upload could meet
// the reset first and report the relay as unavailable.
func TestRefusedUploadIsAnsweredThenRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "boxes")
	dir := newBox(t, root, "a")
	s := start(t, root)
	held, err := os.ReadFile(filepath.Join(dir, "read.token"))
	if err != nil {
		t.Fatal(err)
	}
	reader := strings.TrimSpace(string(held))
	stranger := writePrefix + strings.Repeat("0", 64)
	dial := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		conn, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		return conn, bufio.NewReader(conn)
	}
	send := func(conn net.Conn, format string, args ...any) {
		t.Helper()
		if _, err := fmt.Fprintf(conn, format, args...); err != nil {
			t.Fatal(err)
		}
	}
	// answer reads one reply. The relay sends it though the upload has not ended.
	answer := func(conn net.Conn, input *bufio.Reader, status int, closing bool) {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(input, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != status || resp.ContentLength != 0 || resp.Close != closing {
			t.Fatalf("status %d, stated length %d, closing %v; want %d, 0, %v", resp.StatusCode, resp.ContentLength, resp.Close, status, closing)
		}
	}
	// waits: the relay keeps the connection while part of the upload is still to come.
	waits := func(conn net.Conn, input *bufio.Reader) {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err := input.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the relay did not wait for the rest of the upload: %v", err)
		}
	}
	// ends: the connection ends in order. A reset is an error here.
	ends := func(conn net.Conn, input *bufio.Reader) {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if n, err := io.Copy(io.Discard, input); n != 0 || err != nil {
			t.Fatalf("%d more bytes, then %v", n, err)
		}
	}
	half := strings.Repeat("A", 3000)
	single := route + "/r_" + strings.Repeat("0", 32)
	for _, tc := range []struct {
		line, token, headers string
		status               int
	}{
		{"POST " + route + " HTTP/1.1", stranger, "Connection: close\r\n", http.StatusUnauthorized}, // a token the relay does not know
		{"POST " + route + " HTTP/1.1", reader, "Connection: close\r\n", http.StatusUnauthorized},   // a token that may not post
		{"POST " + single + " HTTP/1.1", stranger, "Connection: close\r\n", http.StatusMethodNotAllowed},
		{"PUT " + route + " HTTP/1.1", stranger, "Connection: close\r\n", http.StatusMethodNotAllowed},
		{"POST /v1/other HTTP/1.1", stranger, "Connection: close\r\n", http.StatusNotFound},
		{"POST " + route + " HTTP/1.0", stranger, "", http.StatusUnauthorized},
		// HTTP/1.0 has no 100 Continue, so a client that names it does not wait for it.
		{"POST " + route + " HTTP/1.0", stranger, "Expect: 100-continue\r\n", http.StatusUnauthorized},
	} {
		conn, input := dial()
		send(conn, "%s\r\nHost: relay\r\nAuthorization: Bearer %s\r\n%sContent-Length: %d\r\n\r\n%s", tc.line, tc.token, tc.headers, 2*len(half), half)
		answer(conn, input, tc.status, true)
		waits(conn, input)
		send(conn, "%s", half)
		ends(conn, input)
	}
	// An upload of unknown length. The relay says that it will close, and
	// reads the upload to its end. Left alone, the server stops after 256 KiB.
	rest := strings.Repeat("A", 300000)
	for _, headers := range []string{"Connection: close\r\n", ""} {
		conn, input := dial()
		send(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\n%sTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", route, stranger, headers, len(half), half)
		answer(conn, input, http.StatusUnauthorized, true)
		waits(conn, input)
		send(conn, "%x\r\n%s\r\n", len(rest), rest)
		waits(conn, input)
		send(conn, "0\r\n\r\n")
		ends(conn, input)
	}
	// An upload as long as a packet may be, on a connection that stays open.
	// The relay reads all of it, and answers the request behind it.
	conn, input := dial()
	send(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", route, stranger, maxPacket, strings.Repeat("A", maxPacket-len(half)))
	answer(conn, input, http.StatusUnauthorized, false)
	waits(conn, input)
	send(conn, "%sGET %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\n\r\n", half, route, reader)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if listed, err := io.ReadAll(resp.Body); err != nil || resp.StatusCode != http.StatusOK || string(listed) != `{"ids":[]}` {
		t.Fatalf("the request behind a refused upload: status %d, %q, %v", resp.StatusCode, listed, err)
	}
	// A client that waits for 100 Continue has sent no body. The relay
	// refuses at once, does not ask for the upload, and says that it will close.
	conn, input = dial()
	send(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: 6000\r\n\r\n", route, stranger)
	answer(conn, input, http.StatusUnauthorized, true)
	// Of an upload that is longer than a packet, the relay reads no more than
	// a packet may hold. It says that it will close, and does.
	conn, input = dial()
	send(conn, "POST %s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", route, stranger, 4*maxPacket, strings.Repeat("A", maxPacket+1))
	answer(conn, input, http.StatusUnauthorized, true)
	ends(conn, input)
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
