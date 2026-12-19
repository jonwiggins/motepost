package relay

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	ErrUnauthorized    = errors.New("invalid relay capability or operation")
	ErrUnavailable     = errors.New("relay unavailable")
	ErrInvalidResponse = errors.New("invalid relay response")
	ErrInvalidPacket   = errors.New("invalid relay packet")
	errOrigin          = errors.New("relay requires an HTTPS origin or literal HTTP loopback origin")
	errID              = errors.New("invalid relay packet id")
)

// Client holds one capability, scoped by the operator to one relay origin.
type Client struct {
	origin string
	token  string
	http   *http.Client
}

func NewClient(origin, tokenFile string) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Opaque != "" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(origin, "?#%") || strings.HasSuffix(u.Host, ":") ||
		(u.Path != "" && u.Path != "/") {
		return nil, errOrigin
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return nil, errOrigin
		}
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, errOrigin
	}
	raw, err := privateFile(tokenFile)
	token := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !(validToken(token, readPrefix) || validToken(token, viewPrefix) || validToken(token, writePrefix)) {
		return nil, errors.New("invalid or insecure relay token file")
	}
	// One request per CLI invocation. Avoid logging unsolicited idle data
	// or exposing Authorization through verbose HTTP/2 frame diagnostics.
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &Client{
		origin: strings.TrimSuffix(u.String(), "/"),
		token:  token,
		http: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				MaxResponseHeaderBytes: 16 << 10,
				DisableCompression:     true,
				DisableKeepAlives:      true,
				Protocols:              &protocols,
			},
		},
	}, nil
}

// CanWrite reports the role claimed by the token. The relay checks its validity.
func (c *Client) CanWrite() bool { return strings.HasPrefix(c.token, writePrefix) }

// CanAck distinguishes a full reader from a GET-only viewer.
func (c *Client) CanAck() bool { return strings.HasPrefix(c.token, readPrefix) }

// Only fixed local errors leave this boundary. Do not echo untrusted status
// lines, error bodies, redirect locations or wrapped transport errors.
func (c *Client) request(method, path string, packet []byte, want, limit int) ([]byte, error) {
	if (method == http.MethodPost) != c.CanWrite() || method == http.MethodDelete && !c.CanAck() {
		return nil, ErrUnauthorized
	}
	r, err := http.NewRequest(method, c.origin+route+path, bytes.NewReader(packet))
	if err != nil {
		return nil, errOrigin
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	if packet != nil {
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case want:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrUnauthorized
	case http.StatusNotFound:
		return nil, ErrNotFound
	case http.StatusTooManyRequests:
		return nil, ErrFull
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		// This relay will never take the request as sent. A retry cannot help.
		return nil, ErrInvalidPacket
	default:
		return nil, ErrUnavailable
	}
	// This transport speaks HTTP/1 only, whatever version a status line
	// claims. There a reply that states no length ends where the connection
	// closes, so one that was cut would pass for a whole one.
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		return nil, ErrInvalidResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit+1)))
	if err != nil {
		// The reply stopped part way: a timeout or a dropped connection.
		return nil, ErrUnavailable
	}
	if len(body) > limit {
		return nil, ErrInvalidResponse
	}
	return body, nil
}

func (c *Client) Post(packet string) (string, error) {
	if !validPacket([]byte(packet)) {
		return "", ErrInvalidPacket
	}
	body, err := c.request(http.MethodPost, "", []byte(packet), http.StatusCreated, 128)
	if err != nil {
		return "", err
	}
	var result struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(body, &result, json.RejectUnknownMembers(true)) != nil || !ValidID(result.ID) {
		return "", ErrInvalidResponse
	}
	return result.ID, nil
}

func (c *Client) List() ([]string, error) {
	body, err := c.request(http.MethodGet, "", nil, http.StatusOK, 16<<10)
	if err != nil {
		return nil, err
	}
	var result struct {
		IDs []string `json:"ids"`
	}
	if json.Unmarshal(body, &result, json.RejectUnknownMembers(true)) != nil || result.IDs == nil || len(result.IDs) > maxPackets {
		return nil, ErrInvalidResponse
	}
	seen := map[string]bool{}
	for _, id := range result.IDs {
		if !ValidID(id) || seen[id] {
			return nil, ErrInvalidResponse
		}
		seen[id] = true
	}
	return result.IDs, nil
}

func (c *Client) Fetch(id string) (string, error) {
	if !ValidID(id) {
		return "", errID
	}
	body, err := c.request(http.MethodGet, "/"+id, nil, http.StatusOK, maxPacket)
	if err != nil {
		return "", err
	}
	if !validPacket(body) {
		return "", ErrInvalidResponse
	}
	return string(body), nil
}

func (c *Client) Ack(id string) error {
	if !ValidID(id) {
		return errID
	}
	_, err := c.request(http.MethodDelete, "/"+id, nil, http.StatusNoContent, 0)
	return err
}
