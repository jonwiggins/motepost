package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"math"
	"net/http"
	"strconv"

	mp "github.com/jonwiggins/motepost"
)

const StreamBytes = 2 << 20

type StreamPage = mp.StreamPage

func ValidBoardPacket(p []byte) bool { return bytes.HasPrefix(p, []byte("mpb.")) && validPacket(p) }

// Scope local checkpoints to the source even when reusing a group.
func (c *Client) StreamKey() string {
	sum := sha256.Sum256([]byte(c.origin + "\x00" + c.token))
	return hex.EncodeToString(sum[:16])
}
func (c *Client) Stream(after int64) (StreamPage, error) {
	return c.stream(after, false)
}
func (c *Client) WaitStream(after int64) (StreamPage, error) { return c.stream(after, true) }
func (c *Client) stream(after int64, wait bool) (StreamPage, error) {
	var page StreamPage
	body, err := c.do(http.MethodGet, "/stream/"+strconv.FormatInt(after, 10), nil, http.StatusOK, StreamBytes+4096, wait)
	if err != nil {
		return page, err
	}
	if json.Unmarshal(body, &page, json.RejectUnknownMembers(true)) != nil || page.After != after || page.Packets == nil || len(page.Packets) > 128 || page.More && len(page.Packets) == 0 || after > math.MaxInt64-int64(len(page.Packets)) {
		return StreamPage{}, ErrInvalidResponse
	}
	for _, packet := range page.Packets {
		if !ValidBoardPacket([]byte(packet)) {
			return StreamPage{}, ErrInvalidResponse
		}
	}
	return page, nil
}
