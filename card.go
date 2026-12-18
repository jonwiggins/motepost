package motepost

import (
	"encoding/json/v2"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Contact is a public, time-limited routing hint. It conveys no mailbox
// permission. Verification never performs I/O or updates policy.
type Contact struct {
	Version int    `json:"v"`
	Address string `json:"address"`
	Origin  string `json:"origin"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	Auth    string `json:"auth,omitempty"`
}

func validOrigin(origin string) bool {
	if len(origin) > 320 || !strings.HasPrefix(origin, "https://") || strings.ContainsAny(origin[8:], "/?#%@\\") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	for _, c := range u.Host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-.:[]", c)) {
			return false
		}
	}
	host := u.Hostname()
	if len(host) > 253 {
		return false
	}
	if strings.ContainsAny(u.Host, "[]") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return false
		}
	} else {
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Contains(label, ":") {
				return false
			}
		}
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	return true
}

func (i *pqIdentity) Card(origin string, ttl int, now time.Time) (*Contact, error) {
	if !validOrigin(origin) {
		return nil, ErrCard
	}
	if ttl < 1 || ttl > MaxTTL {
		return nil, ErrTTL
	}
	c := &Contact{Version: 2, Address: i.Address(), Origin: origin, Created: now.Unix(), Expires: now.Unix() + int64(ttl)}
	raw, err := canonical(c)
	if err != nil {
		return nil, ErrCard
	}
	auth, err := i.sign("card", raw)
	if err != nil {
		return nil, err
	}
	c.Auth = b64.EncodeToString(auth)
	return c, nil
}

// CheckCard requires a pin obtained independently from the card.
func CheckCard(raw []byte, issuer string, now time.Time) (*Contact, error) {
	if !ValidPQAddress(issuer) {
		return nil, ErrPQAddress
	}
	var c Contact
	if len(raw) > MaxOffer || json.Unmarshal(raw, &c, strictJSON) != nil || c.Version != 2 || c.Address != issuer || !validOrigin(c.Origin) {
		return nil, ErrCard
	}
	auth, ok := decode(c.Auth)
	claims := c
	claims.Auth = ""
	data, err := canonical(claims)
	if err != nil || !ok || !verifyAuth("card", issuer, data, auth) {
		return nil, ErrCard
	}
	if err := timeBounds(c.Created, c.Expires, now, ErrCard); err != nil {
		return nil, err
	}
	return &c, nil
}
