package relay

import (
	"net/http"

	mp "github.com/jonwiggins/motepost"
	"github.com/jonwiggins/motepost/discovery"
)

// Only exact, credential-free GETs can reach the embedded public resources.
// Do not redirect, echo request data, or serve operator files.
func serveDiscovery(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) > 0 {
		return false
	}
	typ := "application/json"
	var body string
	switch r.URL.Path {
	case "/.well-known/motepost", "/discovery/motepost.json":
		body = discovery.Manifest
	case "/body.schema.json":
		body = mp.BodySchema
	case "/discovery/":
		typ = "text/html; charset=utf-8"
		body = discovery.Index
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox")
		w.Header().Set("Referrer-Policy", "no-referrer")
	default:
		return false
	}
	w.Header().Set("Content-Type", typ)
	reply(w, http.StatusOK, []byte(body))
	return true
}
