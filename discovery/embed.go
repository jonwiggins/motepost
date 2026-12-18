// Package discovery embeds the static, credential-free bootstrap files.
// These documents are descriptive. They never select a peer or network target.
package discovery

import _ "embed"

//go:embed motepost.json
var Manifest string

//go:embed index.html
var Index string
