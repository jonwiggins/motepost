package motepost

import _ "embed"

// BodySchema is a structural aid. Seal and Verify enforce additional wire limits.
//
//go:embed body.schema.json
var BodySchema string
