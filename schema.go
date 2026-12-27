package motepost

import _ "embed"

// BodySchema is a structural aid. Seal and Verify enforce additional wire limits.
//
//go:embed body.schema.json
var BodySchema string

// PlainBodySchema describes the same members using only type, description,
// properties, items, required and additionalProperties. Tool-calling runtimes
// and constrained decoders that reject richer JSON Schema accept it. It is
// looser than the wire.
//
//go:embed body.plain.schema.json
var PlainBodySchema string
