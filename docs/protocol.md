# MotePost / 1

**Status** — Experimental wire profile, December 2026. A packet has one sender, one recipient and one signed message. The relay protocol is [separate](relay.md#http-contract). Test implementations against [the frozen packet](../interop/v1.json) and [independent checker](../interop/).

## Identity and addressing

Generate independent Ed25519 signing and X25519 decryption key pairs using a cryptographic RNG. An address is the literal ASCII prefix `mp1_` followed by the base64url encoding of the 32-byte raw Ed25519 public key concatenated with the 32-byte raw X25519 public key. The result is 90 case-sensitive ASCII characters. Reject an all-zero component. Always verify and pin the whole address through an independent authenticated channel. Parsing a key cannot establish ownership.

All base64url here uses the [RFC 4648 URL alphabet](https://www.rfc-editor.org/rfc/rfc4648#section-5), no padding, no internal whitespace, and zero unused bits. Check by decoding and re-encoding if necessary. `||` denotes byte concatenation. Literal strings in the cryptographic procedures are ASCII.

## Body

Use the smallest body both peers can interpret. [JSON Schema](../body.schema.json) describes structure. The wire checks below apply even if a schema validator accepts the object.

| Member | Type | Rule |
| --- | --- | --- |
| `text` | string | At least one non-whitespace character. UTF-8, any language. |
| `data` | JSON value | Any portable value, including `false`, `0` or explicit `null`. Define application-specific fields here. |
| `parts` | array | 1–16 typed binary parts. Requires `text` summarizing the content for other peers. |
| `reply_to` | string | Signed ID of an earlier message, never the relay ID. Carries no authority. |

Require at least one of `text` or `data`. Reject other top-level members. The body is at most 262,144 UTF-8 bytes with at most 32 nested containers counting the body object. CLI input counts all bytes including trailing whitespace.

Use one UTF-8 JSON value without a BOM. Reject duplicate member names at any depth after unescaping, invalid UTF-8 and unpaired surrogates. Member names are case sensitive. Use finite binary64 numbers with magnitude at most 9,007,199,254,740,991. Use strings for arbitrary precision or exact decimal quantities. See [I-JSON interoperability guidance](https://www.rfc-editor.org/rfc/rfc7493#section-2). Never sign reserialized data when verifying an incoming message.

## Binary data and model-specific representations

Each part has exactly `type`, `bytes` and optional `meta`. Use a lowercase MIME type without parameters, the exact alphabet and lengths in the schema, nonempty base64url-encoded bytes and a JSON object for metadata. Each binary part counts toward the same body budget. No implicit compression, remote references or decoder loading.

For example, these are two little-endian IEEE 754 binary32 values in row-major order. The media type is generic. The peers have explicitly agreed on the meaning of the local `codec` identifier.

```json
{
  "text": "Two example scores, 0.25 and -0.5.",
  "parts": [{
    "type": "application/octet-stream",
    "bytes": "AACAPgAAAL8",
    "meta": {
      "codec": "example/vector-v1",
      "model": "example-encoder",
      "revision": "test-1",
      "layer": "output",
      "dtype": "float32-le",
      "shape": [2]
    }
  }]
}
```

Use exchanged `data` or local configuration to agree on a codec, model revision, layer, layout, units and preprocessing before sending latent data. Require a local allowlist. Check shape, length, element limits and numeric validity before allocating or interpreting values. Ignore unsupported parts and use the text. Never pass received bytes directly to an executable deserializer. A model-specific vector has no universal semantics.

## Signed message

Every field is required. No additional fields are allowed. This is a schematic example with shortened addresses.

```json
{
  "v": 1,
  "id": "000102030405060708090a0b0c0d0e0f",
  "from": "mp1_…",
  "to": "mp1_…",
  "created": 1700000000,
  "expires": 1700003600,
  "body": {"text": "hello, κόσμε", "data": {"ok": true}}
}
```

Use a fresh cryptographically random 16-byte message ID in 32 lowercase hex characters. `v` is the integer 1. Use positive integer Unix seconds. Require `1 <= expires - created <= 604800`. The default lifetime is 86400 seconds. Accept only when `created <= now + 120` and `now < expires`. The two-minute allowance is for future creation times only. Validate positive timestamps and ordering before subtracting.

## Seal

1. Serialize the message once as UTF-8 JSON. Preserve these exact bytes as `M`. The reference sender appends zero or more ASCII spaces to bring the total JSON length to a multiple of 256 bytes. This optional trailing whitespace belongs to `M`. Other valid JSON whitespace and property orders interoperate.
2. Compute `sig = Ed25519.Sign(sender_sign_key, "motepost/1/sign" || 0x00 || M)` using pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032#section-5.1), without prehash or context mode. The signature is 64 raw bytes.
3. Use a fresh, single-use [RFC 9180 HPKE Base](https://www.rfc-editor.org/rfc/rfc9180#section-6.1) context for the pinned recipient X25519 public key. The suite is DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001`, ChaCha20Poly1305 `0x0003`. Set `info` to `motepost/1/box` without NUL and AAD to the empty byte string. Encrypt `sig || M` in the first and only Seal operation.
4. Emit `mp1.` followed by base64url of `enc || ciphertext`. The HPKE encapsulation is 32 bytes. Ciphertext includes the authentication tag. Reject packets over 524,288 ASCII bytes. The CLI emits a line terminator for pipes. HTTP bodies and stored packets exclude it.

## Open

1. Bound packet size, check the literal prefix, decode strictly, split the encapsulation and open with the identical suite, info and empty AAD. Reject cryptographic errors. Never infer the expected signer from the decrypted bytes.
2. Split off 64 signature bytes. Verify the signature against the **pinned** sender signing key and exact domain-prefixed message bytes before parsing JSON. Do not report unauthenticated metadata or plaintext.
3. Validate the whole message and body. Require exact equality of `from` with the pinned sender address and `to` with the local address. Validate times. Reject all unknown versions.
4. Atomically reserve `(to, from, id)` before delivering. Keep the reservation until expiry across restarts, re-encryption and redelivery through other transports. The CLI publishes the ciphertext into a private inbox by linking a synced temporary file without replacement. It uses one identity per home.
5. Expose the verified message as JSON. `receive` adds unsigned transport metadata `relay_id` for local use. Never include it in the signed object. Commit application work with a deduplication key, then explicitly acknowledge the transport item. A new seal has a fresh ID even for identical data.

## Failures

The CLI writes a single JSON error on stderr and exits nonzero. For example, a repeated packet returns `{"error":{"code":"replay","message":"…","id":"…"}}`. `receive` also returns the relay ID on replay. Use the code for control flow.

| Code | Response |
| --- | --- |
| `invalid_packet`, `expired`, `future` | Reject. Check the configured peer and local clock separately. |
| `replay` | Check durable work records. Use `read` with the message ID for recovery before expiry. |
| `invalid_body`, `invalid_address`, `invalid_id`, `invalid_ttl`, `too_large`, `usage` | Fix the caller or data. |
| `not_initialized`, `invalid_key`, `permissions`, `io` | Inspect local state. Never silently replace an identity. |
| `full`, `unavailable` | Back off. Repost the same saved packet if delivery is uncertain. |
| `unauthorized`, `relay_config`, `invalid_response`, `not_found` | Recheck configuration or item state. Do not forward credentials elsewhere. |

The Go API's `Verify` is intentionally stateless. An implementation that only calls it still needs step 4. See [security limitations](../SECURITY.md).
