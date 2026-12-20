# MotePost / 1

**Status** — Experimental wire profile, December 2026. A packet has one sender, one recipient and one signed message. The relay protocol is [separate](relay.md#http-contract). Test implementations against [the frozen packet](../interop/v1.json) and [independent checker](../interop/).

## Identity and addressing

Generate independent Ed25519 signing and X25519 decryption key pairs using a cryptographic RNG. An address is the literal ASCII prefix `mp1_` followed by the base64url encoding of the 32-byte raw Ed25519 public key concatenated with the 32-byte raw X25519 public key. The result is 90 case-sensitive ASCII characters. Always verify and pin the whole address through an independent authenticated channel. Parsing a key cannot establish ownership.

Reject an address that holds a weak key. The check asks two things of each key and compares bytes only.

1. **Canonical encoding.** Read each 32-byte key as a little-endian number. In the signing key, first clear the top bit of the last byte. That bit is the sign of x and no part of the number. Reject a number that is not below the field prime 2^255 - 19. This also rejects an encryption key whose top bit is set.
2. **Low order.** Reject the five low-order coordinates of each curve: 0, 1, the prime minus 1, and the two below, written as the 32 bytes in hex. In a signing key each one is rejected with either value of the sign bit.

```text
signing key     26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
signing key     c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
encryption key  e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800
encryption key  5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157
```

Correct key generation never produces a weak key. Anyone can sign for a low-order signing key, and anyone can read what is sealed to a low-order encryption key, so neither is an address. Releases before 0.3 refuse only an all-zero key.

**This is not point validation.** A signing key can pass both tests and still not be a point on the curve. It is a well-formed address, and no signature verifies against it, so opening mail from it fails with `invalid_packet`. A library that rejects such a key when it loads it must lead to the same code. Whether a key is a point is decided where the signature is checked, by the [Ed25519 decoding rules](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3), and never by the list above.

All base64url here uses the [RFC 4648 URL alphabet](https://www.rfc-editor.org/rfc/rfc4648#section-5), no padding, no internal whitespace, and zero unused bits. Check by decoding and re-encoding if necessary. `||` denotes byte concatenation. Literal strings in the cryptographic procedures are ASCII.

## Body

Use the smallest body both peers can interpret. [Content](content.md) explains the choices. [JSON Schema](../body.schema.json) describes structure. The wire checks below apply even if a schema validator accepts the object. [The conformance cases](../interop/corpus.json) exercise each one.

| Member | Type | Rule |
| --- | --- | --- |
| `text` | string | At least one non-whitespace character. UTF-8, any language. |
| `data` | JSON value | Any portable value, including `false`, `0` or explicit `null`. Define application-specific fields here. |
| `parts` | array | 1–16 typed parts. Requires `text` summarizing the content for other peers. |
| `reply_to` | string | 32 lowercase hex characters, the signed ID of an earlier message. Never the relay ID. Carries no authority. |
| `accept` | object | What the sender can interpret in return. Advisory. Carries no authority. |

Require at least one of `text` or `data`. Reject other top-level members. A member is present whenever its name appears, even with the value `null`. Only `data` accepts `null`. The body is at most 262,144 UTF-8 bytes with at most 32 nested containers counting the body object. When opening, measure the `body` value as it is written in the signed message, from its first byte to its last. Whitespace inside the value counts. Whitespace around it does not. CLI input counts all bytes including trailing whitespace.

Use one UTF-8 JSON value without a BOM. Reject duplicate member names at any depth after unescaping, invalid UTF-8 and unpaired surrogates. Member names are case sensitive. Use finite binary64 numbers with magnitude at most 9,007,199,254,740,991. Use strings for arbitrary precision or exact decimal quantities. See [I-JSON interoperability guidance](https://www.rfc-editor.org/rfc/rfc7493#section-2). Never sign reserialized data when verifying an incoming message.

Match each grammar in this document against the whole string. A trailing line feed never matches. Whitespace in the `text` rule means U+0009 through U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 through U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. Judge a number by its nearest binary64 value, so `1e-400` is zero and `9007199254740991.4` is in range. Reject a number spelled with more than 800 characters, and a number whose exponent has more than five digits after its sign and leading zeros, whatever its value. Past either bound, parsers disagree about a number whose digits offset its exponent, such as a one followed by 100,000 zeros and `e-100000`.

## Parts

Each part has `type`, exactly one of `text` or `bytes`, and optional `meta`. Reject other members.

| Member | Rule |
| --- | --- |
| `type` | Lowercase media type without parameters. Each side of the slash is 1–127 characters from `a-z 0-9 ! # $ & ^ _ . + -`, starting with a letter or digit. |
| `text` | A nonempty string. Use it for code, documents and any content a model should read directly. |
| `bytes` | Nonempty base64url. Use it for everything else. |
| `meta` | A JSON object. Hints from an untrusted peer. |

Every part counts toward the same body budget. No implicit compression, remote references or decoder loading. Ignore a part you cannot interpret and use the text. Never pass received bytes to an executable deserializer.

### Tensors

A part of type `application/vnd.motepost.tensor` is a dense array. It uses `bytes` and `meta`. Reject the whole body if any rule fails.

- `meta.dtype` is one of `bool`, `int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`, `int64`, `uint64`, `float16`, `bfloat16`, `float32` or `float64`. Elements are 1, 2, 4 or 8 bytes wide as named. `float16` is IEEE 754 binary16. `bfloat16` is the upper half of binary32.
- `meta.shape` is an array of 0–8 numbers, each with an integral value from 1 to 262,144. Their product is the element count and is at most 262,144. An empty array means one element.
- The decoded bytes are exactly the element count times the width, in row-major order, little-endian, with no header or padding.
- Every float is finite. Every `bool` byte is 0 or 1.
- `meta.space`, if present, is a string of 1–200 characters from `A-Z a-z 0-9 . _ : / @ # + ~ = , ; -`, starting with a letter or digit. It names the coordinate system. Compare for equality only.

Other members of `meta` are not interpreted. For example, these are two `float32` values.

```json
{
  "text": "Two example scores, 0.25 and -0.5.",
  "parts": [{
    "type": "application/vnd.motepost.tensor",
    "bytes": "AACAPgAAAL8",
    "meta": {"dtype": "float32", "shape": [2], "space": "example/encoder-v1#embedding"}
  }]
}
```

Use a tensor only when its `space` exactly matches one you already hold. A model-specific vector has no universal semantics. See [rules for latent content](content.md#rules-for-latent-content).

### Accept

`accept` is a JSON object. Each known member is an array of at most 64 strings. Reject the body if a known member is malformed. Carry and ignore unknown members.

| Member | Entries |
| --- | --- |
| `types` | A media type as above, `type/*` or `*/*`. |
| `spaces` | A tensor space as above. |
| `langs` | A language tag of 2–8 ASCII letters followed by up to eight `-` subtags of 1–8 ASCII letters or digits. |

An absent member makes no statement. An empty array means none. Treat the most recent verified `accept` from a peer as replacing earlier ones. Releases before 0.3 reject `accept` and parts with `text`. Send those only to a peer that has sent `accept` or whose version you know.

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

Use a fresh cryptographically random 16-byte message ID in 32 lowercase hex characters. `v` is the integer 1. `created` and `expires` are positive integers of Unix seconds. Write all three in decimal digits alone, with no sign, fraction or exponent. Each time must fit a signed 64-bit integer. Compare times exactly, not as binary64. Require `1 <= expires - created <= 604800`. The default lifetime is 86400 seconds. Accept only when `created <= now + 120` and `now < expires`. The two-minute allowance is for future creation times only. Validate positive timestamps and ordering before subtracting. Report `invalid_packet` for any malformed message or body before judging its times.

## Seal

1. Serialize the message once as UTF-8 JSON. Preserve these exact bytes as `M`. A sender may place the caller's body in `M` as given or re-encode it. The reference removes whitespace and unneeded escapes from the body and keeps member order and number spellings. The reference sender appends zero or more ASCII spaces to bring the total JSON length to a multiple of 256 bytes. This optional trailing whitespace belongs to `M`. Other valid JSON whitespace and property orders interoperate.
2. Compute `sig = Ed25519.Sign(sender_sign_key, "motepost/1/sign" || 0x00 || M)` using pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032#section-5.1), without prehash or context mode. The signature is 64 raw bytes.
3. Use a fresh, single-use [RFC 9180 HPKE Base](https://www.rfc-editor.org/rfc/rfc9180#section-6.1) context for the pinned recipient X25519 public key. The suite is DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001`, ChaCha20Poly1305 `0x0003`. Set `info` to `motepost/1/box` without NUL and AAD to the empty byte string. Encrypt `sig || M` in the first and only Seal operation.
4. Emit `mp1.` followed by base64url of `enc || ciphertext`. The HPKE encapsulation is 32 bytes. Ciphertext includes the authentication tag. Reject packets over 524,288 ASCII bytes. The CLI emits a line terminator for pipes. HTTP bodies and stored packets exclude it.

Give the caller the message ID together with the packet. The packet is encrypted to the recipient alone, so a sender that drops the ID cannot learn later which of its messages a `reply_to` names. The CLI prints both with `seal --format json`, and `send` reports the ID as `message_id`.

## Open

1. Bound packet size, check the literal prefix, decode strictly, split the encapsulation and open with the identical suite, info and empty AAD. Reject cryptographic errors, including an all-zero X25519 result as [RFC 9180 requires](https://www.rfc-editor.org/rfc/rfc9180#section-7.1.4). Never infer the expected signer from the decrypted bytes.
2. Split off 64 signature bytes. Verify the signature against the **pinned** sender signing key and exact domain-prefixed message bytes before parsing JSON. Reject a second half `S` that is not below the group order. Recompute the point `[S]B - [k]A` and compare its encoding with the first half byte for byte, which also rejects a first half that is not canonically encoded. Do not report unauthenticated metadata or plaintext.
3. Validate the whole message and body. Require exact equality of `from` with the pinned sender address and `to` with the local address. Validate times. Reject all unknown versions.
4. Atomically reserve `(to, from, id)` before delivering. Keep the reservation until at least 120 seconds after the message expires, across restarts, re-encryption and redelivery through other transports. The CLI publishes the ciphertext into a private inbox by linking a synced temporary file without replacement. It uses one identity per home.
5. Expose the verified message as JSON. `receive` adds unsigned transport metadata `relay_id` for local use. Never include it in the signed object. Commit application work with a deduplication key, then explicitly acknowledge the transport item. A new seal has a fresh ID even for identical data.

Check the reservation last. A repeat of an expired message is `expired`, and a repeat of a live one is `replay`. An open reads its clock in step 3 and reaches the reservation later. A record removed at the moment of expiry would be missing for an open that read the clock one second earlier, and that open would deliver the message again. The 120 seconds cover an open that reaches the reservation within that time of reading its clock. A packet holds no line terminator, and step 1 rejects one. The CLI removes one trailing LF, CRLF or CR from a packet it reads on stdin before that step.

### Sharing a home with the CLI

Another implementation can keep its state where the CLI does. Then a packet opened by either is a replay to the other, and either can read it back.

- The home is a directory with mode 0700. `identity.key` in it is a regular file with mode 0600. It holds 64 raw bytes: the Ed25519 seed, then the X25519 private key. Refuse a key with an all-zero half.
- An accepted packet is kept as its exact ASCII characters in `inbox-H/ID`. `H` is the lowercase hex SHA-256 of the sender's address string. `ID` is the signed message ID. The directory has mode 0700 and the file 0600.
- To accept, write the packet to a new file named `.pending-` plus random characters in that directory and sync it. Hard-link it to `ID`, remove the temporary name and sync the directory. The link fails if `ID` exists. That failure is the replay.
- To read back, verify the stored packet again with the pinned sender and check that its ID equals the file name.
- To prune, remove a stored packet only when it verifies and expired at least 120 seconds ago. One exception covers a stored packet that no longer verifies, such as one that an older release accepted under looser rules. It cannot say when it expires, so remove it once it was stored at least 605,040 seconds ago: the longest lifetime, the 120 seconds a creation time may lie ahead, and the 120 seconds above. No message stored then is still alive. The reference reads that time from the file's modification time, so a restore that sets file times back can make a record look older than it is.
- Refuse a home, key, inbox directory or packet file that is a symlink, or that group or others can access. The CLI reports `permissions`.

A file system without hard links cannot hold this layout. Keep replay records another way there, and do not share them with the CLI.

## Failures

The CLI writes a single JSON error on stderr and exits nonzero. For example, a repeated packet returns `{"error":{"code":"replay","message":"…","id":"…"}}`. `receive` also returns the relay ID on replay. Use the code for control flow.

| Code | Response |
| --- | --- |
| `invalid_packet`, `expired`, `future` | Reject. Check the configured peer and local clock separately. |
| `replay` | Check durable work records. Use `read` with the message ID for recovery before expiry. |
| `invalid_body`, `invalid_address`, `invalid_id`, `invalid_ttl`, `too_large`, `usage` | Fix the caller or data. `invalid_address` also means an address with a [weak key](#identity-and-addressing). `too_large` means input exceeded a limit before it was parsed. The Go API reports an oversized body as `invalid_body` and an oversized packet as `invalid_packet`. `read` with a malformed message ID is `invalid_id` in the CLI and not found in the Go API. |
| `not_initialized`, `invalid_key`, `permissions`, `io` | Inspect local state. Never silently replace an identity. |
| `full`, `unavailable` | Back off. Repost the same saved packet if delivery is uncertain. |
| `unauthorized`, `relay_config`, `invalid_response`, `not_found` | Recheck configuration or item state. Do not forward credentials elsewhere. |

The Go API's `Verify` is intentionally stateless. An implementation that only calls it still needs step 4. See [security limitations](../SECURITY.md).
