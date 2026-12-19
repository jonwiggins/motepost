# Test another implementation

## v1 exchange

All keys in [v1.json](v1.json) are public test material. Never use them outside a test.

Run from the repository root. The first command checks the fixture alone. The second also sends a fresh message in each direction between PyCryptodome and the local CLI.

```sh
uv run interop/check.py
uv run interop/check.py ./bin/motepost
```

The script pins its one test dependency. After the first run, pass `--offline` to `uv run` to use its cache. The live exchange uses a temporary identity directory and needs no relay. It also checks that Go rejects a false signature, a redirected message and a replay with different ciphertext. The Python code is a test harness. Use the client for expiry, replay and input validation.

## Reading the fixture

1. Decode the two secret fields per identity as unpadded base64url. The sender uses byte values 0–31 for its Ed25519 seed and 32–63 for its X25519 key. The recipient uses 64–95 and 96–127. Check each `address` against the two derived public keys.
2. Set the test clock to Unix second `1700000001`. The frozen packet has expired in real time. Open `packet` with the recipient key and the pinned sender address.
3. Compare the decrypted first 64 bytes to the decoded `signature`. Compare the rest to the UTF-8 bytes of the **string value** of `signed_json`, preserving its spaces, field order and Unicode. Verify the signature over the domain prefix and these exact bytes.
4. For a new seal, compare the decrypted result. [HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) uses fresh randomness, so the ciphertext will change.

## Conformance cases

[corpus.json](corpus.json) states the classic profile as cases. An implementation conforms when it agrees with every one. All keys in it are the public test keys from `v1.json`.

| Member | Input | Expected |
| --- | --- | --- |
| `addresses` | `address` | `valid` |
| `bodies` | The body bytes. `body` is their UTF-8 string. `body_b64` is base64url for bytes a JSON string cannot hold. `gen` means `prefix`, then `fill` repeated `count` times, then `suffix`. A case with none of the three is the empty input. | `valid` |
| `packets` | `packet`, opened with the `recipient` key at Unix second `now`. Pin the address in `pin` if the case has one, and the `sender` address otherwise. | `result` is `ok`, `invalid_packet`, `expired` or `future`. When `ok`, the opened message equals `signed_json` as a JSON value. |

Accepting an invalid case is a security defect. Rejecting a valid one is an interoperability defect. The cases cover what a permissive JSON parser gets wrong.

- Parse the exact bytes. Reject a BOM, invalid or overlong UTF-8, unpaired surrogate escapes, raw control characters in strings, comments and trailing commas. Allow only space, tab, CR and LF around values.
- Reject duplicate member names at every depth, compared after unescaping. Match names exactly, without case folding.
- Envelope integers are lexical. `1.0`, `1e0`, `"1"` and `null` are not the integer 1. Body numbers are judged by value.
- Count the digits of an exponent before converting the number. Past five, after the sign and leading zeros, reject it. Number parsers stop agreeing there: one that caps the exponent while it reads misjudges `0.000…01e100000`.
- Count the characters of a number before converting it. Past 800, reject it. One widely used parser stops counting the digits before the point after the 800th. A negative exponent can bring such a number back above the safe range, and that parser then reads it as almost zero. Within 800 characters, round with every digit: the corpus has numbers that differ from a midpoint only in their last one.
- A dimension in a tensor `shape` is judged by value. `2.0` and `2e0` are the dimension 2.
- Check the signature over the decrypted bytes before parsing them. Compare `from` and `to` as whole strings. Report a malformed message as `invalid_packet` whatever its times say.
- Verify the signature exactly. Reject a scalar that is not reduced. Compare the recomputed point with the signature's first half as bytes. A library that decodes that half first accepts two more encodings of the same point.
- Reject an encapsulated key whose shared secret is all zero. Anyone can compute that secret.
- Refuse a weak key in an address before using it. A signature library accepts the neutral point as a signing key, and then one fixed signature fits every message. Compare the key with the [listed coordinates](../docs/protocol.md#identity-and-addressing) and with the field prime. No curve arithmetic is needed. Mask the sign bit of a signing key first, so both encodings of each low-order coordinate are refused.
- Do not mistake that check for point validation. A signing key that is off the curve is still an address. Opening mail from it must fail as `invalid_packet`, whether the signature library rejects the key when it loads it or when it verifies.
- Compare the pinned address with `from` as a whole string. A pin with the sender's signing key and another encryption key is a different address.
- Decode base64url strictly: no padding, no `+` or `/`, no whitespace and no nonzero unused bits. Many decoders skip or accept all four.
- Match each grammar against the whole string. In many regular expression dialects `$` also matches before a final line feed.
- Detect a duplicate name before building a map. In JavaScript `__proto__` is an ordinary name here, and assigning it to a plain object loses it.
- Count nesting from the body object. The message object adds one more level around it.

The reference checks itself with `go test -run TestCorpus .`. The cases are written in `corpus_test.go`. After changing one, run `MOTEPOST_UPDATE=1 go test -run TestCorpus .` and review the diff. Unchanged packets keep their bytes.

## Experimental v2 exchange

Run the [PQ profile](../docs/pq.md) interoperability test from the repository root.

```sh
uv run --python 3.13 interop/pq_check.py ./bin/motepost
```

Python and Go generate independent, disposable identities. Each verifies the other’s contact card and signed one-time offer, then opens one packet from its peer. The script checks that a changed origin, missing or invalid signatures, reuse of an offer, packet corruption and replay all fail. It never contacts the example origin or reads an existing identity.

The script pins `cryptography==51.0.1`. Its [public HPKE API](https://cryptography.io/en/51.0.1/hazmat/primitives/hpke/) exposes the info parameter. MotePost also authenticates the packet header as associated data. The checker uses the library’s [internal HPKE bindings](https://github.com/pyca/cryptography/blob/51.0.1/src/cryptography/hazmat/bindings/_rust/openssl/hpke.pyi#L80-L104) for this test. Recheck those bindings before updating the dependency. The Go executable has no Python dependency.

### Frozen v2 exchange

[The v2 vector](v2.json) uses **public test values only**. Set the test clock to Unix second 1700000001. Use the 160 consecutive bytes 0 through 159. The first 64 bytes are the sender's Ed25519 and ML-DSA-65 signing seeds in that order, the next 64 the recipient's, and the final 32 the X-Wing private seed as accepted by Go HPKE. Verify the offer against both derived pins, open the packet, and compare the decoded message to `message`. See `TestFrozenPQExchange`. A fresh encapsulation or signature can produce different bytes.
