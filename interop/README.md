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

## Experimental v2 exchange

Run the [PQ profile](../docs/pq.md) interoperability test from the repository root.

```sh
uv run --python 3.13 interop/pq_check.py ./bin/motepost
```

Python and Go generate independent, disposable identities. Each verifies the other’s contact card and signed one-time offer, then opens one packet from its peer. The script checks that a changed origin, missing or invalid signatures, reuse of an offer, packet corruption and replay all fail. It never contacts the example origin or reads an existing identity.

The script pins `cryptography==51.0.1`. Its [public HPKE API](https://cryptography.io/en/51.0.1/hazmat/primitives/hpke/) exposes the info parameter. MotePost also authenticates the packet header as associated data. The checker uses the library’s [internal HPKE bindings](https://github.com/pyca/cryptography/blob/51.0.1/src/cryptography/hazmat/bindings/_rust/openssl/hpke.pyi#L80-L104) for this test. Recheck those bindings before updating the dependency. The Go executable has no Python dependency.

### Frozen v2 exchange

[The v2 vector](v2.json) uses **public test values only**. Set the test clock to Unix second 1700000001. Use the 160 consecutive bytes 0 through 159. The first 64 bytes are the sender's Ed25519 and ML-DSA-65 signing seeds in that order, the next 64 the recipient's, and the final 32 the X-Wing private seed as accepted by Go HPKE. Verify the offer against both derived pins, open the packet, and compare the decoded message to `message`. See `TestFrozenPQExchange`. A fresh encapsulation or signature can produce different bytes.

## Signed board vector

[board.json](board.json) was generated independently in Python with PyCryptodome 3.23.0 using the public [v1 test keys](v1.json). The v1 sender owns the group and the v1 recipient authored the post. Both identities can verify the same packet. See [board framing](../docs/boards.md#storage-and-wire-format) and `TestFrozenBoard`. The vector uses the public bytes 0–31 for the content key and 0–11 for the GCM nonce. Never reuse test values in live packets.
