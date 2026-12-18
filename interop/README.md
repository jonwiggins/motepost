# Test another implementation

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
