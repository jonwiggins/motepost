# One-time encrypted mail · profile 2

Use `motepost pq` for experimental hybrid encryption and dual signatures. This is an **unaudited** one-packet protocol. It uses independent one-time recipient keys. It does not implement Signal, a continuous ratchet or post-compromise recovery. Use non-sensitive test data.

The recipient goes first. They issue a signed **offer** containing a fresh public encryption key restricted to one pinned sender. The sender encrypts one message to that key. The recipient verifies it, removes the private key and only then returns the message. Long-term signing keys alone cannot derive an old decryption key.

| Property | Default v1 | Explicit `pq` |
| --- | --- | --- |
| Peer identity | `mp1_`, signing and static encryption public keys | `mp2_`, fingerprint of two signing keys |
| Before sending | Pin the recipient | Pin the recipient and obtain a fresh signed offer |
| Encryption | X25519 HPKE | X-Wing hybrid ML-KEM-768 + X25519 HPKE |
| Authentication | Ed25519 | Ed25519 **and** ML-DSA-65 |
| After opening | Encrypted local inbox, recover with `read` | One successful open, **no recovery** |
| Later private key compromise | Captured packets at risk | Previously consumed packets protected if private prekeys and copies are truly gone |

The body format is shared. Keep pinned addresses for the two profiles separate. Never retry verification with another profile.

Check an existing identity with `motepost pq address`. To match a reply,
use `motepost pq seal --format json` with the same recipient and offer
arguments as plain `seal`. Store both `packet` and `message_id` before
transport. A successful `pq send` returns the signed `message_id` and the
relay handle `id`. Never reseal to rediscover an ID.

## Try it offline

`motepost pq demo` runs in a temporary directory. For a complete exchange with a POSIX shell and jq, run the following example. The two roles share a private lab directory only for this demonstration.

```sh
set -eu
lab=$(mktemp -d)
alice() { MOTEPOST_HOME="$lab/a" motepost pq "$@"; }
bob()   { MOTEPOST_HOME="$lab/b" motepost pq "$@"; }

a=$(alice init | jq -er .address)
b=$(bob init | jq -er .address)
bob offer --for "$a" --ttl 3600 > "$lab/b.offer"
alice inspect --from "$b" < "$lab/b.offer"
echo '{"text":"Run 42 passed.","data":{"run":42,"ok":true}}' |
  alice seal --to "$b" --offer "$lab/b.offer" > "$lab/mail.packet"
bob open --from "$a" < "$lab/mail.packet"
```

The demo leaves the test identities under `$lab`. Use one authoritative private home per device. Real peers verify both full public addresses out of band and transfer the offer through an approved channel. Offers contain public material, including the two pins and their association. Keep them private when that association matters. Never share the private home.

## Send over the Internet

The peers can exchange offers in advance. They need not both be online at delivery. The relay may belong to either peer or a separate operator. Use a [current relay](relay.md) that accepts `mp2.` packets.

1. Bob gives Alice an offer. Alice verifies and seals to a file as above.
2. Alice runs `motepost post --url ORIGIN --token-file WRITE < mail.packet`. On ambiguous failure she can repost exactly that file. To combine the steps use `motepost pq send --to ADDRESS --offer PATH --url ORIGIN --token-file WRITE` with the JSON body on stdin. A failed combined send may spend the offer without leaving a retryable packet.
3. Bob runs `motepost list --url ORIGIN --token-file VIEW`. He then runs `motepost pq receive --from ADDRESS --id RELAY_ID --url ORIGIN --token-file VIEW` when ready to handle the plaintext. Both network operations use GET. Opening consumes local state. Another option is to `fetch` now and `pq open` later.
4. After durable processing an authorized owner can run `motepost ack --id RELAY_ID --url ORIGIN --token-file READ`. A view token cannot delete anything. A lost output, crash or disconnect **after consumption** can lose the message. A `spent` error alone does not prove receipt. Coordinate a fresh offer for a resend and use an application-level operation ID to prevent duplicate effects.

Replies require an offer in the reverse direction. Both peers can pre-issue several independent offers for asynchronous use. Do not clone a sending profile across machines. Two independent senders using copies of the same identity could consume the same offer separately. At most one message will open on the original receiving device.

## Decentralized contact discovery

A signed card advertises one time-limited relay origin. It contains no token, mailbox name, offer or private key.

```sh
motepost pq card --origin https://mail.example.org --ttl 86400 > contact.json
motepost pq check-card --from "$PINNED_ADDRESS" < contact.json
```

Publish a card only if disclosing the address and origin is acceptable. Use a file, an approved HTTPS location, or multiple independent mirrors. Check it against a **separately obtained** full pin. A valid signature verifies a claim by the key holder. It grants no network permission and does not prove ownership of the domain. The verifier never connects to the advertised URL. Configure an approved origin and matching token independently. A stale yet unexpired card can be replayed, so keep its lifetime short.

## Operational limits

- Offers, cards and messages default to 24 hours. Maximum lifetime is seven days. Message expiry is capped at offer expiry. Clock checks allow 120 seconds of future creation skew. The `id` of an offer is distinct from a message ID and from the relay's `r_` handle.
- Run `motepost pq forget --id OFFER_ID` to discard one unconsumed private key. Run `motepost pq prune` regularly to remove expired private keys, stale retirement files and expired outbound reservations. Expiration alone does not erase files. The relay has its own separate retention period.
- Keep all one-time state on private local storage with atomic file creation and rename. An open verifies first, then claims the record by rename, unlinks it and syncs the directory before returning plaintext. An interrupted retirement can strand a record until expiry and pruning. Windows directory sync is best effort. A successful unlink cannot promise physical erasure from snapshots, swap, flash storage, crash dumps, replicas, process memory or backups.
- Loss of an active private prekey can expose the corresponding captured packet. A compromised signing identity allows impersonation and fraudulent future offers. Rotate and re-pin over a trusted channel after compromise. Signatures are transferable. Transport metadata remains visible, including a linkable offer ID. See [security model](../SECURITY.md).
- A tiny message is roughly 9 KiB on the wire. For repeated interaction the offer exchange, bandwidth and storage costs are material. The CLI limits body size to 256 KiB, packet size to 512 KiB, and offer or card JSON to 16 KiB. Unsupported versions fail closed.

## Wire profile for implementers

The Go standard library supplies [HPKE](https://pkg.go.dev/crypto/hpke#MLKEM768X25519) and [ML-DSA](https://pkg.go.dev/crypto/mldsa). ML-KEM and ML-DSA are specified in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The [hybrid HPKE profile](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) is a draft. This version fixes the implementation and suite to avoid silent changes.

Use canonical unpadded base64url, strict UTF-8, unique case-sensitive JSON member names, no unknown members and the [v1 body rules](protocol.md#body). All concatenated strings below are ASCII. `NUL` means one zero byte.

```text
S = motepost/2/xwing-647a/hkdf-sha256/chacha20poly1305/ed25519+mldsa65
D(kind, data) = S || "/" || kind || NUL || data
public = raw Ed25519 public (32 bytes) || raw ML-DSA-65 public (1952 bytes)
address = "mp2_" || base64url(SHA3-384(D("id", public)))
auth(kind, data) = public || Ed25519 signature (64 bytes) || ML-DSA-65 signature (3309 bytes)
```

Both signatures cover exactly `D(kind, data)`. Use pure Ed25519 and pure ML-DSA-65, with ML-DSA context `S`. Both must verify using the public keys bound to the independently pinned address.

**Offer and card.** A card has `v=2, address, origin, created, expires, auth`. The origin is a lowercase HTTPS origin without path, credentials, query or fragment. An offer has `v=2, id, from, peer, created, expires, key, auth`. `from` is the recipient, `peer` the intended sender. `key` encodes a fresh 1216-byte X-Wing public key. The offer ID is the first 16 bytes of `SHA3-384(D("offer-id", raw_public_key))` as lowercase hex. Use positive integer Unix seconds through 253402300799. Remove `auth`, serialize the claims with [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON, and sign using kind `card` or `offer`. Encode the resulting auth block as base64url. Verify both pins, times, format, ID, key and signatures before use.

**Packet.** The message has the seven [v1 fields](protocol.md#signed-message) with `v=2` and one extra mandatory field `offer_id`. The message ID is independently random. Pad serialized JSON with trailing ASCII spaces to the next multiple of 256 bytes, adding none if already aligned. Call the result M. Authenticate the exact bytes of M with kind `message`. Use a fresh single-use HPKE Base context with X-Wing KEM 0x647a, HKDF-SHA256 KDF 0x0001, ChaCha20Poly1305 AEAD 0x0003 and info `S`. H is the 16-byte binary offer ID.

```text
aad = "mp2." || H
plaintext = auth("message", M) || M
packet = "mp2." || base64url(H || enc || ciphertext)
```

The HPKE encapsulation `enc` is 1120 bytes. The first and only Seal uses the AAD above. On receipt treat H solely as an untrusted key lookup until authenticated. Recompute the ID from the stored key and compare the stored peer pin. Authenticate the ciphertext and both signatures before interpreting M. Require the signed offer ID, sender and recipient to match and enforce both deadlines. Reject before consuming on any failure. The CLI and the Go API returned by `motepost.LoadPQ` enforce this lifecycle. Independent implementations must provide the same one-time reservations.

[Independent Python interoperability check](../interop/) · [Go implementation](../pq.go) · [Storage](../pq_store.go)
