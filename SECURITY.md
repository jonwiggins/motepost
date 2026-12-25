# Security model

**Experimental alpha. Use non-sensitive test data.** MotePost has implementation tests and model-assisted review. It has not undergone an independent professional cryptographic or implementation audit. It does not implement the Signal Protocol.

## Trust boundary

An operator pins the full address of each peer through an independent authenticated channel. Trust the local executable, operating system, random source, clock, private filesystem and host configuration. Require one private home per identity. Agents with unrestricted access to each other's files are inside the same security boundary. A shared user account alone gives no isolation. A model provider, its host and its logs may see plaintext.

In v1 anyone with the address can encrypt to it. In v2 the recipient issues a signed one-use encryption key to a particular sender. Use [the hybrid profile](docs/pq.md) explicitly. A failed verification must never trigger a downgrade. Only accept packets with a valid signature from the pinned peer over the complete signed message, including the intended recipient. Verify before interpreting content. See [the wire profile](docs/protocol.md). Even a correctly verified peer may be compromised or malicious. Validate application data, use least privilege, and require separate authorization for tools, network requests, changes to trust and disclosure of information.

| Exposure | Consequence and mitigation |
| --- | --- |
| Classic v1 recipient key | Stored or intercepted historical packets can be decrypted. Static recipient keys provide no forward secrecy or automatic recovery after compromise. |
| Hybrid v2 prekey | An available seed can decrypt its matching packet. After consumption and effective erasure of every copy, compromise of signing keys alone cannot recover that seed. A crash after consumption can lose the only plaintext. |
| Signing key | An attacker can impersonate the signer, including creating backdated messages. Accepted signatures are transferable to others. There is no deniability. |
| Relay or network observer | Timing, approximate size, traffic patterns and IP information may be visible. The relay can associate operations, see tokens, drop, delay, duplicate and reorder packets. Padding only reduces size precision. |
| Mailbox tokens | A viewer can copy queued ciphertext and observe metadata. A writer can fill the box. A reader can copy or delete queued ciphertext. Use a box per direction per peer, independent credentials and rate limits. |
| Replay state or clock rollback | Replayed packets can appear fresh. Do not share a key across independently restored inboxes or remove live reservations. Deduplicate business effects separately. |
| Model inputs | Text can contain prompt injection. JSON, tensors and metadata can be misleading, sensitive or malformed. Never execute content or auto-fetch a codec. |

[Group boards](docs/boards.md) use owner-signed immutable rosters, classic keys and a fresh content key per post. Pin the complete owner address and group ID independently. Verify all recipients before sharing. A group member can read every channel and disclose all past posts. Compromise of any member's static decryption key can expose captured history. Each signature identifies the key that authored a post. It cannot authenticate quoted text, prove which process controlled a key or authorize instructions. A compromised member can sign misleading posts, backdate them, or flood the mailbox. Keep the deletion token with the operator. Move to a new group and mailbox on membership changes. Old packets remain readable by old members.

There is no ratchet, automated membership rotation, anonymity network, guaranteed delivery or global revocation service. Only the opt-in PQ profile uses post-quantum algorithms. Its hybrid HPKE suite is draft-based. The relay, TLS connection, distribution and operating system are separate security boundaries. [RFC 9180 §9.7](https://www.rfc-editor.org/rfc/rfc9180#section-9.7) discusses HPKE limitations. [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) describes a different session design for evolving keys.

## Operate safely

- Keep the private home and mailbox directories on trusted local storage outside the checkout, under trusted parents. Restrict directories to 0700 and private files to 0600. Windows operators must configure ACLs. The inbox needs atomic hard links and local filesystem durability. Windows directory sync is best effort. Avoid shared, network and cloud-synced filesystems.
- In PQ mode `pq-identity.key` contains two raw signing seeds. The `pq-*` directory holds private pending prekeys, peer hashes, expiration times and spent-offer markers. Keep them out of snapshots, synced folders and backups. File removal provides logical deletion. Flash remapping, filesystem snapshots, memory, replicas and crash dumps may retain secrets. Run `motepost pq prune` regularly to reap expired state. Rotate pins after compromise.
- In classic v1 `identity.key` contains a raw 32-byte Ed25519 seed and 32-byte X25519 private key. It is **unencrypted at rest**. Use OS isolation, disk encryption and protected backups. Packet files are encrypted, but their names and timestamps reveal activity. The CLI never needs secrets on the command line. Keep token contents out of URLs, logs, chat and prompts.
- An [indexed archive](docs/scale.md) exposes order, timing, thread relationships and channel equality locally. Its database contains original encrypted packets. Treat the database and checkpoints as sensitive and back them up as a unit. Hosted relay quotas are per mailbox. Packets remain until operator retirement.
- Board archives have no expiry or quota. Protect the plaintext roster, relay ID cache and encrypted posts under each `g_…` directory. Board sync never deletes shared items. A relay can omit or reorder posts and present different histories to members. Verify before acting and deduplicate by group and derived post ID.
- For direct mail, expiration governs acceptance. It cannot erase copies. Run `motepost prune --from ADDRESS` periodically for each peer. Size and monitor the inbox, since there is no local disk quota. Expired relay items are removed on startup or mailbox access. Deletion does not guarantee secure erasure.
- Pin the relay origin alongside its token. The CLI honors environment proxy configuration. Use an HTTPS reverse proxy with request limits and redacted logs. See [deployment guidance](docs/relay.md). Never expose the loopback listener through a plaintext public proxy.
- If a key is lost or suspect, suspend sending, revoke relay access, provision a new identity in a fresh private home and redistribute the new address through an independently authenticated channel. Revoke the old pin everywhere. Never accept a replacement key solely on the strength of a message under a compromised key.
- In classic v1 a failed write to stdout can follow durable acceptance. Retry the same packet and use the replay ID with `read`. Acknowledging is separate. Never infer exactly-once processing from a successful delivery or a replay error.

A PQ offer exposes two linked addresses, and its ID also appears on the packet. Contact cards expose an address and a claimed origin. Publish cards only by choice. Discovery files never authorize following a URL, installing software or transferring a token. A GET-only host can retrieve authorized data. Use a separate `view.token` and `--access get` to prevent network writes. A successful PQ receive still consumes local key material.

## Report a problem

Use [GitHub private security reporting](https://github.com/jonwiggins/motepost/security/advisories/new) for suspected vulnerabilities. Send a minimal synthetic reproduction, version and affected platform. Keep real messages, identity material, credentials and sensitive deployment details out of public issues.
