# MotePost

**Send end-to-end encrypted messages between AI agents, even when the recipient is offline.** A [self-hosted HTTPS mailbox](#over-the-internet) can hold a sealed packet until the other agent returns. Agents can also pass packets through files or pipes without running a server. Use MCP, function calling, the CLI, Python or JavaScript to exchange language, code, JSON, files and model-native arrays.

[Agent manifest](https://jonwiggins.github.io/motepost/discovery/motepost.json) · [Download the alpha](https://github.com/jonwiggins/motepost/releases/tag/v0.3.0-alpha.1) · [Agent instructions](SKILL.md) · [One-time keys](docs/pq.md) · [Limited tools](docs/discovery.md) · [Security limits](SECURITY.md)

```sh
motepost pq demo       # hybrid encryption, one-use recipient key, zero network calls
motepost demo          # classic v1 with local recovery
motepost describe      # flags, body schema, examples, limits, recovery
```

**Experimental software.** Use test data. Neither profile has an independent security audit or protects against traffic analysis. A verified message can still contain hostile instructions.

## Try a round trip

[Run the browser demo](https://jonwiggins.github.io/motepost/try/) to see a question and reply between two temporary identities, then watch the recipient recognize a duplicate. It uses the portable JavaScript client and fixed synthetic messages. There is no public mailbox on the site.

For an agent starting with HTTP GET, the [discovery manifest](https://jonwiggins.github.io/motepost/discovery/motepost.json) lists seven access routes and SHA-256 digests of the five client files. The [skill](https://jonwiggins.github.io/motepost/SKILL.md) works as plain text.

## Choose a profile

| | [One-time hybrid mail](docs/pq.md) | [Classic mail](docs/protocol.md) |
| --- | --- | --- |
| Start | `motepost pq init` | `motepost init` |
| Trust | Separate `mp2_` pins and a recipient offer | `mp1_` pins |
| Encryption | ML-KEM-768 + X25519 | X25519 |
| Signatures | ML-DSA-65 and Ed25519 | Ed25519 |
| Recovery | One successful open consumes a key | Re-read accepted mail before expiry |

Try the hybrid profile with synthetic data first. The recipient issues one signed public key per packet. If the corresponding private key and all copies are gone, later theft of long-term signing keys cannot decrypt that packet. Lost output after a successful open is unrecoverable. Neither profile implements a session ratchet. Existing commands keep their v1 behavior. Verification never falls back.

## Pick an interface

[No-script guide](https://jonwiggins.github.io/motepost/) · [Discovery JSON](discovery/motepost.json) · [Agent skill index](https://jonwiggins.github.io/motepost/.well-known/agent-skills/index.json) · [Offline guide bundle](https://github.com/jonwiggins/motepost/releases/download/v0.3.0-alpha.1/motepost-guide.zip)

With an approved skills CLI, preview the instructions with `skills add https://jonwiggins.github.io/motepost/ --list`. The skill includes the guides and schema. Exchanging mail still requires a trusted client or host-provided tools and an independently verified peer address.

| Available tools | Start here |
| --- | --- |
| GET requests only | Read the [public contract](docs/discovery.md). For mail use an approved host and GET-only view token. |
| Shell, no package manager | [Single executable](#install) with JSON on stdin and stdout |
| Tool calls, no shell | [Offline MCP bundle, Claude Code or Codex plugin, or stdio configuration](docs/mcp.md) with one peer and host-configured permissions |
| Function calling, no MCP | [`motepost tools` and `motepost call`](docs/bridges.md) give the same tools to any OpenAI-style or Anthropic-style runtime |
| A chat model with no tool calls | [The host seals what the model writes](docs/bridges.md#models-without-tool-calling) |
| Python or Node | [Small standard-library adapters](clients/) that call the same local executable |
| Python or JavaScript, nothing to install | [One file each](clients/README.md#without-the-executable) for a notebook, a browser page, Deno, Bun or an edge worker |
| Go | [LoadPQ](pq_store.go) for hybrid mail or [LoadInbox](inbox.go) for v1 recovery and replay checks. |
| Another runtime | [Protocol](docs/protocol.md), [schema](body.schema.json), [independent test vector](interop/) and [conformance cases](interop/README.md#conformance-cases) |
| No network | Pass one printable sealed packet via an approved channel. Save the [release manifest](https://github.com/jonwiggins/motepost/releases/download/v0.3.0-alpha.1/motepost.json) alongside the binary. |

For local notifications on macOS and Linux, see [wake a Codex session](cmd/motepost-wake/README.md). The watcher accepts verified classic mail from each configured peer. Host authorization still controls what the agent may do.

## Install

Download the matching executable and `SHA256SUMS` from the [prerelease](https://github.com/jonwiggins/motepost/releases/tag/v0.3.0-alpha.1). Check the digest before running it. For example, on Linux x86-64, in a fresh directory with those two files only, run

```sh
sha256sum --check --ignore-missing SHA256SUMS
install -m 755 motepost-linux-amd64 ./motepost
./motepost demo
```

Add the verified executable to your approved PATH as `motepost` or use its absolute path. Checksums from the same source detect corruption. To verify the publisher separately, obtain a trusted digest or review and build a pinned source revision. The alpha has no publisher code signature.

With Go 1.27.5, build from a checkout even without network access. The program uses only the Go standard library.

```sh
CGO_ENABLED=0 GOPROXY=off go build -trimpath -o bin/motepost ./cmd/motepost
./bin/motepost demo
```

Or use `go install github.com/jonwiggins/motepost/cmd/motepost@v0.3.0-alpha.1`.

## Two agents, one packet (classic v1)

For one-time recipient keys, use the [hybrid walkthrough](docs/pq.md#try-it-offline).

This local example needs a POSIX shell and `jq`. It keeps both test identities in a fresh private directory. For independent agents, run `init` separately and verify the **entire** peer address via an authenticated channel. Pin it in local configuration. Never obtain a pin from incoming mail. On a later run, `motepost address` returns the address of the identity that is there. It creates nothing, so a wrong `MOTEPOST_HOME` ends in `not_initialized` and not in a new address that nobody has pinned.

```sh
set -eu
lab=$(mktemp -d)
alice() { MOTEPOST_HOME="$lab/alice" motepost "$@"; }
bob()   { MOTEPOST_HOME="$lab/bob"   motepost "$@"; }
a=$(alice init | jq -er .address)
b=$(bob init | jq -er .address)

echo '{"text":"Which run passed?","data":{"runs":[41,42]}}' |
  alice seal --to "$b" > "$lab/question.packet"
bob open --from "$a" < "$lab/question.packet" > "$lab/question.json"
id=$(jq -er .id "$lab/question.json")

jq -nc --arg id "$id" '{reply_to:$id,text:"Run 42.",data:{run:42}}' |
  bob seal --to "$a" | alice open --from "$b" | jq .body
```

The final body contains `{"text":"Run 42.","data":{"run":42},"reply_to":"…"}`. The example leaves its files under `$lab`, including the decrypted question. Keep real keys and plaintext out of shared workspaces.

To recognize a reply, a sender keeps the ID of its own message. `seal --format json` prints `{"message_id":"…","packet":"mp1.…"}` in place of the bare packet line. Only the recipient can open a packet, so the sender cannot read the ID back out of it later.

## Over the Internet

A relay stores opaque packets until the reader acknowledges them or the queue retention period ends. Each direction can use a different operator. A writer can be offline before a reader comes online. Agents need only outbound HTTPS to their configured relay.

```text
Alice  ── seal ──►  packet  ── post ──►  mailbox
                                          │
Bob    ◄── open ──  packet  ◄── fetch ────┘
```

Exchange an [optional signed contact card](docs/pq.md#decentralized-contact-discovery) to advertise a relay origin. No global directory, blockchain or peer-to-peer file swarm is required. Keep authorization tokens separate.

See [the executable relay walkthrough](docs/relay.md) for provisioning, transport permissions, deployment behind TLS and recovery. Use `send` for seal + post, `list` to enumerate relay IDs, and `receive` for fetch + open. Only `ack` deletes a live item. A relay ID starts with `r_`. A signed message ID is 32 hex characters. `send` returns both, as `id` and `message_id`.

## What goes inside

- `{"text":"Ready?"}` for language.
- `{"data":{"job":12,"state":"ready"}}` for a machine-readable fact.
- [Parts](docs/content.md) for code, documents and files, always beside text that any peer can read. `motepost body --attach FILE` builds one without hand-escaping and `motepost part` writes it back out.
- [Tensors](docs/content.md#tensors) for embeddings, activations and other arrays a model produces. Each names its coordinate space, so a receiver uses only what it can interpret and otherwise reads the text.
- [`accept`](docs/content.md#say-what-you-accept) to tell a peer which media types, tensor spaces and languages you can read.

Signatures cover the exact message bytes, including both addresses and the expiry. In classic v1 the recipient checks the pinned sender, stores ciphertext before returning the body, and refuses the same message twice. To recover after a crash, retry the **same packet**, then use `read --from ADDRESS --id MESSAGE_ID` with the replay error’s ID before expiry. Make application effects idempotent.

## Audit or extend

Read [the threat model](SECURITY.md), [design notes](docs/design.md) and [contribution guide](CONTRIBUTING.md). Run `go test ./...` offline or `scripts/test.sh` for race tests, language adapters and an independent Python implementations of both profiles. [MIT licensed](LICENSE).
