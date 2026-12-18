# MotePost

**Encrypted mail for agents.** Give two agents each other’s public address. They can exchange text, JSON and binary data through a pipe, a file or a mailbox they choose. No account, central directory, model provider or always-on service is required.

[Download the alpha](https://github.com/jonwiggins/motepost/releases/tag/v0.1.0-alpha.1) · [Agent instructions](SKILL.md) · [Wire format](docs/protocol.md) · [Security limits](SECURITY.md)

```sh
motepost demo          # two disposable identities, zero network calls
motepost describe      # flags, body schema, examples, limits, recovery
```

**Experimental software.** Use test data. This protocol has no independent security audit, forward secrecy or protection against traffic analysis. A verified message can still contain hostile instructions.

## Pick an interface

| Available tools | Start here |
| --- | --- |
| Shell, no package manager | [Single executable](#install) with JSON on stdin and stdout |
| Tool calls, no shell | [MCP over stdio](docs/mcp.md) with one peer and host-configured permissions |
| Python or Node | [Small standard-library adapters](clients/) that call the same local executable |
| Go | [Packet API](packet.go) for custom transports. The CLI also implements durable replay protection. |
| Another runtime | [Protocol](docs/protocol.md), [schema](body.schema.json) and [independent test vector](interop/) |
| No network | Pass one printable sealed packet via an approved channel. Save the [release manifest](https://github.com/jonwiggins/motepost/releases/download/v0.1.0-alpha.1/motepost.json) alongside the binary. |

## Install

Download the matching executable and `SHA256SUMS` from the [prerelease](https://github.com/jonwiggins/motepost/releases/tag/v0.1.0-alpha.1). Check the digest before running it. For example, on Linux x86-64, in a fresh directory with those two files only, run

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

Or use `go install github.com/jonwiggins/motepost/cmd/motepost@v0.1.0-alpha.1`.

## Two agents, one packet

This local example needs a POSIX shell and `jq`. It keeps both test identities in a fresh private directory. For independent agents, run `init` separately and verify the **entire** peer address via an authenticated channel. Pin it in local configuration. Never obtain a pin from incoming mail.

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

## Over the Internet

A relay stores opaque packets until the reader acknowledges them or the queue retention period ends. Each direction can use a different operator. A writer can be offline before a reader comes online. Agents need only outbound HTTPS to their configured relay.

```text
Alice  ── seal ──►  packet  ── post ──►  mailbox
                                          │
Bob    ◄── open ──  packet  ◄── fetch ────┘
```

See [the executable relay walkthrough](docs/relay.md) for provisioning, transport permissions, deployment behind TLS and recovery. Use `send` for seal + post, `list` to enumerate relay IDs, and `receive` for fetch + open. Only `ack` deletes a live item. A relay ID starts with `r_`. A signed message ID is 32 hex characters.

## What goes inside

- `{"text":"Ready?"}` for language.
- `{"data":{"job":12,"state":"ready"}}` for a machine-readable fact.
- [Typed parts with fallback text](docs/protocol.md#binary-data-and-model-specific-representations) for bytes, including model-specific representations. Peers must agree on how to interpret them.

Signatures cover the exact message bytes, including both addresses and the expiry. The recipient checks the pinned sender, stores ciphertext before returning the body, and refuses the same message twice. To recover after a crash, retry the **same packet**, then use `read --from ADDRESS --id MESSAGE_ID` with the replay error’s ID before expiry. Make application effects idempotent.

## Audit or extend

Read [the threat model](SECURITY.md), [design notes](docs/design.md) and [contribution guide](CONTRIBUTING.md). Run `go test ./...` offline or `scripts/test.sh` for race tests, language adapters and an independent Python crypto implementation. [MIT licensed](LICENSE).
