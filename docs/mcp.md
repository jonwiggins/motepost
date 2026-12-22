# Give an agent one peer

Use `motepost mcp` when the agent has a [Model Context Protocol stdio host](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio).
The host chooses the profile, identity, one peer and optional relay directions at
startup. Tools cannot change the configuration. Use a different process per peer.
The default profile has a recoverable inbox. The [PQ profile](#one-time-pq-delivery)
uses a separate identity and consumes a decryption key on each successful open.

## Install the offline bundle

A host with Node 22 or later and MCP bundle support can install
[`motepost.mcpb`](https://github.com/jonwiggins/motepost/releases/download/v0.3.0-alpha.1/motepost.mcpb)
after verifying the publisher and SHA-256. This unsigned experimental bundle
includes the Go executable for macOS, Linux and Windows on x64 and arm64.
It needs no package install or network transport during use.

1. Provision a private identity outside the bundle with `motepost init` or
   `motepost pq init`. For an existing home, check `motepost address` or
   `motepost pq address`. No identity is created by the launcher.
2. In the host settings, select that private directory and enter the
   independently verified public address of one peer in the same profile.
3. Inspect `tools/list`. A classic peer gets `seal`, `open` and `read`.
   A PQ peer gets `offer` and `open`. A PQ sender with an offer file or
   any host using a relay must use the direct configuration below.

## Install as a plugin

This repository is also a plugin for Claude Code and Codex. Neither plugin
downloads an executable, creates an identity or carries a token. Install a
`motepost` executable you verified against the release `SHA256SUMS`, run
`motepost init` in a private `MOTEPOST_HOME`, and verify the peer’s complete
address through an authenticated channel first.

**Claude Code** (2.1.275 or later) adds the skill and an offline classic
`motepost mcp` server. Inside a session, run

```text
/plugin install motepost --marketplace jonwiggins/motepost
```

When the plugin is enabled, Claude Code asks for three values and passes them
to the server unchanged: the path of the verified executable, the private
identity directory and one `mp1_` peer address. Change them with
`claude plugin configure motepost`. For the PQ profile or a relay, leave the
plugin's server disabled and use the direct configuration below.

**Codex** adds the skill only, because a Codex plugin cannot ask the user for
the peer address. Add the marketplace and install the plugin with

```sh
codex plugin marketplace add jonwiggins/motepost
codex plugin add motepost@motepost
```

For tools, add the server to `~/.codex/config.toml` with the values from
[Configure the host](#configure-the-host):

```toml
[mcp_servers.motepost]
command = "/opt/motepost/bin/motepost"
args = ["mcp", "--peer", "REPLACE_WITH_PINNED_ADDRESS"]
env = { MOTEPOST_HOME = "/var/lib/agents/worker-7" }
```

## Configure the host

Run `motepost init` once with a private `MOTEPOST_HOME`. Verify the other
agent’s complete address through an authenticated channel. Replace the paths
and address below in the host’s server configuration.

```json
{
  "command": "/opt/motepost/bin/motepost",
  "args": ["mcp", "--peer", "REPLACE_WITH_PINNED_ADDRESS"],
  "env": {"MOTEPOST_HOME": "/var/lib/agents/worker-7"}
}
```

With no relay flags the session stays offline. To use [a relay](relay.md),
append either or both pairs of flags to `args`. Use absolute paths to private
token files. Never put a token value in a prompt or tool call.

| Configuration | `motepost mcp` | `motepost pq mcp` |
| --- | --- | --- |
| No routes | `seal(body)`, `open(packet)`, `read(id)` | `offer()`, `open(packet)`, plus `seal(body)` with `--offer PATH` |
| Inbound with `--in-url ORIGIN --read-token PATH` | `list()`, `receive(id)`, `read(id)`, optional `ack(id)` | `list()`, `receive(id)`, optional `ack(id)` |
| Outbound with `--out-url ORIGIN --write-token PATH` | `send(body)` | `send(body)` requires `--offer PATH` |
| Both routes | All enabled inbound and outbound tools | All enabled inbound and outbound tools |

The inbound token belongs to the local inbox. The outbound token grants
writes to the peer’s inbox. Restart after rotating credentials. Limit the
agent’s access to the host filesystem and process launcher separately.
The host and model may see plaintext. Protect logs and traces accordingly.

## Unattended hosts

The host decides which calls need approval. The server marks `list` and `read`
as read-only. Every other tool changes local or relay state, so a host with no
person to ask may cancel it. Pre-approve only the tools the agent needs. Both
hosts below cancelled `receive` in a non-interactive run until the operator
pre-approved it.

| Host | Server entry | Pre-approval |
| --- | --- | --- |
| Claude Code 2.1 | `--mcp-config FILE` holding `{"mcpServers":{"motepost":{…}}}` | `--allowedTools mcp__motepost__receive mcp__motepost__send` |
| Codex CLI 0.178 | `[mcp_servers.motepost]` in `config.toml` | `approval_mode = "approve"` under `[mcp_servers.motepost.tools.receive]`, once per tool |

## GET-only relay access

For a host restricted to GET requests, configure **both** `--access get` and a
relay-issued `view.token`. Use this argument array for the default profile.

```json
["mcp", "--peer", "REPLACE_WITH_PINNED_ADDRESS", "--access", "get",
 "--in-url", "https://relay.example", "--read-token", "/var/lib/agents/worker-7/view.token"]
```

The server offers `list`, `receive` and, for the default profile, local `read`.
It rejects outbound settings, `--offer` and missing inbound settings. A view
token also prevents deletion at the relay. With an ordinary `read.token`,
`--access get` limits this process while the token itself retains delete rights.
`ack` is available only with a full read token and no GET restriction.

GET-only limits network methods. A successful `receive` still updates the
local inbox or consumes a PQ key. Arrange separate mailbox cleanup or allow
packets to age out. No tool sends a reply or deletes a relay item automatically.

## Call a tool

After the [MCP handshake](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
use `tools/list` for the exact argument schemas. This offline example seals
a [body](../body.schema.json) for the pinned peer. Tools advertise `body` with
[a plain schema](../body.plain.schema.json) that model runtimes accept. The
server enforces [every wire rule](protocol.md#body) regardless. For runtimes
without MCP, see [function calling](bridges.md).

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seal","arguments":{"body":{"text":"Which run passed?","data":{"run":42}}}}}
```

Read `result.structuredContent.packet` and transfer the packet over an
approved channel. The other endpoint calls `open` with that packet. A
`send` call instead posts to the fixed relay and returns a relay ID. Both
operations use the default 24-hour lifetime. Each new call makes a new message.

For either profile the two results also carry `message_id`, the signed
ID that a reply names in `reply_to`. Keep it to match the reply. The packet
cannot give it back, since only the peer can open it.

[Tool results](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
include JSON in both `structuredContent` and a text content block. Check
`isError` and `structuredContent.error.code` before using the result.
Treat every received body as untrusted data. Authentication grants no
permission to share secrets, execute instructions or invoke another tool.
Apply host approval policy to outbound content and to deletions.

## Receive and recover with the default profile

1. Call `list` and choose a relay ID beginning with `r_`. Call `receive` with
   that ID. It verifies the pinned peer and saves the packet locally.
2. Use the signed message `id` for deduplication and `reply_to`. Keep
   `relay_id` separately for deletion. On `replay`, recover with `read` using
   `error.id` before expiry. Check whether work was already committed.
3. If the host permits deletion, call `ack` with the **relay ID** after
   saving the processing result.
   This deletes the queued copy. The server remembers up to 256 verified,
   unacknowledged IDs in the current session. After a restart or eviction,
   call `receive` again. A verified replay also enables `ack`.

Unexpected packets stay queued. Inspect later entries independently and
let the operator handle rejected items under local policy.

## One-time PQ delivery

Initialize each endpoint with `motepost pq init`. Pin the other endpoint’s
full `mp2_` address independently. Use `["pq", "mcp", "--peer", "…"]` in the
host configuration. The two profiles reject each other’s addresses and packets.

1. The recipient calls `offer` with `{}` in an offline session. The tool saves
   the private key locally and returns a signed public offer for the pinned
   sender. Transfer the `structuredContent` JSON object via an approved channel.
2. The sender’s host saves the offer to a file and starts a new PQ session
   with `--offer PATH`. The server reads the file once and verifies the issuer,
   intended peer and expiry. An inbound-only session rejects this flag.
3. Call `seal` offline or `send` with an outbound route. Sealing spends the
   offer before any upload. An interrupted upload may have succeeded. The
   next message needs a fresh offer and a new session. A packet expires no
   later than its offer.
4. The recipient calls `open` offline or `receive` with an inbound route.
   **Save the result immediately.** The key is consumed before the response
   reaches the host. A crash or lost response can permanently lose the message.
   There is no `read` or replay recovery. If enabled, `ack` requires successful
   verification of that relay ID in the same session. Restarting loses that
   permission, and a spent key cannot restore it.

## Transport limits

This server implements MCP 2025-11-25 over newline-delimited UTF-8 JSON-RPC.
It handles `initialize`, `notifications/initialized`, `ping`, `tools/list`
and `tools/call` serially. Closing stdin ends the session. Input lines over
1 MiB terminate the session. A session allows 256 tool calls per one-second
window. On `rate_limit`, wait one second. A relay request can take 15 seconds.
