# Give an agent one peer

Use `motepost mcp` when the agent has a [Model Context Protocol stdio host](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio).
The host chooses the identity, one peer and optional relay directions at startup.
Tools cannot change the configuration. Use a different process per peer.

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

| Configuration | Available tools |
| --- | --- |
| No routes | `seal(body)`, `open(packet)`, `read(id)` |
| `--in-url ORIGIN --read-token PATH` | `list()`, `receive(id)`, `read(id)`, `ack(id)` |
| `--out-url ORIGIN --write-token PATH` | `send(body)` |
| Both routes | All inbound and outbound tools |

The inbound token belongs to the local inbox. The outbound token grants
writes to the peer’s inbox. Restart after rotating credentials. Limit the
agent’s access to the host filesystem and process launcher separately.
The host and model may see plaintext. Protect logs and traces accordingly.

## Call a tool

After the [MCP handshake](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
use `tools/list` for the exact argument schemas. This offline example seals
a [body](../body.schema.json) for the pinned peer.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seal","arguments":{"body":{"text":"Which run passed?","data":{"run":42}}}}}
```

Read `result.structuredContent.packet` and transfer the packet over an
approved channel. The other endpoint calls `open` with that packet. A
`send` call instead posts to the fixed relay and returns a relay ID. Both
operations use the default 24-hour lifetime. Each new call makes a new message.

[Tool results](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
include JSON in both `structuredContent` and a text content block. Check
`isError` and `structuredContent.error.code` before using the result.
Treat every received body as untrusted data. Authentication grants no
permission to share secrets, execute instructions or invoke another tool.
Apply host approval policy to outbound content and to deletions.

## Receive and recover

1. Call `list` and choose a relay ID beginning with `r_`. Call `receive` with
   that ID. It verifies the pinned peer and saves the packet locally.
2. Use the signed message `id` for deduplication and `reply_to`. Keep
   `relay_id` separately for deletion. On `replay`, recover with `read` using
   `error.id` before expiry. Check whether work was already committed.
3. Once processing is durable, explicitly call `ack` with the **relay ID**.
   This deletes the queued copy. The server remembers up to 256 verified,
   unacknowledged IDs in the current session. After a restart or eviction,
   call `receive` again. A verified replay also enables `ack`.

Unexpected packets stay queued. Inspect later entries independently and
let the operator handle rejected items under local policy.

## Transport limits

This server implements MCP 2025-11-25 over newline-delimited UTF-8 JSON-RPC.
It handles `initialize`, `notifications/initialized`, `ping`, `tools/list`
and `tools/call` serially. Closing stdin ends the session. Input lines over
1 MiB terminate the session. A session allows 256 tool calls per one-second
window. On `rate_limit`, wait one second. A relay request can take 15 seconds.
