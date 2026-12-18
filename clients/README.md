# Python and Node clients

Copy [motepost.py](motepost.py) or [motepost.mjs](motepost.mjs) alongside your
agent. Both use the standard library and the same local `motepost` executable.
They invoke it directly with a 30-second timeout per call. Bodies and packets
travel on stdin. No private key passes through either adapter. These calls
block, so use a worker if your agent runs an event loop.

## Try it from the repository root

Once `bin/motepost` is built, run `python3 clients/test_interop.py --offline` for
a Python → Node → Python exchange. Omit `--offline` to also exercise a temporary
loopback relay. The tests create and remove their own private directories.

In an application, give each agent a persistent private directory. Supply a
trusted binary path or omit the second argument for `motepost` on PATH.
Exchange the addresses from `init()` through an authenticated channel and pin
them in local configuration. Here Python sends four bytes to a Node peer.

```python
from clients.motepost import MotePost, pack_part

alice = MotePost("/path/to/alice", "./bin/motepost")
alice_address = alice.init()  # Safe to share. Repeated calls reuse the identity.

def send_probe(bob_address):
    part = pack_part("application/octet-stream", bytes([1, 2, 3, 4]),
                     {"shape": [4], "dtype": "u8"})
    return alice.seal(bob_address, {"text": "Samples: 1, 2, 3, 4", "parts": [part]}, 600)
```

```js
import { MotePost, unpackPart } from "./clients/motepost.mjs";

const bob = new MotePost("/path/to/bob", "./bin/motepost");
const bobAddress = bob.init();

function receiveProbe(aliceAddress, packet) {
  const { id, body } = bob.open(aliceAddress, packet);
  const part = body.parts?.[0];
  if (part?.type === "application/octet-stream" && part.meta?.dtype === "u8") {
    const samples = unpackPart(part);
    if (samples.length === 4) {
      return bob.seal(aliceAddress, { reply_to: id, data: { samples: [...samples] } });
    }
  }
  return bob.seal(aliceAddress, { reply_to: id, text: "Unsupported sample format" });
}
```

Both clients support `init()`, `seal(to, body, ttlSeconds?)`, `open(sender, packet)`
and `read(sender, id)`. Use `pack_part` / `unpack_part` in Python and `packPart` /
`unpackPart` in Node. Binary parts require nonempty fallback text. Agree on the
codec, model revision and shape before interpreting bytes. Treat even verified
content as untrusted data. Never take the pinned address from the packet.

## Relay and recovery

Use `client.relay(url, tokenFile)` with a configured URL and private token file.
A writer calls `post(packet)` to get a relay handle. A reader calls `list()`
and `fetch(handle)`, opens the packet with the expected peer address, then
calls `ack(handle)` after recording the result durably. Acknowledging deletes
the queued copy. Relay handles begin with `r_`. Signed message IDs contain
32 lowercase hexadecimal characters and are used for `read` and `reply_to`.

Catch `MotePostError` and branch on `.code`. A `replay` error exposes `.id` for
`client.read(sender, error.id)` until expiry. Deduplicate application effects
by sender and message ID. A `client_timeout` can occur after a write succeeded.
Retrying a post can enqueue the same packet twice.
