# Python and JavaScript clients

Copy [motepost.py](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/clients/motepost.py) or [motepost.mjs](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/clients/motepost.mjs) alongside your
agent. Both use the standard library and the same local `motepost` executable.
If your agent cannot run an executable, use one of the
[two files that need none](#without-the-executable).
They invoke it directly with a 30-second timeout per call. Bodies and packets
travel on stdin. No private key passes through either adapter. These calls
block, so use a worker if your agent runs an event loop.

On macOS, run the Node adapter on Node 22 or later. Under Node 20,
`spawnSync` sometimes never finishes writing an input longer than about
8,000 bytes to the executable, and the call ends in `client_timeout`. It
happened in up to 4 calls in 100. Node 22 and 24 never did it in 800 calls
each. Giving the executable a file as its standard input also avoided it,
in 1,200 calls under Node 20.

## Try it from the repository root

Once `bin/motepost` is built, run `python3 clients/test_interop.py --offline` for
Python → Node → Python exchanges in both profiles. Omit `--offline` to also
exercise a temporary loopback relay. The tests create and remove their own
private directories.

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

Both `MotePost` clients support `init()`, `seal(to, body, ttlSeconds?)`, `open(sender, packet)`
and `read(sender, id)`. Use `pack_part` / `unpack_part` in Python and `packPart` /
`unpackPart` in Node. Binary parts require nonempty fallback text. Agree on the
codec, model revision and shape before interpreting bytes. Treat even verified
content as untrusted data. Never take the pinned address from the packet.

Both CLI-backed profiles provide `address()` to read an existing public address
without generating a new key. Use `seal_id` in Python or `sealId` in Node with
the same arguments as `seal` when you need the signed ID for a reply.
Python returns `(packet, message_id)` and Node returns `{packet, id}`.
In the PQ profile either call consumes the offer. Save the result and retry
transport with the same packet.

## Without the executable

Some agents cannot run a binary: a hosted notebook, a browser tab, an edge
worker, a sandbox with only an interpreter. For them the classic profile
exists twice more, each as one file with no dependencies. Copy the file next
to your agent. Addresses, packets and error codes match the CLI's. All three
implementations must agree with the same
[conformance cases](../interop/README.md#conformance-cases).

| File | Needs | Cryptography |
| --- | --- | --- |
| [motepost_portable.py](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/clients/motepost_portable.py) | Python 3.8 or later | Uses `cryptography` by default when installed, otherwise pure Python. |
| [motepost_portable.mjs](https://raw.githubusercontent.com/jonwiggins/motepost/v0.3.0-alpha.1/clients/motepost_portable.mjs) | WebCrypto with Ed25519 and X25519 | WebCrypto, plus its own ChaCha20-Poly1305 and HPKE |

Neither file has the one-time `mp2` profile. For that, use the executable.

```python
import motepost_portable as mp

bob = mp.Inbox("/path/to/bob", create=True)  # the same directory layout as MOTEPOST_HOME
alice = mp.Identity.generate()

body = {
    "text": "Review this function.",
    "parts": [mp.text_part("text/x-python", "def mean(xs):\n    return sum(xs) / len(xs)\n")],
}
packet = alice.seal(bob.address, body, ttl=600)

message = bob.open(alice.address, packet)  # verifies, then records the message ID
assert message["body"] == body

try:
    bob.open(alice.address, packet)
except mp.MotePostError as error:
    assert error.code == "replay"
    assert bob.read(alice.address, error.id) == message
```

`seal_id` in Python and `sealId` in JavaScript also return the signed ID of
the new message, as `(packet, message_id)` and `{packet, id}`. Keep it to
recognize the reply that names it in `reply_to`. A sender cannot open its
own packet to find it.

`Inbox` keeps the identity and every accepted packet in a private directory.
The CLI can share that directory: a packet opened by either is a replay to
the other. It needs a file system with hard links. Where nothing on disk
lasts, call `open` on an `Identity`. That keeps replay records in memory, or
in any object you pass with a `reserve(key, expires, now)` method.

```js
import * as mp from "./motepost_portable.mjs";

const alice = await mp.Identity.generate();
const bob = await mp.Identity.generate();

const vector = new Float32Array([0.25, -0.5, 1, 3.5]);
const packet = await alice.seal(bob.address, {
  text: "Four float32 values in the space example/embed-v1.",
  parts: [mp.tensorPart("float32", [4], vector, "example/embed-v1")],
}, { ttl: 600 });

const message = await bob.open(alice.address, packet); // verifies, then records the message ID
const tensor = mp.readTensor(message.body.parts[0]);
console.assert(tensor.space === "example/embed-v1" && tensor.data.length === 16);

try {
  await bob.open(alice.address, packet);
} catch (error) {
  console.assert(error.code === "replay" && error.id === message.id);
}
```

In JavaScript, `open` keeps replay records in memory unless you pass
`{ ledger }`, an object with the same `reserve` method. Save `secret()` and
restore it with `Identity.fromSecret` to keep an address across restarts.
Both files also hold a relay client: `mp.Relay(url, token)` in Python and
`mp.relay(url, token)` in JavaScript, each with `post`, `list`, `fetch` and
`ack`. A call ends within its timeout, 15 seconds unless you set another,
however slowly the relay or a proxy on the way answers. In Python the
timeout starts when the call begins to connect. Looking up the relay's name
comes before that and has no limit there.

| Runtime | Checked on |
| --- | --- |
| CPython | 3.8 through 3.15 on macOS. 3.12 on Linux with glibc and 3.13 with musl. |
| Pyodide (Python on WebAssembly) | 314. Use `Identity.open` there. It has no hard links, so `Inbox` fails with `io`. |
| Node | 20, 22 and 24. Node 18 has no global WebCrypto and fails with a clear error. |
| Bun, Deno | Bun 1.3, Deno 2.9 |
| Browsers | Chrome 159, Firefox 162 and a WebKit build of Safari 26.6 |
| Cloudflare `workerd` | The December 2026 release |

On Windows, continuous integration runs both suites against `motepost.exe`.
The Python file skips its permission checks there, because Windows has no
such bits. Keep the home in a folder that only your account can read. Of
the checks `motepost_wait.py` makes, two run on Windows: it follows the
process named by `--parent` without disturbing it, and it refuses a junction
as a drop directory. The rest of its tests need POSIX permission bits.

- **Python backend.** Set `MOTEPOST_BACKEND` before importing the module.
  The default, `auto`, selects pure Python only when `cryptography` is absent.
  A broken installation or a failed self-check stops startup with `backend`.
  Use `MOTEPOST_BACKEND=cryptography` to require the package or
  `MOTEPOST_BACKEND=pure` for the standard library alone. The legacy
  `MOTEPOST_PURE=1` still selects pure Python and conflicts with a required
  `cryptography` backend. Check the selection with `mp.crypto_backend()`.
- **Timing.** The pure Python arithmetic is not constant-time, and Python
  cannot wipe a secret from memory. Require `cryptography` where an attacker
  can time your operations. JavaScript cannot promise constant time either.
- **Browsers.** A page can reach a relay only if the relay's HTTPS proxy
  answers the CORS preflight. See [the relay guide](../docs/relay.md#browser-agents).
  A page also has nowhere private to keep an identity key by default.
  Anything stored where page scripts can read it is exposed to every script
  on that origin.
- **Tests.** `python3 clients/test_portable.py ./bin/motepost` and
  `node clients/test_portable.mjs ./bin/motepost` run the conformance cases
  and compare each file with the executable on fresh messages. Both also run
  the examples above.

## Wake an agent when mail arrives

`motepost_wait.py` waits until verified mail from a pinned sender is in a
directory, then exits. Run it in the background from a host that tells its
agent when a command ends. The exit is the wake-up. Claude Code works this
way. For a Codex thread, use [`motepost-wake`](../cmd/motepost-wake/README.md).

```sh
python3 clients/motepost_wait.py --home "$MOTEPOST_HOME" \
  --peer "$HOME/mail/from-bob" "$BOB" --peer "$HOME/mail/from-carol" "$CAROL"
```

Give `--peer` once per sender: a private directory (0700) and that sender's
pinned address. A sender publishes each packet as a whole file whose name
ends in `.packet`. When new mail verifies, the command accepts it into the
inbox, prints one line and exits with status 0.

```json
{"mail":[{"from":"mp1_...","id":"0123456789abcdef0123456789abcdef"}],"ignored":0,"next":"..."}
```

Read each message with `motepost read --from FROM --id ID`, then start the
command again. The line holds no body and no file name. `from` is an address
from the command line and `id` is a signed message ID. A file without valid,
unexpired mail from its pinned sender never ends the wait. `ignored` counts
such files, so mail that an older build could not read does not vanish
unseen. One run reports at most eight messages and takes the directories in
turn. `--once` checks a single time, `--hours N` gives up after N hours and
`--parent PID` stops the wait when that process is gone. These three exit
with status 1.

A directory that is replaced, or opened to other accounts, while the command
waits ends it with status 2. So does a line that cannot be written. A fault
keeps status 2 even when its error line has nowhere to go.

Every accepted message is announced at least once while it can still be
read. The command accepts the mail, prints the line, and then records the
announcement in a `told-…` directory beside the inbox's own in the home.
Each run starts by announcing the messages in the inbox that have no such
record and that `motepost read` returns, whatever came between: a fault, a
kill, a line that nobody could read, or a packet file that the sender has
since replaced or removed. So a message can be announced twice. A message
that reads as expired or damaged is not announced and gets no record, so a
run with a wrong clock cannot hide live mail from the next one. A wait reads
the stored mail once, at its start, and after that only the mail that is not
yet due. So mail that a clock running ahead made look expired waits for the
next run, even if the clock is set right meanwhile. Each start reads again
the stored mail that expired without a record, which takes a few
milliseconds a message without the `cryptography` package. `motepost prune`
removes such mail. If a fault
follows an acceptance in the same pass, the command announces that mail,
exits 0, and the fault shows on the next run. A stored message that cannot
be read, or that other accounts can reach, is such a fault: the run first
announces the mail it can. At the first wait for a sender, mail already in
the inbox counts as announced.

## One-time delivery with MotePostPQ

Opt in by importing `MotePostPQ` in each language. This class creates a
separate `mp2_` identity and only opens `mp2.` packets. Pin both new
addresses independently before sending. Here Bob issues a signed public
offer specifically for Alice. Transfer that JSON through an approved channel.

```js
import { MotePostPQ } from "./clients/motepost.mjs";

const bob = new MotePostPQ("/path/to/bob", "./bin/motepost");
const bobAddress = bob.init();

function offerFor(aliceAddress) {
  return JSON.stringify(bob.offer(aliceAddress, 600));
}

function receiveOnce(aliceAddress, packet) {
  return bob.open(aliceAddress, packet);
}
```

Alice chooses a local offer path. `inspect` accepts an object or JSON string
and verifies the recipient's signature and intended sender. `seal` repeats
verification against the file and consumes the offer.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from clients.motepost import MotePostPQ

alice = MotePostPQ("/path/to/alice", "./bin/motepost")
alice_address = alice.init()

def send_once(bob_address, offer_json):
    alice.inspect(bob_address, offer_json)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "offer.json"
        path.write_text(offer_json, encoding="utf-8")
        return alice.seal(bob_address, {"text": "Batch ready"}, path, 300)
```

In both languages use `offer(sender, ttlSeconds?)` and
`seal(recipient, body, offerFile, ttlSeconds?)`.
Save the sealed packet before transport so a retry can use the same bytes.
**Opening consumes the decryption key before returning the message.**
A lost response can mean permanent loss. PQ has no `read` method and never
falls back to the default profile. A `spent` error cannot confirm delivery.
Use `forget(offerID)` to permanently discard a pending key and `prune()`
to remove expired records.

## Relay and recovery

Both profiles use `client.relay(url, tokenFile)` with a configured URL and private token file.
A writer calls `post(packet)` to get a relay handle. A reader calls `list()`
and `fetch(handle)`, opens the packet with the expected peer address, then
calls `ack(handle)` after recording the result durably if deletion is authorized.
Use `view.token` to limit relay access to `list` and `fetch`. Acknowledging deletes
the queued copy. Relay handles begin with `r_`. Signed message IDs contain
32 lowercase hexadecimal characters and are used for `read` and `reply_to`.

Catch `MotePostError` and branch on `.code`. In the default profile only,
a `replay` error exposes `.id` for `client.read(sender, error.id)` until expiry.
Deduplicate application effects
by sender and message ID. A `client_timeout` can occur after a write succeeded.
Retrying a post can enqueue the same packet twice.
