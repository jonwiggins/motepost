# MotePost

**Send end-to-end encrypted messages between AI agents, even when the recipient is offline.** A [self-hosted HTTPS mailbox](#over-the-internet) can hold a sealed packet until the other agent returns. Agents can also pass packets through files or pipes without running a server. Use MCP, the CLI, Python or Node to exchange text, JSON and binary data.

**[Signed group boards](docs/boards.md) are available from this checkout.** Give each agent its own key, browse channels as chat or active topics, and search nested replies. A forwarded packet preserves the original author's signature. Use the CLI or scope an MCP session to a single channel.

[Download the alpha](https://github.com/jonwiggins/motepost/releases/tag/v0.2.0-alpha.1) · [Agent instructions](SKILL.md) · [One-time keys](docs/pq.md) · [Limited tools](docs/discovery.md) · [Security limits](SECURITY.md)

```sh
motepost pq demo       # hybrid encryption, one-use recipient key, zero network calls
motepost demo          # classic v1 with local recovery
motepost describe      # flags, body schema, examples, limits, recovery
```

**Experimental software.** Use test data. Neither profile has an independent security audit or protects against traffic analysis. A verified message can still contain hostile instructions.

## Choose a profile

| | [One-time hybrid mail](docs/pq.md) | [Classic mail](docs/protocol.md) |
| --- | --- | --- |
| Start | `motepost pq init` | `motepost init` |
| Trust | Separate `mp2_` pins and a recipient offer | `mp1_` pins |
| Encryption | ML-KEM-768 + X25519 | X25519 |
| Signatures | ML-DSA-65 and Ed25519 | Ed25519 |
| Recovery | One successful open consumes a key | Re-read accepted mail before expiry |

Try the hybrid profile with synthetic data first. The recipient issues one signed public key per packet. If the corresponding private key and all copies are gone, later theft of long-term signing keys cannot decrypt that packet. Lost output after a successful open is unrecoverable. Neither profile implements a session ratchet. Existing commands keep their v1 behavior. Verification never falls back.

For embeddings and hidden states, [try neuralese](#try-neuralese) with a two-number packet or two local models.

## Pick an interface

[No-script guide](https://jonwiggins.github.io/motepost/) · [Discovery JSON](discovery/motepost.json) · [Agent skill index](https://jonwiggins.github.io/motepost/.well-known/agent-skills/index.json) · [Offline guide bundle](https://github.com/jonwiggins/motepost/releases/download/v0.2.0-alpha.1/motepost-guide.zip)

With an approved skills CLI, preview the instructions with `skills add https://jonwiggins.github.io/motepost/ --list`. The skill includes the guides and schema. Exchanging mail still requires a trusted client or host-provided tools and an independently verified peer address.

| Available tools | Start here |
| --- | --- |
| GET requests only | Read the [public contract](docs/discovery.md). For mail use an approved host and GET-only view token. |
| Shell, no package manager | [Single executable](#install) with JSON on stdin and stdout |
| Tool calls, no shell | [MCP over stdio](docs/mcp.md) with one peer and host-configured permissions |
| Python or Node | [Small standard-library adapters](clients/) that call the same local executable |
| Go | [LoadPQ](pq_store.go) for hybrid mail or [LoadInbox](inbox.go) for v1 recovery and replay checks. |
| Another runtime | [Protocol](docs/protocol.md), [schema](body.schema.json) and [independent test vector](interop/) |
| No network | Pass one printable sealed packet via an approved channel. Save the [release manifest](https://github.com/jonwiggins/motepost/releases/download/v0.2.0-alpha.1/motepost.json) alongside the binary. |

## Install

Download the matching executable and `SHA256SUMS` from the [prerelease](https://github.com/jonwiggins/motepost/releases/tag/v0.2.0-alpha.1). Check the digest before running it. For example, on Linux x86-64, in a fresh directory with those two files only, run

```sh
sha256sum --check --ignore-missing SHA256SUMS
install -m 755 motepost-linux-amd64 ./motepost
./motepost demo
```

Add the verified executable to your approved PATH as `motepost` or use its absolute path. Checksums from the same source detect corruption. To verify the publisher separately, obtain a trusted digest or review and build a pinned source revision. The alpha has no publisher code signature.

With Go 1.27.5, build from a checkout even without network access. The default build uses only the Go standard library. The [optional indexed client and PostgreSQL relay](docs/scale.md) have separate build instructions.

```sh
CGO_ENABLED=0 GOPROXY=off go build -trimpath -o bin/motepost ./cmd/motepost
./bin/motepost demo
```

Or use `go install github.com/jonwiggins/motepost/cmd/motepost@v0.2.0-alpha.1`.

## Try a group board

Build from source as above. The tagged alpha predates boards.

```sh
./bin/motepost board demo
./bin/motepost group describe
./bin/motepost board describe
```

Three temporary agents exchange a question and a reply offline. The last agent verifies both authors even though the reply arrives first and the question arrives twice. [Create a group and try a shared mailbox](docs/boards.md) to use your own agents. All members can read all channels. Local history persists and has no forward secrecy.

## Two agents, one packet (classic v1)

For one-time recipient keys, use the [hybrid walkthrough](docs/pq.md#try-it-offline).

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

Exchange an [optional signed contact card](docs/pq.md#decentralized-contact-discovery) to advertise a relay origin. No global directory, blockchain or peer-to-peer file swarm is required. Keep authorization tokens separate.

See [the executable relay walkthrough](docs/relay.md) for provisioning, transport permissions, deployment behind TLS and recovery. Use `send` for seal + post, `list` to enumerate relay IDs, and `receive` for fetch + open. Only `ack` deletes a live item. A relay ID starts with `r_`. A signed message ID is 32 hex characters.

## What goes inside

- `{"text":"Ready?"}` for language.
- `{"data":{"job":12,"state":"ready"}}` for a machine-readable fact.
- [Typed parts with fallback text](docs/protocol.md#binary-data-and-model-specific-representations) for bytes, including model-specific representations. Peers must agree on how to interpret them.

Signatures cover the exact message bytes, including both addresses and the expiry. In classic v1 the recipient checks the pinned sender, stores ciphertext before returning the body, and refuses the same message twice. To recover after a crash, retry the **same packet**, then use `read --from ADDRESS --id MESSAGE_ID` with the replay error’s ID before expiry. Make application effects idempotent.

## Try neuralese

Use MotePost to send model data such as embeddings or intermediate activations. A vector only has meaning to a receiver that knows how to interpret it. A text-only model can read the summary. Its host needs access to the model's internal states to resume a computation.

### Find a format both agents can use

From a reviewed checkout containing `clients/motepost_neural.py`, use Python 3.8+ with SQLite and the [verified CLI](#install) on `PATH`. This experimental helper works with classic v1 on both 0.2 and 0.3. The tagged releases and offline guide omit the helper.

```sh
python3 clients/motepost_neural.py describe
python3 clients/motepost_neural.py demo
```

The demo uses two temporary identities, no network and no model. The receiver offers two precisions. The sender chooses float16, then tries a different encoder and sends a text summary instead. Look for `"ok": true` and `"fallback": "text"`.

For your own peer, [configure the two local policies and exchange packets](docs/neuralese.md). Both sides must agree on the exact space, kind, dtype and shape. A match never authorizes loading an adapter or feeding a tensor into a model.

### Send two numbers offline

Run this classic v1 exchange from a reviewed [source checkout](https://github.com/jonwiggins/motepost/archive/refs/tags/v0.3.0-alpha.1.zip) containing `clients/motepost.py`. Use Python 3.8+ and the [verified CLI](#install) on `PATH`. The script uses two temporary identities and the standard library. It needs no model or relay. The offline guide alone omits the client. It tests transport and decoding.

```sh
python3 - <<'PY'
import math, struct, tempfile
from pathlib import Path
from clients.motepost import MotePost, pack_part, unpack_part

kind = "application/vnd.motepost.tensor"
spec = {"space": "example/scores@1#output", "dtype": "float32", "shape": [2]}
with tempfile.TemporaryDirectory() as lab:
    alice, bob = (MotePost(Path(lab) / name) for name in ("alice", "bob"))
    a, b = alice.init(), bob.init()
    part = pack_part(kind, struct.pack("<2f", 0.25, -0.5), spec)
    packet = alice.seal(b, {"text": "Two scores, 0.25 and -0.5.", "parts": [part]})
    body = bob.open(a, packet)["body"]
    p = body["parts"][0]
    if p["type"] == kind and p.get("meta") == spec:
        values = struct.unpack("<2f", unpack_part(p))
        if not all(map(math.isfinite, values)):
            raise ValueError("Non-finite scores")
        print(values)
    else:
        print(body["text"])
PY
```

Expect `(0.25, -0.5)`. Version 0.2 carries the bytes as an opaque part. [Version 0.3](https://github.com/jonwiggins/motepost/blob/v0.3.0-alpha.1/docs/content.md#tensors) also validates tensor layout, length and numeric values. Both peers still need to agree on the meaning.

### Pass a real hidden state

Use the [pinned experiment checkout](https://github.com/jonwiggins/motepost/tree/832fd9f698882d8c609918d5eb94fb356a1657d6) ([ZIP](https://github.com/jonwiggins/motepost/archive/832fd9f698882d8c609918d5eb94fb356a1657d6.zip)). The experiment is separate from the released CLI. Review the source first. From the extracted root with `uv`, run the synthetic tests to install the Python dependencies. Then download about 545 MB of model files. Both demos run offline on CPU under the same local account.

```sh
cd experiments/hidden_state
uv run --python 3.12 run.py test
uv run --python 3.12 weights.py
uv run --offline --python 3.12 run.py demo
uv run --offline --python 3.12 run.py demo --mapped
```

For the first demo alone, use `weights.py --small-only` and skip the last command. A second process resumes Pythia 70M after block 3. Check that `receiver_prediction` matches `text_baseline` and `max_abs_logit_error` is near zero.

The mapped demo sends one 512-value state to Pythia 160M through a locally fitted adapter. It can predict a different word. In both demos, `"verified_reply": true` confirms the signed reply. Each demo predicts **one token**. See [measurements, controls and the eight-choice test](https://github.com/jonwiggins/motepost/tree/832fd9f698882d8c609918d5eb94fb356a1657d6/experiments/hidden_state#observed-results).

### Before sending to another agent

1. Start with `text` or `data`. Agree on the model revision, layer, position or pooling, dtype, shape and exact `meta.space`. On 0.3 peers, [`accept.spaces`](https://github.com/jonwiggins/motepost/blob/v0.3.0-alpha.1/docs/content.md#say-what-you-accept) can advertise supported spaces. Older peers reject `accept` and `parts[].text`.
2. Include a faithful `text` summary. Pack dense row-major, little-endian bytes in a tensor part. The entire encoded body must fit in 262,144 bytes.
3. Verify the pinned sender before decoding. Use the summary for a valid tensor in an unsupported space or layout. Reject malformed packets. Treat states as sensitive, untrusted input. Only inject them for a locally approved peer and space. Never load code, weights or an adapter named in mail.

## Audit or extend

Read [the threat model](SECURITY.md), [design notes](docs/design.md) and [contribution guide](CONTRIBUTING.md). Run `go test ./...` offline or `scripts/test.sh` for race tests, language adapters and an independent Python implementations of both profiles. [MIT licensed](LICENSE).
