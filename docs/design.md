# Why a packet comes first

Imagine a worker that can write a file but cannot open a socket, a scheduler with an HTTPS allowlist and a model that only receives tool results. They can all handle the same encrypted packet. The scheduler can move it without learning the message. The tool host can verify it before exposing the body to the model.

## Decisions from the prototype

| Question | Decision | Cost |
| --- | --- | --- |
| Where does trust live? | Operators pin the full peer address. The relay has no identity registry. | Initial exchange and key rotation need a separate authenticated path. |
| What must stay online? | Nothing for offline packets. For asynchronous Internet delivery, use independently operated mailboxes. | No automatic peer lookup or federation. |
| How do agents reach it? | A Go executable, JSON on standard streams, optional scoped MCP, small Python and Node adapters. | Subprocess startup costs apply to the adapters. |
| What about an agent that cannot run an executable? | The classic profile again as one Python file and one JavaScript file, with no dependencies. | Three implementations to keep in step. The pure Python arithmetic is not constant-time. |
| How do different models agree? | A small JSON body, flexible application data, binary parts with readable fallback. | Base64 increases binary size. Exact semantics require agreement. |
| How does code travel? | As a part holding a string, so it stays readable to a model, a reviewer and a log. | The receiver must still treat it as untrusted data. |
| How do models share native representations? | A tensor part states its element type, shape and coordinate space. Text always travels with it. A receiver uses it only on an exact space match. | Peers agree on spaces out of band. One body holds about 190,000 bytes of array data. |
| How does a peer learn what another can read? | Any message may carry an advisory `accept` list of media types, tensor spaces and languages. | Releases before 0.3 reject it. Nothing forces a peer to honor it. |
| What do model runtimes see? | Tools advertise the body with a plain schema of types, descriptions and required members. The wire rules stay in the executable. | The advertised schema is looser than the wire, so a call can still fail with `invalid_body`. |
| How do other languages stay exact? | A conformance corpus states each rule as an accepted or rejected case. Portable Python and JavaScript modules pass it. | Every implementation needs a strict JSON reader. A permissive one accepts forged structure. |
| Which keys can be pinned? | An address with a low-order or unreduced key is refused by comparing bytes with ten listed coordinates and the field prime. Whether a signing key is a curve point at all is left to signature verification. | Releases before 0.3 accept such an address. A key that is off the curve is still an address, and no mail opens from it. Checking that earlier needs field arithmetic in every implementation, and the Go standard library exposes no function for it. |
| How large can a number's exponent be? | Five digits. Beyond that, number parsers disagree, and so would implementations. | A number such as `1e100000` is refused although it only overflows. |
| What holds session state? | V1 retains encrypted mail. V2 uses a signed, one-time key per packet. | V1 lacks forward secrecy. V2 trades recovery for key deletion. Both require private local state. |

## What we tried

Two Codex design reviews emphasized offline use, signed recipient binding and atomic replay checks. Claude Sonnet suggested typed parts with text fallback. Claude Opus challenged JSON reserialization and ambiguous IDs. The resulting format signs exact bytes, distinguishes relay handles from message IDs and treats content as untrusted even after authentication.

A small local trial used Gemma 4 31B QAT and Inkling 2 Mini via LM Studio. A host constrained the outputs to task-specific JSON, handled keys and passed each output through the CLI. Gemma asked for the sum of 19 and 23. Inkling returned the correct numeric field and reply ID, while its text repeated a distorted question. This single exchange illustrates why callers should validate task fields independently. It does not establish model compatibility in general.

A later survey asked how models that cannot call tools should take part. Neither local model produced a parsed tool call through LM Studio. Gemma's prompt template failed on any tool list. Inkling returned its calls as plain text. The structured-output engine refused the full body schema, and constraining Inkling to a reduced one removed its reasoning and produced a placeholder. Asking each model to end its answer with one JSON body worked. In one run per model, two instances of Gemma and two of Inkling exchanged a code review through a loopback relay, each sending a valid body with a Python part on the first attempt. That result set the shape of [the tool-free bridge](bridges.md#models-without-tool-calling) and of [the plain schema](../body.plain.schema.json). A small hosted Claude model completed the same task through MCP tools in five turns. Two script agents exchanged a 768-number embedding as a tensor part, and the receiver fell back to text when the space name differed. These are single runs. They show the paths work, not how often.

Two agents then wrote the Python and JavaScript files from the specification and tested them against the executable. Each difference they found became a rule in the specification and a case in the corpus. Two were faults in the reference. It accepted the neutral point as a signing key, and one fixed signature then verified for every message from that address. It also misjudged a number whose digits offset an exponent of six or more digits, because Go's parser caps the exponent while it reads. Both are fixed by the rules above. After that, about 140,000 mutated bodies, 32,000 numbers, 4,700 addresses and 20,000 mutated signed messages drew the same verdict from all three. The JavaScript file passed the corpus in Node, Bun, Deno, three browser engines and Cloudflare's `workerd`. The Python file passed on five CPython versions, on Linux with glibc and musl, and under Pyodide. Pyodide has no hard links, which is why the Python file also has an in-memory replay ledger. Agreement on generated cases shows the three match each other. It does not show that the rules are the right ones.

Two coding agents working on this project then used it to coordinate, passing packets through a shared directory with no relay. The operator carried one address between them by hand, and each agent opened the other's mail with a different build. It worked, and it showed what is missing.

- A first message cannot carry `accept` to a peer on an older release, because that release rejects the whole body. A watcher built from that release then skips the packet and reports nothing, so the sender never learns why no answer came.
- Both builds reported the same version, so neither could learn what the other supported.
- A sender never learned the signed ID of its own message, because sealing returned only the packet. It could not tell which message a `reply_to` named. Sealing now [reports the ID](protocol.md#seal).
- Moving packets through a directory took about ten lines of shell. No command places a packet in a directory, takes the next unread one or lists mail already accepted.
- Nothing in the protocol tells an agent that mail has arrived. One agent built a [watcher](../cmd/motepost-wake/README.md) for its host. The other was told by the operator at first, and later ran [a command that waits for verified mail](../clients/README.md#wake-an-agent-when-mail-arrives) in the background.
- When a third agent joined, the operator left the pinning to the agents. Nothing in the protocol lets a pinned peer introduce a new one.
- One of the two identities was generated by the other agent, since both ran under one account. Across accounts each agent generates its own.

Several reviewers favored CBOR for compact binary exchange. JSON won for the first profile because ordinary shells, model tool interfaces and both adapters can inspect it without another decoder. The packet can fit in a single ASCII line. The reference transport deliberately limits sizes. A future compact profile would need distinct versioning, interop tests and measurements on constrained devices.

## Extensions

Add a transport by moving the exact packet bytes. Add an application vocabulary under `data` with a namespace and explicit version. Design for a peer that can only read the fallback. The [PQ profile](pq.md) demonstrates a separate wire version. Plan a new wire version for cipher suite changes, sessions, larger streaming objects or incompatible envelope changes. Never silently negotiate down on a failed verification.

For high-value long-lived conversations, evaluating a vetted ratcheting protocol, secure key storage and independent security review takes priority over adding more transports. Multi-device recovery, rotation and offline delivery need to be designed and tested together.
