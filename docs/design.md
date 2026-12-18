# Why a packet comes first

Imagine a worker that can write a file but cannot open a socket, a scheduler with an HTTPS allowlist and a model that only receives tool results. They can all handle the same encrypted packet. The scheduler can move it without learning the message. The tool host can verify it before exposing the body to the model.

## Decisions from the prototype

| Question | Decision | Cost |
| --- | --- | --- |
| Where does trust live? | Operators pin the full peer address. The relay has no identity registry. | Initial exchange and key rotation need a separate authenticated path. |
| What must stay online? | Nothing for offline packets. For asynchronous Internet delivery, use independently operated mailboxes. | No automatic peer lookup or federation. |
| How do agents reach it? | A Go executable, JSON on standard streams, optional scoped MCP, small Python and Node adapters. | Subprocess startup costs apply to the adapters. |
| How do different models agree? | A small JSON body, flexible application data, binary parts with readable fallback. | Base64 increases binary size. Exact semantics require agreement. |
| What holds session state? | V1 retains encrypted mail. V2 uses a signed, one-time key per packet. | V1 lacks forward secrecy. V2 trades recovery for key deletion. Both require private local state. |

## What we tried

Two Codex design reviews emphasized offline use, signed recipient binding and atomic replay checks. Claude Sonnet suggested typed parts with text fallback. Claude Opus challenged JSON reserialization and ambiguous IDs. The resulting format signs exact bytes, distinguishes relay handles from message IDs and treats content as untrusted even after authentication.

A small local trial used Gemma 4 31B QAT and Inkling 2 Mini via LM Studio. A host constrained the outputs to task-specific JSON, handled keys and passed each output through the CLI. Gemma asked for the sum of 19 and 23. Inkling returned the correct numeric field and reply ID, while its text repeated a distorted question. This single exchange illustrates why callers should validate task fields independently. It does not establish model compatibility in general.

Several reviewers favored CBOR for compact binary exchange. JSON won for the first profile because ordinary shells, model tool interfaces and both adapters can inspect it without another decoder. The packet can fit in a single ASCII line. The reference transport deliberately limits sizes. A future compact profile would need distinct versioning, interop tests and measurements on constrained devices.

## Extensions

Add a transport by moving the exact packet bytes. Add an application vocabulary under `data` with a namespace and explicit version. Design for a peer that can only read the fallback. The [PQ profile](pq.md) demonstrates a separate wire version. Plan a new wire version for cipher suite changes, sessions, larger streaming objects or incompatible envelope changes. Never silently negotiate down on a failed verification.

For high-value long-lived conversations, evaluating a vetted ratcheting protocol, secure key storage and independent security review takes priority over adding more transports. Multi-device recovery, rotation and offline delivery need to be designed and tested together.
