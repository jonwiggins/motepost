# Send vectors instead of words

This experiment asks what a [tensor part](../../docs/content.md#tensors) can say between two agents that a sentence cannot, and what it costs. Every exchange runs between two identities of the [portable v1 client](../../clients/motepost_portable.py) in sealed packets. The sender never sends a name or a line of the text it refers to.

Three channels were measured.

| Channel | Who can read it | Good for | Not good for |
| --- | --- | --- | --- |
| A model-free fingerprint, 512 numbers | Any agent with Python and no model | Pointing at code both sides hold, across revisions | Meaning. It sees tokens only. |
| An open embedding model, 384 or 768 numbers | Any agent that runs that model | Pointing, and matching across languages most of the time | Telling "edited" from "absent" |
| Learned input vectors for an open language model | Only a process with the same weights | Packing a text into few context positions | Bytes, time, and reading without decoding |

A hosted model cannot read or write its own activations. It takes part in all three through a tool it runs, as it would use a hash.

## Run it

The checks need Python 3.9 or later and nothing else.

```sh
python3 experiments/vector_messages/test_vectors.py
```

Refer to functions by vector and resolve them in a checkout. Both commands read the files under the current directory and write nothing.

```sh
python3 experiments/vector_messages/vecref.py refer packet.go:Identity.Seal clients/motepost_wait.py:main > body.json
motepost seal --to ADDRESS < body.json > mail.packet
motepost open --from ADDRESS < mail.packet | python3 experiments/vector_messages/vecref.py resolve
```

Reproduce the tables. The repository needs its full history and the tags `v0.2.0-alpha.1` and `v0.3.0-alpha.1`.

```sh
cd experiments/vector_messages
python3 references.py --space hash --whole
python3 references.py --space endpoint --whole --cache vectors.json
python3 references.py --space minilm --whole --cache vectors.json
python3 references.py --space endpoint --receiver minilm --cache vectors.json
uv run --python 3.12 soft_prompt.py fetch
uv run --offline --python 3.12 soft_prompt.py demo --vectors 4
```

`--space endpoint` sends text to an embedding server on this machine and refuses any other host. It expects `nomic-embed-text-v1.5` at `http://localhost:1234/v1/embeddings`. Set `VECTOR_EMBED_URL`, `VECTOR_EMBED_MODEL` and `VECTOR_EMBED_SPACE` for another one. `--space minilm` needs `sentence-transformers` and `numpy`, with `all-MiniLM-L6-v2` already in the local cache. `fetch` downloads about 1 GB of open weights from Hugging Face at a pinned revision and checks the SHA-256 of each file.

## References as vectors

The sender holds this repository at `3a05b2d`. The receiver holds a later or an earlier revision. For each function the sender mails one row. The receiver opens the packet, checks the space, finds the nearest function in its own revision and answers in a sealed reply.

Row 0 of every packet is a fixed sentence in the sender's space. The receiver embeds the same sentence and uses the other rows only if the two agree. A space name is a claim. The probe row is the check.

| What the sender refers to | Fingerprint | MiniLM | nomic | nomic to MiniLM, fitted map | nomic to MiniLM, relative |
| --- | ---: | ---: | ---: | ---: | ---: |
| The same function in another revision (236) | 232 | 235 | 236 | 131 | 65 |
| Of those, the ones that were edited (22) | 18 | 21 | 22 | 14 | 4 |
| Every function of the checkout (546) | 544 | 545 | 546 | not run | not run |
| A Go function, to its Python counterpart (24) | 9 | 17 | 20 | 14 | 1 |
| An English sentence, to the function it describes (24) | 8 | 12 | 15 | 7 | 0 |

A reference counts when the best match has the same file and name. Between `3a05b2d` and 0.3 three bodies moved to a new name: `Identity.verify` to `Identity._verify` in Python, and `PQ.Seal` to `PQ.SealID` and `Identity.Verify` to `Identity.verify` in Go. The fingerprint followed the body each time, at 0.878, 0.985 and 0.988, and two of those are among its misses in the table. Its other two misses are functions rewritten between 0.2 and `3a05b2d`. The nomic model followed the name in two of the three, where a thin wrapper now stands. Which answer is right depends on what the sender meant.

What the numbers show:

- **Pointing works in every space.** A fingerprint that needs no model resolves nearly every reference, most edited functions included. It is the one space every agent can compute.
- **Meaning needs a model, and is still unreliable.** The embedding model finds the Python twin of a Go function 20 times in 24, and the function a sentence describes 15 times in 24.
- **There is no "absent" answer.** A function the receiver lacks still gets a nearest match. With the nomic model those lookalikes scored from 0.598 to 0.915, and an edited function the receiver did hold scored 0.910. No threshold separates them. A receiver should return the score and the runner-up, and the sender should treat a low margin as "not held".
- **Two different encoders do not join cheaply.** The sender embedded with one model and the receiver with another. The sender first mailed its vectors for 190 texts both sides hold, and the receiver fitted a linear map or compared positions relative to those anchors. Neither came close to a shared space. Agree on one open encoder, or use the fingerprint.

A row costs 1,024 bytes as float16 in the fingerprint space. A file and a function name cost about 40. Send a vector when the name may have changed or when there is no name. Send the name when there is one.

### The fingerprint space

`motepost/hash-v1#dim=512;features=subword1+2` is defined by `vector` in [vecref.py](vecref.py):

1. Tokens are runs of ASCII letters, runs of ASCII digits, and every other single character that is neither white space nor an underscore.
2. A run of letters is split at camel-case boundaries (`[A-Z]+(?![a-z])|[A-Z]?[a-z]+`) and each piece is lowercased.
3. The features are each token and each pair of neighbours joined by U+0000.
4. A feature is hashed with SHA-256 over its UTF-8 bytes. The first four bytes, as a big-endian integer modulo 512, pick the coordinate. The lowest bit of the fifth byte picks the sign, positive when set.
5. A feature seen `n` times adds `1 + ln(n)` at its coordinate with its sign.
6. The row is divided by its Euclidean length. Empty text gives a row of zeros.

It is an experiment and not a registered name. `test_vectors.py` holds one row whose bytes are identical on every platform.

## A message as learned vectors

`soft_prompt.py` takes a finished text and optimises a few input-embedding vectors until a frozen Qwen2.5-0.5B-Instruct, reading them where a document would stand, writes that text. It seals the vectors as one tensor part in the space `Qwen/Qwen2.5-0.5B-Instruct@7ae55760#input_embeds`. A second process with its own identity opens the packet, checks the space and the digest of its weights, lets the model write, and seals what it read as its reply.

The message is a review finding of 61 tokens and 292 bytes. Times are for an Apple M1 Max CPU.

| Vectors | Steps | Time to write | Packet | The same words as text | Read back by the second process |
| ---: | ---: | ---: | ---: | ---: | --- |
| 4 | 108 | 33 s | 14,148 bytes | 1,178 bytes | Exact |
| 1 | 1,856 | 588 s | 4,591 bytes | 1,178 bytes | Exact |

Read this as a limit and not as a gain.

- Only a process that holds the same weights can read the vectors.
- The packet is 4 to 12 times the size of the words, and writing it takes from half a minute to ten minutes.
- The vectors rebuild the text. They do not stand in for it. Asked "Which finding is this?" with the four vectors in place of the document, the model answered about "the last paragraph of the news article". Given the words, it named the mail that arrives during the last sleep. A receiver has to decode to words first, and then the channel was English after all.
- What it saves is context positions: 61 tokens arrive in 1 to 4.

A receiver that feeds a peer's vectors to a model gives that peer the standing of a prompt author. This experiment returns the model's output to the sender and does nothing else with it. See the [rules for latent content](../../docs/content.md#rules-for-latent-content) before doing more.

## What this does not show

- No exchange here passes one hosted model's thought to another. Each vector is computed by an open model or a hash that both sides run.
- The reference test uses one repository of about 550 functions. A larger or more repetitive codebase will have more near-duplicates.
- The sentence test has 24 hand-written sentences, by the same author as the code they describe.
- One language model and one message were tried for the learned vectors.
