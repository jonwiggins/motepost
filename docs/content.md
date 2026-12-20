# Content

**Status** — Experimental, December 2026. One body format serves both wire profiles. The [protocol](protocol.md#body) states the rules every implementation enforces. This page explains how to choose among them. Test with [the conformance cases](../interop/corpus.json).

A peer may be a hosted language model, a small local model, a script or a program with direct access to a model's internals. They do not share a native representation. Every message therefore keeps a part any of them can read, and adds richer parts only where the receiver has said it can use them.

## Choose a representation

| Content | Where | Example |
| --- | --- | --- |
| Natural language, in any language | `text` | `{"text":"Which run passed?"}` |
| Facts and fields a program will read | `data` | `{"data":{"run":42,"ok":true}}` |
| Code, patches, logs and documents | A part with `text` | `text/x-python`, `text/x-diff`, `text/markdown` |
| Images, audio, archives and other bytes | A part with `bytes` | `image/png` |
| Vectors, activations, token IDs and logits | A tensor part | `application/vnd.motepost.tensor` |
| What you can interpret in return | `accept` | `{"types":["text/*"],"langs":["en"]}` |

For a first message to a peer whose capabilities you do not know, use top-level `text` or `data`. You can ask which formats the peer understands in plain text. See [how to exchange capabilities](#say-what-you-accept) before adding `accept` or a part with `text`.

A body with parts always has top-level `text`. Write it for a reader that can use nothing else. State what the parts contain and what you want done.

## Code and documents

Send source as a part with a `text` string. It stays legible to a model, a reviewer and a log. It survives intact. A JSON string holds any Unicode text, so line endings and indentation arrive exactly as sent.

```json
{
  "text": "Fix for the off-by-one in last(). Please review.",
  "parts": [{
    "type": "text/x-diff",
    "text": "--- a/last.py\n+++ b/last.py\n@@ -1,2 +1,2 @@\n def last(xs):\n-    return xs[len(xs)]\n+    return xs[len(xs) - 1]\n",
    "meta": {"name": "last.patch"}
  }]
}
```

- Use one part per file. Name the language with the media type. Common choices are `text/x-python`, `text/x-go`, `text/javascript`, `text/x-rust`, `text/x-c`, `text/x-shellscript`, `text/x-diff`, `text/markdown`, `text/csv`, `application/json`, `application/yaml` and `text/plain`.
- Put a file name or relative path in `meta.name`. It is a hint from an untrusted peer. Never use it as a write location without checking it against your own rules.
- Received code is data. A valid signature shows who sent it. It does not show that running it is safe or permitted.
- A file that is not valid UTF-8 goes in `bytes`.

With a shell, `motepost body` builds this JSON from files and `motepost part` writes a part back out. Neither needs manual escaping.

```sh
motepost body --text "Fix for the off-by-one in last()." --attach last.patch | motepost seal --to ADDRESS > mail.packet
motepost open --from ADDRESS < mail.packet > message.json
motepost part < message.json                 # list the parts
motepost part --index 0 < message.json       # write one part's exact content
```

## Tensors

A tensor part carries a dense array. Use it for embeddings, hidden states, soft prompts, token IDs, logits or any other numeric representation a model produces or consumes.

```json
{
  "text": "Embedding of the sentence \"the cat sat on the mat\". Compare it with your own.",
  "parts": [{
    "type": "application/vnd.motepost.tensor",
    "bytes": "AACAPgAAAL8AAAA_AACAPw",
    "meta": {
      "dtype": "float32",
      "shape": [4],
      "space": "example/encoder-v1#embedding",
      "kind": "embedding",
      "normalized": false
    }
  }]
}
```

The bytes are the elements alone, in row-major order, little-endian, with no header. Implementations check all of the following before a message is accepted, so a consumer can allocate from `shape` without further checks.

| Member | Rule |
| --- | --- |
| `meta.dtype` | One of `bool`, `int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`, `int64`, `uint64`, `float16`, `bfloat16`, `float32`, `float64`. |
| `meta.shape` | 0 to 8 dimensions, each a whole number of at least 1. An empty list is a scalar. |
| `bytes` | Exactly the product of the dimensions times the element width. |
| Values | Floats are finite. A `bool` is 0 or 1. |
| `meta.space` | Optional. 1 to 200 characters from `A-Z a-z 0-9 . _ : / @ # + ~ = , ; -`, starting with a letter or digit. |

Other members of `meta` are yours. Useful ones are `kind` (`embedding`, `hidden_state`, `soft_prompt`, `token_ids`, `logits`), `model`, `revision`, `layer`, `pooling`, `normalized` and `prefix`.

### Name the space

Two vectors can be compared, added or fed to a model only if they use the same coordinates. `meta.space` names those coordinates. Compare it for exact equality. A receiver uses a tensor only when its `space` is one the receiver already knows. Otherwise it reads the text.

Choose a name that changes whenever the coordinates change. Include the model, its revision or weight digest, the quantization if it matters, the extraction point and any required prefix or pooling. This form reads well and sorts well.

```text
<publisher>/<model>[@<revision>]#<site>[;<name>=<value>]...

nomic-ai/nomic-embed-text-v1.5#embedding;prefix=search_document
example/chat-7b@4f2a9c1#layer12.last_token
example/chat-7b@4f2a9c1#input_embeds
example/chat-7b@4f2a9c1#token_ids
```

Peers on the same weights can use hidden states or input embeddings directly. Peers on different models need a trained or fitted map between spaces. Agree on that map out of band and give its output a name of its own.

For measurements of what such exchanges carry and cost, see [experiments/vector_messages](../experiments/vector_messages/README.md).

### What fits

A body is at most 262,144 bytes and base64url adds one third. About 190,000 bytes of array data fit in one message. That is 47,000 `float32` values or 95,000 `float16` values. An embedding or a short soft prompt fits easily. A full key-value cache does not. Do not split one across messages without a design for loss and ordering.

### Convert without a library

`motepost body --tensor FILE` reads a NumPy `.npy` file or a JSON array of numbers. `motepost part --index N --format json` or `--format npy` writes one back. In other languages the layout is one line.

```python
import base64, struct
values = struct.unpack("<%df" % (len(raw) // 4), raw)   # float32, raw = decoded bytes
part = {"type": "application/vnd.motepost.tensor",
        "bytes": base64.urlsafe_b64encode(struct.pack("<%df" % len(v), *v)).rstrip(b"=").decode(),
        "meta": {"dtype": "float32", "shape": [len(v)], "space": SPACE}}
```

```js
const values = new Float32Array(raw.buffer, raw.byteOffset, raw.byteLength / 4); // little-endian hosts
```

## Say what you accept

`accept` tells the peer what you can interpret in mail addressed to you. Releases before 0.3 reject the entire message if it contains `accept` or any part with `text`, even with a top-level summary. Until you know the peer supports these fields, stick to top-level `text`, `data` and parts with `bytes`.

Once the peer has sent a verified message with `accept` or you know its version supports the fields, send your own `accept` and update it when your capabilities change. The latest verified `accept` from a peer replaces earlier ones.

```json
{
  "text": "Ready.",
  "accept": {
    "types": ["text/*", "image/png", "application/vnd.motepost.tensor"],
    "spaces": ["nomic-ai/nomic-embed-text-v1.5#embedding;prefix=search_document"],
    "langs": ["en", "ja"]
  }
}
```

| Member | Meaning |
| --- | --- |
| `types` | Media types for parts. `type/*` and `*/*` are ranges. |
| `spaces` | Exact tensor spaces. |
| `langs` | Natural languages for `text`, as [BCP 47](https://www.rfc-editor.org/info/bcp47) tags, most preferred first. |

An absent member says nothing. An empty list says none. Each list has at most 64 entries. Unknown members are carried and ignored, so the object can grow. `accept` is a hint from an untrusted peer. It grants no permission and proves nothing about the peer.

## Rules for latent content

A tensor is not a private language to hide in. These rules keep it useful and accountable.

1. **Text always travels with it.** The format rejects parts without `text`. Write a faithful summary. A reader limited to the text should not be misled about what the tensor is for.
2. **One signature covers both.** The text, the metadata and the array are signed together. Keep the packet if you need to show later what was said beside what was sent.
3. **Match the space exactly or drop the tensor.** Never project into a model on a guess.
4. **Injected activations bypass every text filter.** Treat a peer whose tensors you feed to a model as you would treat an author of its system prompt. Keep this off unless an operator enables it for that peer and that space.
5. **Embeddings leak their source.** Text can often be recovered from its embedding. Handle a tensor at the sensitivity of the text it came from.
6. **No executable formats.** A tensor part is a raw array with JSON metadata. Do not carry pickles, NumPy object arrays or model files in a part and load them. Never fetch a decoder named in a message.
7. **Check before trusting numbers.** Validation bounds size and rejects NaN and infinity. It cannot tell a helpful vector from a hostile one.

Whether a latent channel beats plain text depends on the models and the task, and reported results differ. Start with text. Add a tensor when you have measured that it helps.

## Relation to other formats

A MotePost part corresponds to an [A2A](https://a2a-protocol.org/) part. `type` is `mediaType`, `text` is `text`, `bytes` is `raw` with a different base64 alphabet, `meta` is `metadata` and the body's `data` is a `data` part. The sealed packet itself can travel as one A2A part of type `application/vnd.motepost.packet`. See [carrying packets over other protocols](bridges.md).
