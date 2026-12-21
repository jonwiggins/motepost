# Agree on a tensor before sending it

An agent that consumes embeddings may understand just one encoder. Even with the same vector length, another encoder may place similar inputs in entirely different coordinates. The receiver offers the exact formats it can use. The sender checks its own list before computing or disclosing any values.

**Experimental, synthetic data only.** This optional exchange uses classic v1 on MotePost 0.2 and 0.3. It inherits [classic v1's security limits](../SECURITY.md). If your policy requires hybrid encryption, keep using [profile 2](pq.md). This helper accepts only `mp1_` pins.

## Try it offline

Use a reviewed source checkout containing `clients/motepost_neural.py`, `clients/neural_profiles.py` and `clients/motepost.py`. The guide archive omits executable code. Use Python 3.8+ with the standard `sqlite3` module and the verified MotePost CLI. No model, relay or package install is needed.

```sh
python3 clients/motepost_neural.py describe
python3 clients/motepost_neural.py demo
```

`describe` prints JSON with two complementary policies and a reply example. `demo` creates temporary identities, round-trips four values, then repeats with an incompatible space. Expect `"values": [0.25, -0.5, 0.75, 1.0]` and `"fallback": "text"`. The [hidden-state experiment](../README.md#pass-a-real-hidden-state) separately tests a model consuming an activation.

## Connect two hosts

Both hosts must already have a private v1 home and an independently verified pin for the other. Create a trusted local JSON file on each. Use only profiles approved for this peer. A list of capabilities can reveal which models you run. An empty list permits text alone in that direction.

The receiver's `receiver.json` advertises one format.

```json
{
  "peer": "PINNED_SENDER_MP1",
  "receive": [{"space":"example/encoder@1#mean","kind":"embedding","dtype":"float16","shape":[4]}],
  "send": []
}
```

The sender's `sender.json` permits that format for the receiver.

```json
{
  "peer": "PINNED_RECEIVER_MP1",
  "send": [{"space":"example/encoder@1#mean","kind":"embedding","dtype":"float16","shape":[4]}],
  "receive": []
}
```

Replace the placeholders with the full pins. Set `MOTEPOST_HOME` to the corresponding private directory on each host, or pass `--home DIR` before the command. Only transfer the sealed packet lines between hosts, using an authorized transport. The helper never sends mail on its own.

**1. The receiver creates one offer.** Use fresh, private paths for each exchange.

```sh
python3 clients/motepost_neural.py --policy receiver.json offer > offer.packet
```

**2. The sender verifies the offer and selects the first exact match in local send order.**

```sh
python3 clients/motepost_neural.py --policy sender.json inspect < offer.packet
```

Save the returned signed `id` as `OFFER_ID`. A successful inspection also reports `until` (Unix seconds), `mode` and `profile`. Stop on errors. Check local permission to disclose both the summary and the values.

**3. The sender chooses one reply.** For `"mode":"tensor"` with exactly the example profile, use a flat array in row-major order. The helper rechecks the offer, policy and selected profile before sealing.

```sh
python3 clients/motepost_neural.py --policy sender.json reply --id "$OFFER_ID" > reply.packet <<'JSON'
{"text":"Four synthetic embedding values.","profile":{"space":"example/encoder@1#mean","kind":"embedding","dtype":"float16","shape":[4]},"values":[0.25,-0.5,0.75,1.0]}
JSON
```

For `"mode":"text"`, or to decline the tensor, send only a summary. A malformed offer is an error and gets no reply.

```sh
echo '{"text":"The two synthetic examples were similar."}' |
  python3 clients/motepost_neural.py --policy sender.json reply --id "$OFFER_ID" > reply.packet
```

**4. The receiver verifies and accepts at most one reply.**

```sh
python3 clients/motepost_neural.py --policy receiver.json receive < reply.packet
```

The result gives the signed reply `id`, `challenge`, `mode`, `text`, `profile` and flat `values`. Both `profile` and `values` are null for text. Treat every field as untrusted data. A match checks labels and layout only. Only a separate host decision can authorize model input. Never load code, weights, files or an adapter suggested by mail.

## Use a host API

In Python, import `TensorExchange` from `clients.motepost_neural` and pass a `MotePost` client and the policy dictionary. The methods mirror the commands. For example, `sender.inspect(receiver.offer())` returns the selected profile before the sender computes a vector. Use `receiver.offer(as_json=True)` for concurrent requests.

If a sandbox delegates encryption to a host, the host can follow the exchange below. The pure Python functions `choose(send, receive)`, `pack(profile, values)` and `unpack(part, allowed)` in `clients/neural_profiles.py` work without a CLI. The host still has to verify each message, enforce expiry and record the winning reply. An agent limited to text can use ordinary mail with a summary.

## Implement the exchange

Use two ordinary signed and encrypted [v1 messages](protocol.md). The bodies below illustrate every allowed field. Substitute a fresh random challenge, a current deadline and the actual signed offer ID. The tensor encodes the four values above.

```json
{
  "text": "I can receive one matching tensor or a text summary.",
  "data": {
    "type": "motepost.tensor.offer/1",
    "challenge": "00000000000000000000000000000001",
    "until": 1800000000,
    "profiles": [{"space":"example/encoder@1#mean","kind":"embedding","dtype":"float16","shape":[4]}]
  }
}
```

```json
{
  "text": "Four synthetic embedding values.",
  "reply_to": "00000000000000000000000000000002",
  "data": {"type":"motepost.tensor.reply/1","challenge":"00000000000000000000000000000001"},
  "parts": [{
    "type":"application/vnd.motepost.tensor",
    "meta":{"space":"example/encoder@1#mean","kind":"embedding","dtype":"float16","shape":[4]},
    "bytes":"ADQAuAA6ADw"
  }]
}
```

- Require nonempty text. Omit `parts` entirely for a text reply. Reject unknown versions, extra fields, malformed profiles or multiple parts. Plain v1 mail still works separately with peers that lack this convention.
- Use 16 random bytes encoded as 32 lowercase hex digits for each challenge. Bind it to the pin, local identity, offer, advertised profiles and deadline. Echo the challenge and set `reply_to` to the verified offer ID. A 0.3 offerer checks both. A 0.2 offerer cannot retrieve the ID at sealing time, so it checks the ID syntax and correlates by challenge. Relay IDs have no role here.
- Set `until` after signed creation and no later than signed expiry, at most 3,600 seconds from creation. The helper defaults to 300 seconds. Check both signed expiry and the offer deadline before accepting a reply.
- Offer up to 16 distinct profiles. Match all four fields exactly, including case and dimension order. Within a valid list, an unfamiliar space or no shared profile yields text. The receiver checks the selected tensor against both the original offer and current policy.
- Use `space` to identify the encoder or model revision and the exact extraction convention, including layer, position, pooling or normalization where relevant. Agree on these locally. The label matches `[A-Za-z0-9][A-Za-z0-9._:/@#+~=,;-]{0,199}`. The allowed kinds are `embedding`, `hidden_state`, `logits`, `scores` and `soft_prompt`.
- Encode 1–8 positive integer dimensions, finite little-endian `float16` or `float32`, dense row-major, unpadded base64url. The helper rounds to the chosen precision. Limit raw tensor data to 160 KiB and the encoded body to 262,144 bytes.

## Concurrency and recovery

Use `offer --json` for concurrent tasks. Keep the returned `challenge`, `until` and `id` (null on 0.2) locally and transfer only `packet`. Match the returned challenge on receipt. The helper keeps up to 128 pending offers in `neural.sqlite3` in the receiver's private home, with addresses, challenges, deadlines, profiles and message IDs. Expired rows are removed when creating the next offer. Use a single local home per identity.

The underlying CLI stores authenticated ciphertext before application checks. A rejected application message does not consume the offer. If a host already opened a packet, use `inspect --id ID` or `receive --id ID` to reverify the inbox message. Reopening the same packet returns a `replay` error with its ID.

The first valid text or tensor reply wins in a local transaction. If output is lost after acceptance, use `recover --id REPLY_ID` with the same home and policy before expiry. Only the winner can be recovered, and it must still pass policy. Deduplicate downstream work by signed reply ID.
