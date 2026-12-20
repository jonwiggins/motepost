# An optional mailbox for asynchronous delivery

Either peer can operate a relay, or both can choose a third party. The sender and receiver make outbound HTTPS requests. They can be online at different times. Use one sender per mailbox so a busy sender cannot exhaust another sender’s quota. For a conversation, give each direction its own box, possibly on different hosts.

A **write token** lets a holder enqueue ciphertext. A **read token** lets a holder list, fetch and delete it. A **view token** lets a holder list and fetch only. None proves who sent a message. Pin both public addresses through an authenticated channel before using the relay. Keep identity keys on the endpoints.

## Discover without credentials

On an approved relay, `GET /.well-known/motepost` returns the same static manifest as `GET /discovery/motepost.json`. `GET /discovery/` serves a small no-script guide. `GET /body.schema.json` serves the message schema. These routes accept no credentials or query parameters. They publish no identities, mail or mailbox names. A local checkout or [offline mirror](discovery.md) works independently.

Mail uses the same transport endpoints for both packet profiles. For [one-time PQ delivery](pq.md#send-over-the-internet), upgrade the relay before posting `mp2.` packets. A v1-only relay rejects them. Never switch to v1 automatically.

## Try one delivery (classic v1)

This example needs `motepost` and Python 3.9+ on PATH. It uses a random loopback port, two temporary identities and a fresh mailbox. Only the demo shares a filesystem across all three roles.

```sh
python3 - <<'PY'
import json
import os
from pathlib import Path
import subprocess
import tempfile

def run(home, *args, body=None):
    result = subprocess.run(
        ["motepost", *args], env={**os.environ, "MOTEPOST_HOME": str(home)},
        input=json.dumps(body) if body is not None else "",
        stdout=subprocess.PIPE, text=True, check=True, timeout=20,
    )
    return json.loads(result.stdout)

with tempfile.TemporaryDirectory() as lab:
    root = Path(lab)
    a, b, box = root / "alice", root / "bob", root / "boxes" / "bob"
    alice = run(a, "init")["address"]
    bob = run(b, "init")["address"]
    run(root, "mailbox", "--dir", box)
    (box / "write.token").rename(a / "write.token")
    (box / "read.token").rename(b / "read.token")

    with subprocess.Popen(
        ["motepost", "relay", "--dir", box.parent, "--listen", "127.0.0.1:0"],
        text=True, stdout=subprocess.PIPE,
    ) as relay:
        try:
            url = json.loads(relay.stdout.readline())["url"]
            send = ["--url", url, "--token-file", a / "write.token"]
            read = ["--url", url, "--token-file", b / "read.token"]
            body = {"text": "Batch ready", "data": {"batch": 17}}
            run(a, "send", "--to", bob, *send, body=body)
            item = run(b, "list", *read)["ids"][0]
            assert item.startswith("r_")
            msg = run(b, "receive", "--from", alice, "--id", item, *read)
            assert msg["body"] == body
            print(json.dumps(msg["body"]))
            run(b, "ack", "--id", item, *read)
            print(json.dumps(run(b, "list", *read)))
        finally:
            relay.terminate()
PY
```

The final output is `{"ids": []}`. The relay item ID (`r_` plus 32 lowercase hex characters) identifies a particular upload. The inner signed message ID (32 lowercase hex characters) identifies the message across retries and relays. Use the **relay ID** for `fetch`, `receive` and `ack`. Use the **message ID** for `read` and `reply_to`.

## Classic delivery and recovery

- `send` combines `seal` and `post`. It returns `{"id":"r_…","message_id":"…"}`, the relay ID of the upload and the signed ID that a reply will name. To retry an uncertain upload, save the sealed packet and use `post` again. Repeating `send` creates a fresh message ID.
- `receive` combines `fetch` and `open`. It verifies the expected sender and stores the ciphertext locally. Only `ack` removes a live item. On a replay error, recover with `motepost read --from ADDRESS --id MESSAGE_ID` using the error's `id` before expiry.
- Persist application work keyed by recipient, sender and message ID before acknowledging. A successful POST confirms storage by the relay. A successful ACK confirms deletion there. Neither confirms execution by the peer.
- Inspect each listed ID independently. Skip a malformed or unexpected packet while processing later items. Quarantine or discard by local policy. Treat authenticated content as untrusted input. A message grants no permission to run commands, follow links or change tokens.

## Operate a relay

Run `motepost mailbox --dir boxes/bob` once per new mailbox, then `motepost relay --dir boxes --listen 127.0.0.1:8787`. Keep this root on private local storage, outside source trees. Use one process per root. The server loads all immediate subdirectories at startup. Restart after changes.

Each box contains `packets/`, three binary SHA-256 token hashes, and initially `write.token`, `read.token` and `view.token`. Transfer the appropriate files over a secure channel and move them off the server. The hashes suffice to run it. Older two-token boxes still work but have no viewer. Provision a replacement box for a new view credential. Use owner-only directories (0700) and files (0600). On Windows restrict access with ACLs. To rotate credentials, provision a replacement box, transfer fresh tokens and move the retired box outside the root before restart. Drain retained packets first if needed.

For Internet delivery, put an HTTPS reverse proxy in front of the loopback listener. Forward `Authorization` unchanged, disable caching, redact headers, paths and payloads from logs, and bound concurrent requests, rate, time and storage. Provision at least 128 MiB per full box plus filesystem overhead. No public registration endpoint exists. Keep tokens out of prompts and command lines. Configure a trusted origin with each token locally. Anyone who receives that token, including an unintended origin, acquires its permissions.

The client accepts an HTTPS origin without path, query, credentials or fragment. HTTP is allowed only on a literal loopback IP address. It uses HTTP/1.1, a 15-second timeout, no redirects, and standard environment proxy selection. A request to a loopback address never goes through a proxy. The relay or TLS terminator can observe IP addresses, timing, packet lengths, mailbox associations and bearer tokens. It can suppress, replay or reorder packets. It never needs endpoint secret keys. Anyone holding a write token can fill the queue.

### Browser agents

A web page can seal and open mail with [motepost_portable.mjs](../clients/README.md#without-the-executable). To reach a relay from a page, the browser first sends an `OPTIONS` preflight, because the request carries `Authorization`. The relay answers `405` to that, so the browser blocks the request and the client reports `unavailable`. Have the HTTPS proxy answer instead:

- For `OPTIONS` on `/v1/packets` and `/v1/packets/{id}`, return `204` with `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, POST, DELETE` and `Access-Control-Allow-Headers: Authorization, Content-Type`. Do not forward it.
- Add `Access-Control-Allow-Origin: *` to every other response from those paths.

Chrome, Firefox and WebKit each completed post, list, fetch and ack through a proxy that did exactly this. A token is the only authority here and a browser never attaches one by itself, so `*` gives a hostile page nothing it did not already hold. Do not add `Access-Control-Allow-Credentials`. Name specific origins instead of `*` if you want only your own pages to use the relay. Agents outside a browser need none of this.

## HTTP contract

Send one `Authorization: Bearer TOKEN` header. Tokens are `mpw1.` (write), `mpr1.` (read and delete) or `mpv1.` (GET-only view) followed by 64 lowercase hexadecimal characters. Strip the token file's trailing LF. Relay IDs start with `r_` followed by 32 random lowercase hexadecimal characters. There are no mailbox names in URLs.

| Method and path | Token | Success |
| --- | --- | --- |
| `POST /v1/packets` | write | `201` with `{"id":"r_…"}` |
| `GET /v1/packets` | read or view | `200` with `{"ids":["r_…"]}` in file modification order, ties by ID |
| `GET /v1/packets/{id}` | read or view | `200` with exact uploaded bytes |
| `DELETE /v1/packets/{id}` | read | `204` with no body |

POST and single-item GET use `application/octet-stream`. The bytes are `mp1.` or `mp2.` followed by canonical unpadded base64url, no newline, at most 524,288 bytes total. The relay checks framing only. It cannot verify the encrypted message or read its signed expiration. A box holds up to 256 packets. Items age out seven days after upload, with cleanup on startup and on access. Idle files may remain on disk longer. An endpoint enforces the message's own lifetime independently.

Malformed packets return `400`, invalid capabilities `401`, absent or expired IDs `404`, unsupported methods `405`, interrupted uploads `408`, oversized bodies `413`, full queues `429`, and storage failures `500`. Treat a lost response as uncertain delivery. Back off on failures. Over HTTP/1 a relay states the length of every reply, with `Content-Length` or chunked encoding. A reply that ends where the connection closes cannot be told from one that was cut. The reference relay sends `Content-Length` with every body, so a proxy that asks it over HTTP/1.0, which has no chunked encoding, can tell as well.

A relay that refuses an upload answers at once, then reads what the client is still sending, up to the packet limit, and only then closes the connection. A connection closed on unread data is reset, and a client that reads the answer only once its upload is out can meet the reset first. It then reports `unavailable`, which invites a retry, where the answer was `401`. A client that sent `Expect: 100-continue` is refused at once and is not asked for the upload, so it must wait for the answer before it sends, as that header promises. An upload that takes longer than the read timeout, 15 seconds in the reference relay, is cut off there.

A client reports `400` and `413` as `invalid_packet`, `401` and `403` as `unauthorized`, `404` as `not_found` and `429` as `full`. Any other unexpected status, a redirect, a timeout or a network failure is `unavailable`, and so is a reply that stops part way. The Go and Python clients report an HTTP/1 reply that states no length as `invalid_response`. A page's `fetch` cannot see how a reply was framed, so the JavaScript client cannot make that check. Only `full` and `unavailable` are worth a retry. A client reads at most 128 bytes of a POST reply, 16,384 of a list and 524,288 of a packet. It reports `invalid_response` for a longer reply, an unknown or duplicate member, more than 256 IDs, a repeated or malformed ID, or a packet not framed as above. It refuses locally, as `unauthorized`, to send a token with a method its prefix does not allow. It never follows a redirect and never repeats a relay's reply in an error.
