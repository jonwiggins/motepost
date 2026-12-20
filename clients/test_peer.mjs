// The Node peer for test_interop.py. No fixture secrets cross the process boundary.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MotePost, MotePostError, packPart, unpackPart } from "./motepost.mjs";

const { home, binary, alice, bob, packet, url, write, read } = JSON.parse(readFileSync(0, "utf8"));
const client = new MotePost(home, binary);
assert.equal(client.address(), bob);
assert.equal(client.init(), bob);

const inbox = url && client.relay(url, read);
const [handle] = inbox ? inbox.list() : [];
if (inbox) assert.match(handle, /^r_[0-9a-f]{32}$/);
const incoming = inbox ? inbox.fetch(handle) : packet;
const msg = client.open(alice, incoming);
assert.equal(msg.from, alice);
assert.equal(msg.to, bob);
assert.equal(msg.expires - msg.created, 60);
assert.equal(msg.body.text, "Probe\n世界 · scores 0.25, -0.5");
assert.deepEqual(msg.body.data, { ok: true, values: [0, null] });
const [part, vector] = msg.body.parts;
// Only interpret this locally agreed representation and exact fixed shape.
assert.equal(vector.type, "application/octet-stream");
assert.deepEqual(vector.meta, {
  codec: "example/vector-v1", model: "example-encoder", revision: "test-1",
  layer: "output", dtype: "float32-le", shape: [2],
});
const scores = unpackPart(vector);
assert.equal(scores.length, 8);
assert.deepEqual([scores.readFloatLE(0), scores.readFloatLE(4)], [0.25, -0.5]);
assert.equal(part.type, "application/octet-stream");
assert.deepEqual(part.meta, { shape: [4], dtype: "u8" });
assert.deepEqual([...unpackPart(part)], [251, 255, 0, 42]);
assert.throws(() => unpackPart({ bytes: "Zg==" }), TypeError);
assert.throws(() => client.open(alice, incoming),
  err => err instanceof MotePostError && err.code === "replay" && err.id === msg.id);
assert.deepEqual(client.read(alice, msg.id), msg);
if (inbox) assert.equal(inbox.ack(handle), handle);

const { packet: reply, id: sent } = client.sealId(alice, {
  text: "Received ✓",
  reply_to: msg.id,
  parts: [packPart(part.type, unpackPart(part).reverse(), part.meta)],
});
const result = url ? { handle: client.relay(url, write).post(reply) } : { packet: reply };
process.stdout.write(JSON.stringify({ id: msg.id, sent, ...result }));
