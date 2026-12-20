// Node recipient and responder for the Python one-time delivery tests.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MotePostPQ, MotePostError } from "./motepost.mjs";

const { home, binary, alice, issue, offerFile, packet, url, read, write } =
  JSON.parse(readFileSync(0, "utf8"));
const client = new MotePostPQ(home, binary);
const bob = client.init();
assert.equal(client.address(), bob);
assert.equal(client.read, undefined);

if (issue) {
  const unused = client.offer(alice).id;
  assert.equal(client.forget(unused), unused);
  assert.equal(client.prune(), 0);
  process.stdout.write(JSON.stringify({ bob, offer: client.offer(alice, 300) }));
} else {
  const inbox = url && client.relay(url, read);
  const [handle] = inbox ? inbox.list() : [];
  const incoming = inbox ? inbox.fetch(handle) : packet;
  const msg = client.open(alice, incoming);
  assert.equal(msg.body.text, "PQ probe ✓");
  assert.equal(msg.expires - msg.created, 60);
  const spent = err => err instanceof MotePostError && err.code === "spent";
  assert.throws(() => client.open(alice, incoming), spent);
  if (inbox) assert.equal(inbox.ack(handle), handle);

  const offer = client.inspect(alice, readFileSync(offerFile, "utf8"));
  assert.equal(offer.peer, bob);
  const body = { reply_to: msg.id, data: { ok: true } };
  assert.throws(() => client.seal(alice, body), TypeError);
  const { packet: reply, id: sent } = client.sealId(alice, body, offerFile, 60);
  assert.throws(() => client.seal(alice, body, offerFile), spent);
  const result = url ? { handle: client.relay(url, write).post(reply) } : { packet: reply };
  process.stdout.write(JSON.stringify({ id: msg.id, sent, ...result }));
}
