/**
 * Tests for motepost_portable.mjs. Run from the repository root:
 *
 *   node clients/test_portable.mjs [path-to-reference-binary]
 *   bun clients/test_portable.mjs [path-to-reference-binary]
 *
 * The first part needs only the module, the conformance corpus and published
 * test vectors. The live part exchanges mail with the reference CLI and a
 * loopback relay in temporary directories. It is skipped when the binary is
 * missing. Bun cannot use node:test outside `bun test`, so this file carries
 * its own small runner.
 */
import assert from "node:assert/strict";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as joinPath } from "node:path";
import { pathToFileURL } from "node:url";
import * as mp from "./motepost_portable.mjs";

const { Identity, MemoryLedger, MotePostError } = mp;
const here = (path) => new URL(path, import.meta.url);
const argv = globalThis.process?.argv ?? [];
const runtime = globalThis.Bun ? `bun ${globalThis.Bun.version}` : globalThis.Deno ? `deno ${globalThis.Deno.version.deno}` : `node ${globalThis.process?.version}`;

// ---------------------------------------------------------------- runner

const tally = { pass: 0, fail: 0, skip: 0 };

async function test(name, run) {
  const started = Date.now();
  try {
    await run();
    tally.pass++;
    console.log(`ok   ${name} (${Date.now() - started} ms)`);
  } catch (error) {
    tally.fail++;
    console.log(`FAIL ${name}`);
    console.log(String(error?.stack ?? error).replace(/^/gm, "     "));
  }
}

function skip(name, why) {
  tally.skip++;
  console.log(`skip ${name}: ${why}`);
}

// ---------------------------------------------------------------- helpers

const utf8 = (text) => new TextEncoder().encode(text);
const unhex = (text) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const join = (...chunks) => Uint8Array.from(chunks.flatMap((chunk) => Array.from(chunk)));
const sameHex = (got, want, message) => assert.equal(hex(got), hex(want), message);

// Only this disposable copy exposes the internals needed by test vectors.
// All public API checks use the unmodified module imported above.
async function moduleCopy(extra = "") {
  const source = readFileSync(here("./motepost_portable.mjs"), "utf8");
  const folder = mkdtempSync(joinPath(tmpdir(), "motepost-vectors-"));
  try {
    const file = joinPath(folder, "copy.mjs");
    writeFileSync(file, source + "\n" + extra);
    return await import(pathToFileURL(file).href);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

const raw = await moduleCopy(`export {
  chacha20, poly1305, aeadSeal, aeadOpen, hpkeSeal, hpkeOpen,
  subtleCrypto, importPrivate, SIGN_DOMAIN, BOX_INFO, EMPTY, concat
};`);
const _test = {
  chacha20Block: (key, counter, nonce) => raw.chacha20(key, nonce, counter, new Uint8Array(64)),
  poly1305: raw.poly1305,
  aeadSeal: raw.aeadSeal,
  aeadOpen: raw.aeadOpen,
  async hpkeSeal(...args) {
    return raw.hpkeSeal(await raw.subtleCrypto(), ...args);
  },
  async hpkeOpen(recipientSecret, ...args) {
    const subtle = await raw.subtleCrypto();
    const { key, publicKey } = await raw.importPrivate(subtle, "X25519", recipientSecret, ["deriveBits"]);
    return raw.hpkeOpen(subtle, key, publicKey, ...args);
  },
  // Build deliberately malformed envelopes with disposable test identities.
  async wrap(identity, to, signed) {
    const subtle = await raw.subtleCrypto();
    const { key } = await raw.importPrivate(subtle, "Ed25519", identity.secret().subarray(0, 32), ["sign"]);
    const signature = new Uint8Array(await subtle.sign("Ed25519", key, raw.concat(raw.SIGN_DOMAIN, signed)));
    const peer = mp.b64decode(to.slice(4)).subarray(32);
    return "mp1." + mp.b64encode(await this.hpkeSeal(peer, raw.BOX_INFO, raw.EMPTY, raw.concat(signature, signed)));
  },
  async unwrap(identity, packet) {
    const plain = await this.hpkeOpen(identity.secret().subarray(32), raw.BOX_INFO, raw.EMPTY, mp.b64decode(packet.slice(4)));
    return { signature: plain.subarray(0, 64), signed: plain.subarray(64) };
  },
};

/** The error code of a rejected operation, or "ok". Anything but a MotePostError is a test failure. */
async function outcome(run) {
  try {
    await run();
    return "ok";
  } catch (error) {
    if (error instanceof MotePostError) return error.code;
    throw error;
  }
}

/** Assert that `run` fails with this code and return the error. */
async function fails(code, run) {
  try {
    await run();
  } catch (error) {
    if (error instanceof MotePostError && error.code === code) return error;
    throw error;
  }
  assert.fail(`expected ${code}`);
}

/** Collect one line per failed case, so a report names every note. */
function cases(list, check) {
  const problems = [];
  return {
    async run() {
      for (const item of list) {
        try {
          const problem = await check(item);
          if (problem) problems.push(`"${item.note}": ${problem}`);
        } catch (error) {
          problems.push(`"${item.note}": threw ${error?.stack ?? error}`);
        }
      }
      assert.equal(problems.length, 0, `${problems.length} of ${list.length} cases failed\n${problems.join("\n")}`);
    },
  };
}

const fixture = JSON.parse(readFileSync(here("../interop/v1.json"), "utf8"));
const corpus = JSON.parse(readFileSync(here("../interop/corpus.json"), "utf8"));
const fixtureIdentity = (key) => Identity.fromSecret(join(mp.b64decode(key.ed25519_seed), mp.b64decode(key.x25519_test_scalar)));
const exercised = { addresses: 0, bodies: 0, packets: 0 };

await test("the public module keeps unchecked packet operations private", () => {
  for (const name of ["_test", "wrap", "unwrap", "hpkeSeal", "hpkeOpen"]) {
    assert.equal(name in mp || name in Identity.prototype || name in Identity, false, name);
  }
});

// ---------------------------------------------------------------- published vectors

await test("RFC 8439 2.3.2: ChaCha20 block", () => {
  const key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  sameHex(_test.chacha20Block(key, 1, unhex("000000090000004a00000000")), unhex(
    "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
    "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
  ));
});

await test("RFC 8439 2.5.2 and A.3: Poly1305", () => {
  const key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  sameHex(_test.poly1305(key, utf8("Cryptographic Forum Research Group")), unhex("a8061dc1305136c6c22b8baf0c0127a9"));
  assert.equal(hex(key), "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", "the key is not clamped in place");
  sameHex(_test.poly1305(key, new Uint8Array(0)), key.subarray(16), "an empty message leaves s");
  // Appendix A.3 vectors 1 and 5 to 11 aim at the carry and final reduction paths: [r, s, data, tag].
  const zero = "00".repeat(16);
  const edge = "e33594d7505e43b90000000000000000" + "3394d7505e4379cd0100000000000000" + zero;
  const vectors = [
    [zero, zero, "00".repeat(64), zero],
    ["02" + "00".repeat(15), zero, "ff".repeat(16), "03" + "00".repeat(15)],
    ["02" + "00".repeat(15), "ff".repeat(16), "02" + "00".repeat(15), "03" + "00".repeat(15)],
    ["01" + "00".repeat(15), zero, "ff".repeat(16) + "f0" + "ff".repeat(15) + "11" + "00".repeat(15), "05" + "00".repeat(15)],
    ["01" + "00".repeat(15), zero, "ff".repeat(16) + "fb" + "fe".repeat(15) + "01".repeat(16), zero],
    ["02" + "00".repeat(15), zero, "fd" + "ff".repeat(15), "fa" + "ff".repeat(15)],
    ["0100000000000000" + "0400000000000000", zero, edge + "01" + "00".repeat(15), "1400000000000000" + "5500000000000000"],
    ["0100000000000000" + "0400000000000000", zero, edge, "13" + "00".repeat(15)],
  ];
  for (const [r, s, data, tag] of vectors) sameHex(_test.poly1305(unhex(r + s), unhex(data)), unhex(tag), `r=${r}`);
});

await test("RFC 8439 2.8.2: AEAD_CHACHA20_POLY1305", () => {
  const plaintext = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = unhex("070000004041424344454647");
  const aad = unhex("50515253c0c1c2c3c4c5c6c7");
  const sealed = _test.aeadSeal(key, nonce, aad, plaintext);
  sameHex(sealed, unhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
    "3ff4def08e4b7a9de576d26586cec64b6116" + "1ae10b594f09e26a7e902ecbd0600691",
  ));
  sameHex(_test.aeadOpen(key, nonce, aad, sealed), plaintext);
  for (const at of [0, 50, sealed.length - 16, sealed.length - 1]) {
    const changed = sealed.slice();
    changed[at] ^= 1;
    assert.equal(_test.aeadOpen(key, nonce, aad, changed), null, `changed byte ${at}`);
  }
  assert.equal(_test.aeadOpen(key, nonce, new Uint8Array(0), sealed), null, "the AAD is authenticated");
  assert.equal(_test.aeadOpen(key, nonce, aad, sealed.subarray(0, 15)), null, "shorter than a tag");
  // Every length across block boundaries opens again.
  for (let size = 0; size <= 130; size++) {
    const data = Uint8Array.from({ length: size }, (_, i) => (i * 7) & 255);
    sameHex(_test.aeadOpen(key, nonce, aad, _test.aeadSeal(key, nonce, aad, data)), data, `length ${size}`);
  }
});

await test("RFC 9180 A.2.1: HPKE base mode, first encryption", async () => {
  const info = unhex("4f6465206f6e2061204772656369616e2055726e");
  const ephemeral = unhex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
  const recipientPublic = unhex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
  const recipientSecret = unhex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
  const plaintext = unhex("4265617574792069732074727574682c20747275746820626561757479");
  const aad = unhex("436f756e742d30");
  const sealed = await _test.hpkeSeal(recipientPublic, info, aad, plaintext, ephemeral);
  sameHex(sealed, unhex(
    "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a" +
    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
  ));
  sameHex(await _test.hpkeOpen(recipientSecret, info, aad, sealed), plaintext);
  assert.equal(await _test.hpkeOpen(recipientSecret, utf8("other info"), aad, sealed), null, "info is bound");
  // Without a fixed key each seal uses a fresh encapsulation.
  const fresh = await _test.hpkeSeal(recipientPublic, info, aad, plaintext);
  assert.notEqual(hex(fresh), hex(sealed));
  sameHex(await _test.hpkeOpen(recipientSecret, info, aad, fresh), plaintext);
  // RFC 9180 7.1.4: a low-order public key gives the all-zero secret and must fail.
  await assert.rejects(_test.hpkeSeal(Uint8Array.of(1, ...new Uint8Array(31)), info, aad, plaintext));
});

await test("base64url is strict", () => {
  for (let size = 0; size < 70; size++) {
    const bytes = Uint8Array.from({ length: size }, (_, i) => (i * 37 + size) & 255);
    const text = mp.b64encode(bytes);
    assert.match(text, /^[A-Za-z0-9_-]*$/);
    assert.equal(text.length, Math.ceil((size * 4) / 3));
    sameHex(mp.b64decode(text), bytes);
  }
  assert.equal(mp.b64encode(Uint8Array.of(0xfb, 0xff)), "-_8");
  for (const bad of ["Y", "YR", "YQ=", "YQ==", "+/8", "Y Q", "YQ\n", " YQ", "YWJj\r", "YWJjZ", "YWJ*", "é", "YWJ\u00e9"]) {
    assert.throws(() => mp.b64decode(bad), TypeError, JSON.stringify(bad));
  }
  assert.throws(() => mp.b64decode(null), TypeError);
  assert.throws(() => mp.b64encode("text"), TypeError);
});

// ---------------------------------------------------------------- frozen packet

await test("interop/v1.json: frozen packet, signature and signed JSON", async () => {
  const sender = await fixtureIdentity(fixture.sender);
  const recipient = await fixtureIdentity(fixture.recipient);
  assert.equal(sender.address, fixture.sender.address);
  assert.equal(recipient.address, fixture.recipient.address);
  sameHex(sender.secret(), Uint8Array.from({ length: 64 }, (_, i) => i));
  sameHex(recipient.secret(), Uint8Array.from({ length: 64 }, (_, i) => 64 + i));

  const message = await recipient.verify(sender.address, fixture.packet, { now: 1700000001 });
  assert.deepStrictEqual(message, JSON.parse(fixture.signed_json));
  assert.equal(await outcome(() => recipient.verify(sender.address, fixture.packet)), "expired", "expired in real time");

  const { signature, signed } = await _test.unwrap(recipient, fixture.packet);
  sameHex(signature, mp.b64decode(fixture.signature), "signature bytes");
  sameHex(signed, utf8(fixture.signed_json), "signed JSON bytes");

  // A new seal of the same bytes has other ciphertext and the same decrypted result.
  // Ed25519 is deterministic in Node, Bun and Deno. A runtime with hedged signatures would differ here.
  const again = await _test.wrap(sender, recipient.address, utf8(fixture.signed_json));
  assert.notEqual(again, fixture.packet);
  const reopened = await _test.unwrap(recipient, again);
  sameHex(reopened.signature, signature);
  sameHex(reopened.signed, signed);
  assert.deepStrictEqual(await recipient.verify(sender.address, again, { now: 1700000001 }), message);
});

// ---------------------------------------------------------------- conformance corpus

const sender = await fixtureIdentity(corpus.sender);
const recipient = await fixtureIdentity(corpus.recipient);

await test(`corpus: ${corpus.addresses.length} addresses`, async () => {
  assert.equal(sender.address, corpus.sender.address);
  assert.equal(recipient.address, corpus.recipient.address);
  await cases(corpus.addresses, (c) => {
    exercised.addresses++;
    const got = mp.validAddress(c.address);
    return got === c.valid ? null : `validAddress is ${got}, want ${c.valid}`;
  }).run();
});

/** The exact bytes of a body case, and their text when a JSON string can hold them. */
function bodyInput(c) {
  if (c.gen) {
    const text = c.gen.prefix + c.gen.fill.repeat(c.gen.count) + c.gen.suffix;
    return { bytes: utf8(text), text };
  }
  if (c.body_b64 !== undefined) return { bytes: mp.b64decode(c.body_b64), text: null };
  // The empty input case has no body member at all.
  const text = c.body ?? "";
  return { bytes: utf8(text), text };
}

await test(`corpus: ${corpus.bodies.length} bodies`, async () => {
  await cases(corpus.bodies, async (c) => {
    exercised.bodies++;
    const { bytes, text } = bodyInput(c);
    const got = mp.validBody(bytes);
    if (got !== c.valid) return `validBody(bytes) is ${got}, want ${c.valid}`;
    if (text !== null && mp.validBody(text) !== c.valid) return `validBody(string) is ${!c.valid}, want ${c.valid}`;
    // seal must agree, and a valid body must come back as the same JSON value.
    let packet;
    const sealed = await outcome(async () => (packet = await sender.seal(recipient.address, bytes, { ttl: 60, now: corpus.clock })));
    if (c.valid ? sealed !== "ok" : sealed !== "invalid_body" && sealed !== "too_large") return `seal gave ${sealed}`;
    if (!c.valid) return null;
    const message = await recipient.verify(sender.address, packet, { now: corpus.clock + 1 });
    assert.deepStrictEqual(message.body, JSON.parse(new TextDecoder().decode(bytes)));
    return null;
  }).run();
});

await test(`corpus: ${corpus.packets.length} packets`, async () => {
  await cases(corpus.packets, async (c) => {
    exercised.packets++;
    let message;
    // A case may pin another well-formed address than the fixture sender's.
    const pin = c.pin ?? sender.address;
    assert.equal(mp.validAddress(pin), true);
    const got = await outcome(async () => (message = await recipient.verify(pin, c.packet, { now: c.now })));
    if (got !== c.result) return `verify gave ${got}, want ${c.result}`;
    // open agrees with verify, and refuses the same packet on the same ledger.
    const ledger = new MemoryLedger();
    const opened = await outcome(() => recipient.open(pin, c.packet, { ledger, now: c.now }));
    if (opened !== c.result) return `open gave ${opened}, want ${c.result}`;
    if (c.result !== "ok") {
      assert.equal(ledger.size, 0, "a rejected packet reserves nothing");
      return null;
    }
    assert.deepStrictEqual(message, JSON.parse(c.signed_json));
    const replay = await fails("replay", () => recipient.open(sender.address, c.packet, { ledger, now: c.now }));
    assert.equal(replay.id, message.id);
    return null;
  }).run();
});

await test("README: the JavaScript example runs as written", async () => {
  const section = readFileSync(here("./README.md"), "utf8").split("## Without the executable")[1].split("\n## ")[0];
  const blocks = section.split("```js\n").slice(1).map((block) => block.split("```")[0]);
  assert.equal(blocks.length, 1);
  const body = blocks[0].replace('import * as mp from "./motepost_portable.mjs";', "");
  assert.notEqual(body, blocks[0]);
  // console.assert only logs. Count the checks and collect the failures.
  const checks = [];
  const shim = { assert: (held) => checks.push(Boolean(held)) };
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction("mp", "console", body)(mp, shim);
  assert.deepEqual(checks, [true, true], "one check after open, one inside the replay handler");
});

// ---------------------------------------------------------------- API behaviour

const alice = await Identity.generate();
const bob = await Identity.generate();

await test("identity: generate, secret and fromSecret", async () => {
  assert.equal(mp.validAddress(alice.address), true);
  assert.equal(alice.address.length, 90);
  assert.notEqual(alice.address, bob.address);
  const secret = alice.secret();
  assert.equal(secret.length, 64);
  secret.fill(0);
  assert.equal(alice.secret().some((b) => b !== 0), true, "secret() returns a copy");
  assert.equal((await Identity.fromSecret(alice.secret())).address, alice.address);
  assert.equal((await Identity.fromSecret(mp.b64encode(alice.secret()))).address, alice.address);
  const zeroSeed = alice.secret();
  zeroSeed.fill(0, 0, 32);
  const zeroBox = alice.secret();
  zeroBox.fill(0, 32);
  for (const bad of [new Uint8Array(63), new Uint8Array(65), new Uint8Array(64), zeroSeed, zeroBox, "", "AAAA", mp.b64encode(alice.secret()) + "=", null, 5, {}]) {
    await fails("invalid_key", () => Identity.fromSecret(bad));
  }
  assert.throws(() => new Identity(), TypeError);
  assert.equal(JSON.stringify(alice), "{}", "an identity serializes no key material");
});

await test("seal and open between two JS identities", async () => {
  const body = { text: "hello, κόσμε 🔭", data: { ok: true, list: [1, 2.5, null, "x"] } };
  // A member that is really named __proto__, as JSON.parse would create it.
  Object.defineProperty(body.data, "__proto__", { value: { own: true }, enumerable: true, writable: true, configurable: true });
  const now = 1800000000;
  const packet = await alice.seal(bob.address, body, { now });
  assert.match(packet, /^mp1\.[A-Za-z0-9_-]+$/);
  const message = await bob.verify(alice.address, packet, { now });
  assert.deepStrictEqual(Object.keys(message), ["v", "id", "from", "to", "created", "expires", "body"]);
  assert.equal(message.v, 1);
  assert.equal(mp.validId(message.id), true);
  assert.equal(message.from, alice.address);
  assert.equal(message.to, bob.address);
  assert.equal(message.created, now);
  assert.equal(message.expires, now + mp.DEFAULT_TTL);
  assert.deepStrictEqual(message.body, JSON.parse(JSON.stringify(body)));
  assert.equal(Object.prototype.hasOwnProperty.call(message.body.data, "__proto__"), true, "__proto__ is an ordinary member");
  assert.equal({}.own, undefined, "and never reaches Object.prototype");

  // The signed JSON is padded with spaces to a multiple of 256 bytes, and a fresh seal has a fresh ID.
  const { signed } = await _test.unwrap(bob, packet);
  assert.equal(signed.length % 256, 0);
  const text = new TextDecoder().decode(signed);
  assert.equal(text.trimEnd().endsWith("}"), true);
  assert.match(text.slice(text.trimEnd().length), /^ *$/);
  assert.notEqual((await bob.verify(alice.address, await alice.seal(bob.address, body, { now }), { now })).id, message.id);

  // Only the recipient can open a packet, so sealId is how a sender learns the ID that a reply will name.
  const question = await alice.sealId(bob.address, { text: "question" }, { now, ttl: 60 });
  assert.deepStrictEqual(Object.keys(question), ["packet", "id"]);
  assert.equal(mp.validId(question.id), true);
  const asked = await bob.verify(alice.address, question.packet, { now });
  assert.deepStrictEqual([asked.id, asked.expires - asked.created], [question.id, 60]);
  const answer = await bob.seal(alice.address, { text: "answer", reply_to: question.id }, { now });
  assert.equal((await alice.verify(bob.address, answer, { now })).body.reply_to, question.id);
  await fails("invalid_packet", () => alice.verify(bob.address, question.packet, { now }));
  await fails("invalid_address", () => alice.sealId("nobody", { text: "x" }));
  await fails("invalid_body", () => alice.sealId(bob.address, {}));
  await fails("invalid_ttl", () => alice.sealId(bob.address, { text: "x" }, { ttl: 0 }));

  // Exact JSON is signed as written, without the whitespace around it.
  const exact = ' \n{"data": 1.50, "text":"\\u00e9"}\n';
  const sealedExact = await _test.unwrap(bob, await alice.seal(bob.address, exact, { now }));
  assert.equal(new TextDecoder().decode(sealedExact.signed).includes('"body":{"data": 1.50, "text":"\\u00e9"}}'), true);
  assert.deepStrictEqual((await bob.verify(alice.address, await alice.seal(bob.address, utf8(exact), { now }), { now })).body, { data: 1.5, text: "é" });
});

await test("seal refuses bad input with the CLI's codes", async () => {
  const ok = { text: "x" };
  for (const to of ["", "mp1_", bob.address.slice(0, 89), bob.address + "A", "mp2_" + bob.address.slice(4), null, 5]) {
    await fails("invalid_address", () => alice.seal(to, ok));
  }
  for (const ttl of [0, -1, 1.5, mp.MAX_TTL + 1, NaN, "60", null]) await fails("invalid_ttl", () => alice.seal(bob.address, ok, { ttl }));
  assert.equal(await outcome(() => alice.seal(bob.address, ok, { ttl: 1 })), "ok");
  assert.equal(await outcome(() => alice.seal(bob.address, ok, { ttl: mp.MAX_TTL })), "ok");
  const cyclic = {};
  cyclic.data = cyclic;
  for (const body of [
    undefined, null, 5, "hello", [], {}, { text: " " }, { text: "x", extra: 1 }, { data: NaN }, { data: [Infinity] }, { data: 10n },
    { data: 2 ** 53 }, { text: "\ud800" }, "{\"text\":\"\ud800\"}", { data: undefined }, cyclic, () => {}, utf8("\ufeff{\"text\":\"x\"}"),
  ]) await fails("invalid_body", () => alice.seal(bob.address, body));
  await fails("too_large", () => alice.seal(bob.address, { text: "x".repeat(mp.MAX_BODY) }));
  await fails("too_large", () => alice.seal(bob.address, `{"text":"${"é".repeat(mp.MAX_BODY / 2)}"}`));
  await fails("too_large", () => alice.seal(bob.address, new Uint8Array(mp.MAX_BODY + 1)));
  await assert.rejects(alice.seal(bob.address, ok, { now: "soon" }), TypeError);
  await assert.rejects(alice.seal(bob.address, ok, { now: 0 }), TypeError);
  // A recipient key that is a low-order point is no address.
  const raw = mp.b64decode(bob.address.slice(4));
  raw.fill(0, 32);
  raw[32] = 1;
  const lowOrder = "mp1_" + mp.b64encode(raw);
  assert.equal(mp.validAddress(lowOrder), false);
  await fails("invalid_address", () => alice.seal(lowOrder, ok));
  // Nor is a signing key anyone can forge for: the neutral point, with either sign bit.
  for (const top of [0, 0x80]) {
    const forgeable = mp.b64decode(bob.address.slice(4));
    forgeable.fill(0, 0, 32);
    forgeable[0] = 1;
    forgeable[31] = top;
    assert.equal(mp.validAddress("mp1_" + mp.b64encode(forgeable)), false);
    await fails("invalid_address", () => alice.verify("mp1_" + mp.b64encode(forgeable), "mp1.AAAA"));
  }
  // The top bit of a signing key is the sign of x, so either value is an address.
  const mirrored = mp.b64decode(bob.address.slice(4));
  mirrored[31] ^= 0x80;
  assert.equal(mp.validAddress("mp1_" + mp.b64encode(mirrored)), true);
});

await test("verify pins the sender and the recipient", async () => {
  const carol = await Identity.generate();
  const now = 1800000000;
  const packet = await alice.seal(bob.address, { text: "for bob" }, { now, ttl: 100 });
  assert.equal(await outcome(() => bob.verify(alice.address, packet, { now })), "ok");
  assert.equal(await outcome(() => bob.verify(carol.address, packet, { now })), "invalid_packet", "another pinned sender");
  assert.equal(await outcome(() => carol.verify(alice.address, packet, { now })), "invalid_packet", "another recipient");
  assert.equal(await outcome(() => alice.verify(alice.address, packet, { now })), "invalid_packet", "the sender cannot open its own packet");
  assert.equal(await outcome(() => bob.verify("mp1_nope", packet, { now })), "invalid_address");
  for (const bad of [null, 5, "", "mp1.", packet + "\n", " " + packet, packet.slice(0, -1), "mp2." + packet.slice(4), "mp1." + "A".repeat(mp.MAX_PACKET)]) {
    assert.equal(await outcome(() => bob.verify(alice.address, bad, { now })), "invalid_packet");
  }
  // Times: created may lead the clock by 120 seconds, and expiry is exclusive.
  assert.equal(await outcome(() => bob.verify(alice.address, packet, { now: now - 120 })), "ok");
  assert.equal(await outcome(() => bob.verify(alice.address, packet, { now: now - 121 })), "future");
  assert.equal(await outcome(() => bob.verify(alice.address, packet, { now: now + 99.9 })), "ok");
  assert.equal(await outcome(() => bob.verify(alice.address, packet, { now: now + 100 })), "expired");
  await assert.rejects(bob.verify(alice.address, packet, { now: "1800000000" }), TypeError);
  await assert.rejects(bob.verify(alice.address, packet, { now: NaN }), TypeError);

  // A valid signature by someone else, or over other bytes, is not enough.
  const signed = (from, to) => utf8(`{"v":1,"id":"${"ab".repeat(16)}","from":"${from}","to":"${to}","created":${now},"expires":${now + 60},"body":{"text":"x"}}`);
  assert.equal(await outcome(async () => bob.verify(alice.address, await _test.wrap(alice, bob.address, signed(alice.address, bob.address)), { now })), "ok");
  assert.equal(await outcome(async () => bob.verify(alice.address, await _test.wrap(carol, bob.address, signed(alice.address, bob.address)), { now })), "invalid_packet");
  assert.equal(await outcome(async () => bob.verify(alice.address, await _test.wrap(alice, bob.address, signed(carol.address, bob.address)), { now })), "invalid_packet");
  assert.equal(await outcome(async () => bob.verify(alice.address, await _test.wrap(alice, bob.address, signed(alice.address, carol.address)), { now })), "invalid_packet");
});

await test("the body limit inside a packet counts the value as written", async () => {
  // Inside a message the body is measured as written: whitespace within the value counts and
  // whitespace around it does not. The live tests confirm that the reference draws the same line.
  const now = 1800000000;
  const wrap = (body) => _test.wrap(alice, bob.address, utf8(
    `{"v":1,"id":"${"cd".repeat(16)}","from":"${alice.address}","to":"${bob.address}","created":${now},"expires":${now + 60},"body":${body}}`,
  ));
  const sized = (size, open = '{"text":"') => open + "x".repeat(size - open.length - 2) + '"}';
  assert.equal(utf8(sized(mp.MAX_BODY)).length, mp.MAX_BODY);
  assert.equal(await outcome(async () => bob.verify(alice.address, await wrap(sized(mp.MAX_BODY)), { now })), "ok");
  assert.equal(await outcome(async () => bob.verify(alice.address, await wrap(`  ${sized(mp.MAX_BODY)}\n `), { now })), "ok");
  assert.equal(await outcome(async () => bob.verify(alice.address, await wrap(sized(mp.MAX_BODY + 1)), { now })), "invalid_packet");
  assert.equal(await outcome(async () => bob.verify(alice.address, await wrap(sized(mp.MAX_BODY + 1, '{ "text":"')), { now })), "invalid_packet");
  // The largest packet: 393,101 signed bytes make exactly 524,288 characters. Trailing spaces are legal.
  const padded = (size) => {
    const signed = new Uint8Array(size).fill(32);
    signed.set(utf8(`{"v":1,"id":"${"ef".repeat(16)}","from":"${alice.address}","to":"${bob.address}","created":${now},"expires":${now + 60},"body":${sized(mp.MAX_BODY)}}`));
    return _test.wrap(alice, bob.address, signed);
  };
  const largest = await padded(393101);
  assert.equal(largest.length, mp.MAX_PACKET);
  assert.equal((await bob.verify(alice.address, largest, { now })).body.text.length, mp.MAX_BODY - 11);
  const tooLong = await padded(393102);
  assert.equal(tooLong.length, mp.MAX_PACKET + 2);
  assert.equal(await outcome(() => bob.verify(alice.address, tooLong, { now })), "invalid_packet");
});

await test("open reserves each message once", async () => {
  const now = 1800000000;
  const packet = await alice.seal(bob.address, { text: "once" }, { now, ttl: 50 });
  const seen = [];
  const ledger = {
    held: new Set(),
    async reserve(key, expires, at) {
      seen.push([key, expires, at]);
      if (this.held.has(key)) return false;
      this.held.add(key);
      return true;
    },
  };
  const message = await bob.open(alice.address, packet, { ledger, now });
  assert.deepStrictEqual(seen, [[`${bob.address}\n${alice.address}\n${message.id}`, now + 50, now]]);
  const replay = await fails("replay", () => bob.open(alice.address, packet, { ledger, now }));
  assert.equal(replay.id, message.id);
  assert.equal(replay instanceof Error && replay.name === "MotePostError", true);
  // The same message in other ciphertext is still a replay.
  const { signed } = await _test.unwrap(bob, packet);
  const resealed = await _test.wrap(alice, bob.address, signed);
  assert.notEqual(resealed, packet);
  assert.equal((await fails("replay", () => bob.open(alice.address, resealed, { ledger, now }))).id, message.id);
  // A rejected packet never reaches the ledger, and anything but true refuses delivery.
  await fails("expired", () => bob.open(alice.address, packet, { ledger, now: now + 50 }));
  assert.equal(seen.length, 3);
  await fails("replay", () => bob.open(alice.address, packet, { ledger: { reserve: () => 1 }, now }));
  await assert.rejects(bob.open(alice.address, packet, { ledger: {}, now }), TypeError);
  await assert.rejects(bob.open(alice.address, packet, { ledger: null, now }), TypeError);
  // Without a ledger the identity keeps its own for the life of the process.
  const other = await alice.seal(bob.address, { text: "default ledger" }, { now });
  const first = await bob.open(alice.address, other, { now });
  assert.equal((await fails("replay", () => bob.open(alice.address, other, { now }))).id, first.id);
  assert.equal(await outcome(() => bob.verify(alice.address, other, { now })), "ok", "verify stays stateless");
});

await test("MemoryLedger holds a key until it expires", () => {
  const ledger = new MemoryLedger();
  assert.equal(ledger.reserve("a", 100, 10), true);
  assert.equal(ledger.reserve("a", 100, 10), false);
  assert.equal(ledger.reserve("a", 500, 99), false);
  assert.equal(ledger.reserve("b", 100, 10), true);
  assert.equal(ledger.size, 2);
  // Expired keys are dropped as the ledger grows, live ones never.
  for (let i = 0; i < 200; i++) assert.equal(ledger.reserve(`short ${i}`, 50, 10), true);
  assert.equal(ledger.reserve("live", 1000, 10), true);
  for (let i = 0; i < 500; i++) assert.equal(ledger.reserve(`later ${i}`, 1000, 200), true);
  assert.equal(ledger.size < 600, true, `expired keys were dropped, ${ledger.size} held`);
  assert.equal(ledger.reserve("live", 1000, 200), false);
  assert.equal(ledger.reserve("a", 100, 200), false, "expired under two minutes ago, so still held");
  // A key outlives its message by two minutes. One open reads the clock at
  // 999 and verifies a message that expires at 1000. Another caller sweeps
  // with a later clock first. The first open must still find its key held.
  for (const [clock, held] of [[1000, true], [1119, true], [1120, false], [5000, false]]) {
    const racing = new MemoryLedger();
    assert.equal(racing.reserve("message", 1000, 990), true);
    for (let i = 0; i < 600; i++) racing.reserve(`other ${i}`, 1e12, clock);
    assert.equal(racing.reserve("message", 1000, 999), !held, `swept at ${clock}`);
  }
  assert.throws(() => ledger.reserve(5, 100), TypeError);
  assert.throws(() => ledger.reserve("x"), TypeError);
  assert.equal(new MemoryLedger().reserve("now", 4102444800), true, "the clock defaults to the system time");
});

await test("validId, validAddress and validBody take any input", () => {
  assert.equal(mp.validId("000102030405060708090a0b0c0d0e0f"), true);
  for (const bad of ["000102030405060708090A0B0C0D0E0F", "000102030405060708090a0b0c0d0e0", "000102030405060708090a0b0c0d0e0f\n", "r_000102030405060708090a0b0c0d0e0f", ["000102030405060708090a0b0c0d0e0f"], null, 5]) {
    assert.equal(mp.validId(bad), false, String(bad));
  }
  for (const bad of [null, undefined, 5, {}, [alice.address], alice.address + "\n"]) assert.equal(mp.validAddress(bad), false);
  assert.equal(mp.validBody('{"text":"x"}'), true);
  assert.equal(mp.validBody(utf8('{"text":"x"}')), true);
  assert.equal(mp.validBody({ text: "x" }), true, "other values are judged as seal would serialize them");
  for (const bad of [undefined, null, "", "x", { text: "" }, { data: NaN }, new Uint8Array(0), 5]) assert.equal(mp.validBody(bad), false);
  assert.equal(mp.validBody(`{"data":{"a":1,"\\u0061":2}}`), false);
  assert.deepStrictEqual([mp.MAX_BODY, mp.MAX_PACKET, mp.MAX_TTL, mp.DEFAULT_TTL], [262144, 524288, 604800, 86400]);
  assert.equal(mp.TENSOR_TYPE, "application/vnd.motepost.tensor");
});

await test("parts: text, bytes and tensors", () => {
  const code = mp.textPart("text/x-python", "def f(x):\n    return x + 1\n", { name: "f.py" });
  assert.deepStrictEqual(code, { type: "text/x-python", text: "def f(x):\n    return x + 1\n", meta: { name: "f.py" } });
  sameHex(mp.partBytes(code), utf8(code.text));
  const raw = mp.bytesPart("application/octet-stream", Uint8Array.of(251, 255, 0, 42));
  assert.deepStrictEqual(raw, { type: "application/octet-stream", bytes: "-_8AKg" });
  sameHex(mp.partBytes(raw), Uint8Array.of(251, 255, 0, 42));
  assert.equal(mp.validBody({ text: "summary", parts: [code, raw] }), true);
  for (const build of [
    () => mp.textPart("Text/Plain", "x"), () => mp.textPart("text/plain; charset=utf-8", "x"), () => mp.textPart("text/plain", ""),
    () => mp.textPart("text/plain", 5), () => mp.textPart("text/plain", "x", []), () => mp.textPart("text/plain", "x", null),
    () => mp.bytesPart("a/b", new Uint8Array(0)), () => mp.bytesPart("a/b", "YQ"), () => mp.bytesPart("a/b", [1, 2]),
    () => mp.partBytes({ type: "a/b", bytes: "YQ==" }), () => mp.partBytes({ type: "a/b", bytes: "YR" }), () => mp.partBytes({ type: "a/b" }),
    () => mp.partBytes({ type: "a/b", text: "x", bytes: "YQ" }), () => mp.partBytes({ type: "a/b", text: "x", name: "f" }), () => mp.partBytes(null),
    () => mp.textPart(mp.TENSOR_TYPE, "[1,2]", { dtype: "uint8", shape: [2] }),
  ]) assert.throws(build, (error) => error instanceof MotePostError && error.code === "invalid_body", String(build));

  // The example of docs/protocol.md: two float32 values.
  const scores = mp.tensorPart("float32", [2], new Float32Array([0.25, -0.5]), "example/encoder-v1#embedding");
  assert.deepStrictEqual(scores, {
    type: mp.TENSOR_TYPE, bytes: "AACAPgAAAL8", meta: { dtype: "float32", shape: [2], space: "example/encoder-v1#embedding" },
  });
  const read = mp.readTensor(scores);
  assert.deepStrictEqual({ ...read, data: hex(read.data) }, { dtype: "float32", shape: [2], space: "example/encoder-v1#embedding", data: "0000803e000000bf" });
  assert.deepStrictEqual(mp.tensorPart("float32", [2], unhex("0000803e000000bf"), "example/encoder-v1#embedding"), scores, "little-endian bytes are taken as they are");
  // Extra meta is kept. Its dtype, shape and space never win.
  const extra = mp.tensorPart("uint8", [1, 2], Uint8Array.of(1, 2), undefined, { kind: "token_ids", dtype: "float64", shape: [9], space: "x" });
  assert.deepStrictEqual(extra.meta, { dtype: "uint8", shape: [1, 2], kind: "token_ids" });
  assert.equal(mp.readTensor(extra).space, undefined);
  // Every element type from a typed array of matching width.
  const wide = [
    ["int8", new Int8Array([-128, 127]), "807f"], ["uint8", new Uint8Array([1, 255]), "01ff"], ["bool", new Uint8Array([0, 1]), "0001"],
    ["int16", new Int16Array([-2, 1]), "feff0100"], ["uint16", new Uint16Array([65535, 1]), "ffff0100"],
    ["float16", new Uint16Array([0x3c00, 0x7bff]), "003cff7b"], ["bfloat16", new Uint16Array([0x3f80, 0x7f7f]), "803f7f7f"],
    ["int32", new Int32Array([-2, 1]), "feffffff01000000"], ["uint32", new Uint32Array([1, 4294967295]), "01000000ffffffff"],
    ["float32", new Float32Array([1, -0]), "0000803f00000080"],
    ["int64", new BigInt64Array([-2n, 1n]), "feffffffffffffff0100000000000000"], ["uint64", new BigUint64Array([1n, 2n ** 64n - 1n]), "0100000000000000ffffffffffffffff"],
    ["float64", new Float64Array([1, 5e-324]), "000000000000f03f0100000000000000"],
  ];
  for (const [dtype, data, bytes] of wide) {
    const part = mp.tensorPart(dtype, [2], data);
    assert.equal(hex(mp.readTensor(part).data), bytes, dtype);
    assert.equal(mp.validBody({ text: "t", parts: [part] }), true, dtype);
  }
  assert.deepStrictEqual(mp.readTensor(mp.tensorPart("float32", undefined, new Float32Array([1]))).shape, [], "no shape is one element");
  const offset = new Float32Array(new ArrayBuffer(16), 4, 2);
  offset.set([0.25, -0.5]);
  assert.equal(mp.tensorPart("float32", [2], offset).bytes, "AACAPgAAAL8", "a view into a larger buffer");
  for (const build of [
    () => mp.tensorPart("float32", [2], new Float32Array([1, NaN])), () => mp.tensorPart("float32", [1], new Float32Array([Infinity])),
    () => mp.tensorPart("float64", [1], new Float64Array([-Infinity])), () => mp.tensorPart("float16", [1], new Uint16Array([0x7c00])),
    () => mp.tensorPart("bfloat16", [1], new Uint16Array([0x7f80])), () => mp.tensorPart("bool", [1], Uint8Array.of(2)),
    () => mp.tensorPart("float32", [3], new Float32Array(2)), () => mp.tensorPart("float32", [2], new Float64Array(2)),
    () => mp.tensorPart("float32", [2], [0.25, -0.5]), () => mp.tensorPart("f32", [1], new Float32Array(1)),
    () => mp.tensorPart("uint8", [0], new Uint8Array(0)), () => mp.tensorPart("uint8", [1.5], Uint8Array.of(1)),
    () => mp.tensorPart("uint8", [1, 1, 1, 1, 1, 1, 1, 1, 1], Uint8Array.of(1)), () => mp.tensorPart("uint8", "1", Uint8Array.of(1)),
    () => mp.tensorPart("uint8", [1], Uint8Array.of(1), "#x"), () => mp.tensorPart("uint8", [1], Uint8Array.of(1), "a b"),
    () => mp.tensorPart("uint8", [1], Uint8Array.of(1), undefined, []), () => mp.tensorPart("constructor", [1], Uint8Array.of(1)),
    () => mp.readTensor(raw), () => mp.readTensor(code), () => mp.readTensor(null), () => mp.readTensor({ ...scores, meta: undefined }),
    () => mp.readTensor({ ...scores, bytes: "AACAPgAAwH8" }), () => mp.readTensor({ ...scores, meta: { dtype: "float32", shape: null } }),
    () => mp.readTensor({ ...scores, meta: { dtype: "float32", shape: [2], space: null } }), () => mp.readTensor({ ...scores, extra: 1 }),
  ]) assert.throws(build, (error) => error instanceof MotePostError && error.code === "invalid_body", String(build));
});

// ---------------------------------------------------------------- relay client against a fake fetch

const WRITE = "mpw1." + "0a".repeat(32);
const READ = "mpr1." + "0b".repeat(32);
const VIEW = "mpv1." + "0c".repeat(32);
const RELAY_ID = "r_" + "0123456789abcdef".repeat(2);
const never = () => assert.fail("no request expected");

await test("relay: origin, token and role checks need no network", async () => {
  for (const origin of ["https://relay.example", "https://relay.example/", "https://relay.example:8443", "http://127.0.0.1:8787", "http://127.9.8.7:1/", "http://[::1]:8787", "https://[2001:db8::1]"]) {
    mp.relay(origin, WRITE, { fetch: never });
  }
  for (const origin of [
    "", "relay.example", "http://relay.example", "http://localhost:8787", "http://192.168.1.2:8787", "http://[::ffff:127.0.0.1]:8787", "http://2130706433",
    "http://127.1", "http://0x7f.0.0.1", "https://relay.example/v1", "https://relay.example/?a=1", "https://relay.example?a=1", "https://relay.example#x",
    "https://user@relay.example", "https://user:pw@relay.example", "https://relay.example:0", "https://relay.example:99999", "https://relay.example:",
    "https://relay.example ", " https://relay.example", "https://relay.example\n", "https://relay%2eexample", "HTTPS://relay.example", "ftp://relay.example",
    "https:relay.example", "https://", "http://127.0.0.1:8787/x", null, 5, new URL("https://relay.example"),
  ]) {
    assert.throws(() => mp.relay(origin, WRITE, { fetch: never }), (error) => error instanceof MotePostError && error.code === "relay_config", String(origin));
  }
  mp.relay("https://relay.example", WRITE + "\n", { fetch: never });
  for (const token of ["", "mpw1.", WRITE.slice(0, -1), WRITE + "0", WRITE.toUpperCase(), "mpx1." + "0a".repeat(32), WRITE + "\r\n", WRITE + "\n\n", " " + WRITE, null, 5]) {
    assert.throws(() => mp.relay("https://relay.example", token, { fetch: never }), (error) => error instanceof MotePostError && error.code === "relay_config");
  }
  for (const timeout of [0, -1, NaN, Infinity, "5"]) {
    assert.throws(() => mp.relay("https://relay.example", WRITE, { fetch: never, timeout }), (error) => error.code === "relay_config");
  }
  assert.throws(() => mp.relay("https://relay.example", WRITE, { fetch: null }), (error) => error.code === "unsupported");

  // A token is never sent where its role cannot work.
  const packet = await alice.seal(bob.address, { text: "x" });
  const writer = mp.relay("https://relay.example", WRITE, { fetch: never });
  const reader = mp.relay("https://relay.example", READ, { fetch: never });
  const viewer = mp.relay("https://relay.example", VIEW, { fetch: never });
  await fails("unauthorized", () => writer.list());
  await fails("unauthorized", () => writer.fetch(RELAY_ID));
  await fails("unauthorized", () => writer.ack(RELAY_ID));
  await fails("unauthorized", () => reader.post(packet));
  await fails("unauthorized", () => viewer.post(packet));
  await fails("unauthorized", () => viewer.ack(RELAY_ID));
  // Arguments are checked before anything is sent.
  for (const bad of ["", "mp1.", "mp3.AAAA", packet + "\n", packet + "=", "mp1." + "A".repeat(mp.MAX_PACKET), null, 5]) await fails("invalid_packet", () => writer.post(bad));
  for (const bad of ["", "0123456789abcdef0123456789abcdef", "r_0123", RELAY_ID + "/", RELAY_ID.toUpperCase(), "../" + RELAY_ID, null, [RELAY_ID]]) {
    await fails("invalid_id", () => reader.fetch(bad));
    await fails("invalid_id", () => reader.ack(bad));
  }
});

await test("relay: requests, replies and failures over a fake fetch", async () => {
  const packet = await alice.seal(bob.address, { text: "x" });
  const calls = [];
  const reply = (status, body, check) => async (url, init) => {
    calls.push({ url, init });
    check?.(url, init);
    return new Response(body, { status });
  };
  const client = (token, send, options = {}) => mp.relay("https://relay.example/", token, { fetch: send, ...options });

  // post
  const posted = await client(WRITE + "\n", reply(201, `{"id":"${RELAY_ID}"}`)).post(packet);
  assert.equal(posted, RELAY_ID);
  let { url, init } = calls.pop();
  assert.equal(url, "https://relay.example/v1/packets");
  assert.equal(init.method, "POST");
  assert.equal(init.redirect, "error");
  assert.deepStrictEqual(init.headers, { Authorization: "Bearer " + WRITE, "Content-Type": "application/octet-stream" });
  assert.equal(new TextDecoder().decode(init.body), packet, "the exact packet bytes, with no line terminator");
  assert.equal(init.signal instanceof AbortSignal, true);
  assert.equal(await client(WRITE, reply(201, `{"id":"${RELAY_ID}"}`)).post("mp2." + packet.slice(4)), RELAY_ID, "the relay carries both profiles");

  // list
  assert.deepStrictEqual(await client(READ, reply(200, `{"ids":[]}`)).list(), []);
  assert.deepStrictEqual(await client(VIEW, reply(200, ` {"ids": ["${RELAY_ID}", "r_${"f".repeat(32)}"]}\n`)).list(), [RELAY_ID, "r_" + "f".repeat(32)]);
  ({ url, init } = calls.pop());
  assert.equal(url, "https://relay.example/v1/packets");
  assert.deepStrictEqual([init.method, init.body, init.headers], ["GET", undefined, { Authorization: "Bearer " + VIEW }]);

  // fetch and ack
  assert.equal(await client(READ, reply(200, packet)).fetch(RELAY_ID), packet);
  assert.equal(calls.pop().url, `https://relay.example/v1/packets/${RELAY_ID}`);
  assert.equal(await client(READ, reply(204, null)).ack(RELAY_ID), RELAY_ID);
  ({ url, init } = calls.pop());
  assert.deepStrictEqual([url, init.method], [`https://relay.example/v1/packets/${RELAY_ID}`, "DELETE"]);
  for (const call of calls) assert.match(call.url, /^https:\/\/relay\.example\/v1\/packets(\/r_[0-9a-f]{32})?$/, "no token or packet in a URL");

  // Statuses map to codes as in the reference client.
  for (const [status, code] of [[401, "unauthorized"], [403, "unauthorized"], [404, "not_found"], [429, "full"], [400, "invalid_packet"], [405, "unavailable"], [413, "invalid_packet"], [500, "unavailable"], [200, "unavailable"], [202, "unavailable"]]) {
    await fails(code, () => client(WRITE, reply(status, status === 200 ? `{"id":"${RELAY_ID}"}` : "ignored")).post(packet));
  }
  await fails("unavailable", () => client(READ, reply(201, `{"ids":[]}`)).list());
  await fails("unavailable", () => client(READ, reply(200, "")).ack(RELAY_ID));
  await fails("not_found", () => client(READ, reply(404, "")).fetch(RELAY_ID));
  await fails("unavailable", () => client(READ, async () => { throw new TypeError("fetch failed"); }).list());
  await fails("unavailable", () => client(READ, async () => Response.redirect("https://elsewhere.example/", 302)).list());
  // A stalled relay is abandoned at the timeout.
  const stalled = (url, { signal }) => new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));
  const began = Date.now();
  await fails("unavailable", () => client(READ, stalled, { timeout: 30 }).list());
  assert.equal(Date.now() - began < 5000, true);

  // A reply that stops part way is an outage to retry: the relay answered,
  // then the transport failed. One that is too long is the relay's fault.
  const partial = (end) => async (url, { signal }) => new Response(new ReadableStream({
    start(stream) {
      stream.enqueue(utf8(packet.slice(0, -7)));
      if (end === "error") stream.error(new TypeError("terminated"));
      else signal.addEventListener("abort", () => stream.error(signal.reason));
    },
  }), { status: 200 });
  await fails("unavailable", () => client(READ, partial("error")).fetch(RELAY_ID));
  const started = Date.now();
  await fails("unavailable", () => client(READ, partial("stall"), { timeout: 30 }).fetch(RELAY_ID));
  assert.equal(Date.now() - started < 5000, true);
  const broken = async () => ({ status: 200, body: null, arrayBuffer: async () => { throw new TypeError("terminated"); } });
  await fails("unavailable", () => client(READ, broken).fetch(RELAY_ID));
  await fails("invalid_response", () => client(READ, reply(200, packet + "A".repeat(mp.MAX_PACKET))).fetch(RELAY_ID));

  // Replies are bounded and strict.
  const id2 = "r_" + "f".repeat(32);
  for (const body of [
    "", "{}", "null", "[]", `{"id":null}`, `{"id":"0123456789abcdef0123456789abcdef"}`, `{"id":"${RELAY_ID}","extra":1}`, `{"id":"${RELAY_ID}","id":"${RELAY_ID}"}`,
    `{"ID":"${RELAY_ID}"}`, `{"id":["${RELAY_ID}"]}`, `{"id":"${RELAY_ID}"}x`, `\ufeff{"id":"${RELAY_ID}"}`, `{"id":"${RELAY_ID}"}` + " ".repeat(128),
  ]) await fails("invalid_response", () => client(WRITE, reply(201, body)).post(packet));
  for (const body of [
    "", "{}", `{"ids":null}`, `{"ids":"${RELAY_ID}"}`, `{"ids":["${RELAY_ID}","${RELAY_ID}"]}`, `{"ids":["nope"]}`, `{"ids":[5]}`, `{"ids":[],"more":true}`,
    `{"ids":[${Array.from({ length: 257 }, (_, i) => `"r_${i.toString(16).padStart(32, "0")}"`).join(",")}]}`, `{"ids":[]}` + " ".repeat(16384),
  ]) await fails("invalid_response", () => client(READ, reply(200, body)).list());
  assert.equal((await client(READ, reply(200, `{"ids":[${Array.from({ length: 256 }, (_, i) => `"r_${i.toString(16).padStart(32, "0")}"`).join(",")}]}`)).list()).length, 256);
  assert.deepStrictEqual(await client(READ, reply(200, `{"ids":["${id2}"]}`)).list(), [id2]);
  for (const body of ["", "mp1.", packet + "\n", packet + "=", "mp3." + packet.slice(4), "\ufeff" + packet, "mp1." + "A".repeat(mp.MAX_PACKET), Uint8Array.of(0x6d, 0x70, 0x31, 0x2e, 0xff)]) {
    await fails("invalid_response", () => client(READ, reply(200, body)).fetch(RELAY_ID));
  }
  // A reply without a readable stream is still bounded.
  const plain = (status, text) => async () => ({ status, body: null, arrayBuffer: async () => utf8(text).buffer });
  assert.equal(await client(WRITE, plain(201, `{"id":"${RELAY_ID}"}`)).post(packet), RELAY_ID);
  await fails("invalid_response", () => client(WRITE, plain(201, `{"id":"${RELAY_ID}"}` + " ".repeat(200))).post(packet));

  // No error text carries a token or a packet.
  for (const run of [
    () => client(WRITE, reply(401, "")).post(packet), () => client(WRITE, reply(201, "{}")).post(packet), () => client(WRITE, never).post(packet + "!"),
    async () => mp.relay("https://relay.example/x", WRITE), async () => mp.relay("https://relay.example", WRITE + "0"),
  ]) {
    const text = await run().then(() => assert.fail("expected an error"), (error) => `${error.message} ${error.stack}`);
    assert.equal(text.includes(WRITE.slice(5, 40)) || text.includes(packet.slice(4, 40)), false);
  }
});

// Probe a fresh copy before its first use of WebCrypto.
await test("a runtime without X25519 is reported as unsupported", async () => {
  const fresh = await moduleCopy();
  assert.notEqual(fresh.Identity, Identity);
  const subtle = globalThis.crypto.subtle;
  const original = subtle.generateKey;
  subtle.generateKey = function (algorithm, ...rest) {
    if (algorithm?.name === "X25519") return Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"));
    return original.call(this, algorithm, ...rest);
  };
  try {
    const error = await fresh.Identity.generate().then(() => assert.fail("expected unsupported"), (e) => e);
    assert.equal(error instanceof fresh.MotePostError && error.code === "unsupported", true, String(error));
    assert.match(error.message, /X25519/);
    const again = await fresh.Identity.fromSecret(alice.secret()).then(() => null, (e) => e);
    assert.equal(again?.code, "unsupported", "and stays unsupported");
  } finally {
    delete subtle.generateKey;
    if (subtle.generateKey !== original) subtle.generateKey = original;
  }
  // The copy already loaded keeps working.
  assert.equal((await Identity.fromSecret(alice.secret())).address, alice.address);
});

// ---------------------------------------------------------------- live exchange with the reference CLI

const binary = argv[2] ?? "./bin/motepost";
const live = [
  "CLI identity.key loads as the same address",
  "JS seals, CLI opens and refuses the replay",
  "CLI seals, JS opens and refuses the replay",
  "code, tensor and accept round-trip in both directions",
  "edge-case messages get the same verdict from JS and the CLI",
  "relay: post, list, fetch, open, ack",
];

if (!existsSync(binary)) {
  for (const name of live) skip(name, `reference binary not found at ${binary}; build it or pass its path`);
} else {
  const { spawn, spawnSync } = await import("node:child_process");
  const path = await import("node:path");
  const program = path.resolve(binary);
  const root = mkdtempSync(path.join(tmpdir(), "motepost-portable-"));
  const home = path.join(root, "cli");
  const env = { ...globalThis.process.env, MOTEPOST_HOME: home };

  /**
   * Run the CLI. Returns {ok, text}, or {ok, error} with the error object it wrote to stderr.
   * Under Node the input reaches the CLI as a file. With spawnSync's `input` option, Node 20
   * on macOS sometimes never finishes writing more than about 8,000 bytes to a child process.
   * Bun and Deno start processes their own way, and Deno 2.9 passes no file descriptor on.
   */
  const stdin = path.join(root, "stdin");
  const viaFile = !globalThis.Bun && !globalThis.Deno;
  const cli = (args, input = "") => {
    const options = { env, encoding: "utf8", timeout: 30000, maxBuffer: 4 << 20 };
    let run;
    if (viaFile) {
      writeFileSync(stdin, input, { mode: 0o600 });
      const fd = openSync(stdin, "r");
      try {
        run = spawnSync(program, args, { ...options, stdio: [fd, "pipe", "pipe"] });
      } finally {
        closeSync(fd);
      }
    } else {
      run = spawnSync(program, args, { ...options, input });
    }
    if (run.error) throw run.error;
    if (run.status === 0) return { ok: true, text: run.stdout.replace(/\n$/, "") };
    if (run.status === null) throw new Error(`motepost ${args[0]} did not exit`);
    return { ok: false, error: JSON.parse(run.stderr).error };
  };
  const json = (args, input) => {
    const run = cli(args, input);
    assert.equal(run.ok, true, `motepost ${args[0]} failed: ${run.error?.code}`);
    return JSON.parse(run.text);
  };
  const verdict = (run) => (run.ok ? "ok" : run.error.code);

  const cliAddress = json(["init"]).address;
  const me = await Identity.generate();
  const ledger = new MemoryLedger();
  // The same keys in JS, to see exactly what the CLI's identity would accept.
  const twin = await Identity.fromSecret(new Uint8Array(readFileSync(path.join(home, "identity.key"))));

  const rich = () => ({
    text: "Two scores, 0.25 and -0.5, and the function that made them. 世界",
    data: { run: 42, ok: true, ratio: 0.015, none: null },
    parts: [
      mp.textPart("text/x-python", "def score(x):\n\treturn x / 4  # ½ \u2028 kept exactly\r\n", { name: "score.py" }),
      mp.tensorPart("float32", [2], new Float32Array([0.25, -0.5]), "example/encoder-v1#embedding", { kind: "embedding", normalized: false }),
    ],
    accept: { types: ["text/*", mp.TENSOR_TYPE], spaces: ["example/encoder-v1#embedding"], langs: ["en", "ja"], future: { x: [1] } },
  });
  const floats = (part) => {
    const { dtype, shape, space, data } = mp.readTensor(part);
    assert.deepStrictEqual([dtype, shape, space], ["float32", [2], "example/encoder-v1#embedding"]);
    const read = new DataView(data.buffer, data.byteOffset, data.byteLength);
    return [read.getFloat32(0, true), read.getFloat32(4, true)];
  };

  try {
    await test(live[0], () => {
      assert.equal(twin.address, cliAddress);
      assert.equal(mp.validAddress(cliAddress), true);
    });

    await test(live[1], async () => {
      const body = { text: "from JS ✓", data: { n: [1, 2, 3], nested: { deep: null } } };
      const { packet, id } = await me.sealId(cliAddress, body, { ttl: 60 });
      const opened = json(["open", "--from", me.address], packet);
      assert.equal(opened.id, id, "the CLI reads the ID that sealId reported");
      assert.deepStrictEqual(opened.body, body);
      assert.deepStrictEqual([opened.v, opened.from, opened.to, opened.expires - opened.created], [1, me.address, cliAddress, 60]);
      assert.deepStrictEqual(opened, await twin.verify(me.address, packet), "JS reads the packet as the CLI does");
      const replay = cli(["open", "--from", me.address], packet + "\n");
      assert.deepStrictEqual([replay.ok, replay.error?.code, replay.error?.id], [false, "replay", opened.id]);
      assert.deepStrictEqual(json(["read", "--from", me.address, "--id", opened.id]), opened, "the CLI kept the packet JS sealed");
      // The CLI checks the pinned sender too.
      const stranger = await Identity.generate();
      assert.equal(verdict(cli(["open", "--from", stranger.address], await me.seal(cliAddress, body))), "invalid_packet");
    });

    await test(live[2], async () => {
      const body = { text: "from the CLI ✓", data: { exact: 0.1, list: [true, false, null] }, reply_to: "00112233445566778899aabbccddeeff" };
      const sealed = cli(["seal", "--to", me.address, "--ttl", "90"], JSON.stringify(body));
      assert.equal(sealed.ok, true);
      const message = await me.open(cliAddress, sealed.text, { ledger });
      assert.deepStrictEqual(message.body, body);
      assert.deepStrictEqual([message.v, message.from, message.to, message.expires - message.created], [1, cliAddress, me.address, 90]);
      assert.equal(Math.abs(message.created - Date.now() / 1000) < 60, true);
      const replay = await fails("replay", () => me.open(cliAddress, sealed.text, { ledger }));
      assert.equal(replay.id, message.id);
      assert.equal(await outcome(() => me.open(cliAddress, sealed.text + "\n", { ledger })), "invalid_packet", "the line terminator is not part of a packet");
      assert.equal(await outcome(() => me.open(me.address, sealed.text, { ledger })), "invalid_packet", "another pinned sender");
      // With --format json the CLI also reports the signed ID, the one JS reads in the opened message.
      const withId = json(["seal", "--to", me.address, "--format", "json"], JSON.stringify(body));
      assert.deepStrictEqual(Object.keys(withId), ["message_id", "packet"]);
      assert.equal((await me.open(cliAddress, withId.packet, { ledger })).id, withId.message_id);
      // The reference pads to 256 bytes and signs deterministically. JS signs the same bytes the same way.
      const { signature, signed } = await _test.unwrap(me, sealed.text);
      assert.equal(signed.length % 256, 0);
      sameHex((await _test.unwrap(me, await _test.wrap(twin, me.address, signed))).signature, signature);
    });

    await test(live[3], async () => {
      const sent = rich();
      assert.equal(sent.parts[0].type, "text/x-python");
      assert.deepStrictEqual(sent.parts[1].meta, { dtype: "float32", shape: [2], space: "example/encoder-v1#embedding", kind: "embedding", normalized: false });

      // JS to CLI. The CLI validates the tensor and returns the body it verified.
      const opened = json(["open", "--from", me.address], await me.seal(cliAddress, sent));
      assert.deepStrictEqual(opened.body, sent);
      assert.deepStrictEqual(floats(opened.body.parts[1]), [0.25, -0.5]);
      assert.equal(new TextDecoder().decode(mp.partBytes(opened.body.parts[0])), sent.parts[0].text, "the code arrives byte for byte");

      // CLI to JS, with the same body as exact JSON on stdin.
      const sealed = cli(["seal", "--to", me.address], JSON.stringify(sent));
      assert.equal(sealed.ok, true);
      const message = await me.open(cliAddress, sealed.text, { ledger });
      assert.deepStrictEqual(message.body, sent);
      assert.deepStrictEqual(floats(message.body.parts[1]), [0.25, -0.5]);
      assert.equal(new TextDecoder().decode(mp.partBytes(message.body.parts[0])), sent.parts[0].text);
      assert.deepStrictEqual(message.body.accept, sent.accept);

      // A tensor the reference refuses is refused here, and the other way round.
      const broken = rich();
      broken.parts[1].bytes = "AACAPgAAwH8"; // 0.25 and a NaN
      assert.equal(verdict(cli(["seal", "--to", me.address], JSON.stringify(broken))), "invalid_body");
      assert.equal(await outcome(() => me.seal(cliAddress, broken)), "invalid_body");
    });

    await test(live[4], async () => {
      const now = Math.floor(Date.now() / 1000);
      let serial = 0;
      const envelope = (body, edit = (text) => text) => edit(
        `{"v":1,"id":"${(serial++).toString(16).padStart(32, "0")}","from":"${me.address}","to":"${cliAddress}","created":${now},"expires":${now + 600},"body":${body}}`,
      );
      const sized = (size, open = '{"text":"') => open + "x".repeat(size - open.length - 2) + '"}';
      const tensor = (shape, bytes = "AQI") => `{"text":"t","parts":[{"type":"${mp.TENSOR_TYPE}","bytes":"${bytes}","meta":{"dtype":"uint8","shape":${shape}}}]}`;
      const probes = [
        ["plain", "ok", envelope('{"text":"hello"}')],
        ["escaped member name", "ok", envelope('{"text":"hello"}', (t) => t.replace('"v":1', '"\\u0076":1'))],
        ["escaped characters in from", "ok", envelope('{"text":"hello"}', (t) => t.replace(`"from":"mp1_`, `"from":"mp1\\u005f`))],
        ["whitespace of every kind", "ok", " \t\r\n" + envelope('{"text":"hello"}', (t) => t.replace('"v":1', '"v" :\t1\r\n')) + "\n\n"],
        ["created as -0", "invalid_packet", envelope('{"text":"hello"}', (t) => t.replace(`"created":${now}`, '"created":-0'))],
        ["created with an exponent", "invalid_packet", envelope('{"text":"hello"}', (t) => t.replace(`"created":${now}`, `"created":${now}e0`))],
        ["created of 400 digits", "invalid_packet", envelope('{"text":"hello"}', (t) => t.replace(`"created":${now}`, `"created":${"1".repeat(400)}`))],
        ["id as an array of one ID", "invalid_packet", envelope('{"text":"hello"}', (t) => t.replace(/"id":("[0-9a-f]+")/, '"id":[$1]'))],
        ["offer_id in place of body", "invalid_packet", envelope('{"text":"hello"}', (t) => t.replace('"body":{"text":"hello"}', '"offer_id":""'))],
        ["trailing NUL", "invalid_packet", envelope('{"text":"hello"}') + "\u0000"],
        ["trailing no-break space", "invalid_packet", envelope('{"text":"hello"}') + "\u00a0"],
        ["body of exactly 262144 bytes", "ok", envelope(sized(mp.MAX_BODY))],
        ["body of 262144 bytes with whitespace around it", "ok", envelope(`  ${sized(mp.MAX_BODY)}\n `)],
        ["body of 262145 bytes", "invalid_packet", envelope(sized(mp.MAX_BODY + 1))],
        ["largest packet: 393101 signed bytes, 524288 characters", "ok", envelope(sized(mp.MAX_BODY)).padEnd(393101, " ")],
        ["one signed byte more than the largest packet", "invalid_packet", envelope(sized(mp.MAX_BODY)).padEnd(393102, " ")],
        ["body of 262145 bytes, one of them inner whitespace", "invalid_packet", envelope(sized(mp.MAX_BODY + 1, '{ "text":"'))],
        ["body 32 containers deep", "ok", envelope(`{"data":${"[".repeat(31)}0${"]".repeat(31)}}`)],
        ["body 33 containers deep", "invalid_packet", envelope(`{"data":${"[".repeat(32)}0${"]".repeat(32)}}`)],
        ["body 20000 containers deep", "invalid_packet", envelope(`{"data":${"[".repeat(20000)}${"]".repeat(20000)}}`)],
        ["number that overflows", "invalid_packet", envelope('{"data":1E400}')],
        ["number that underflows", "ok", envelope('{"data":[-1e-400,0.1e1,1.0E+2,-0.0]}')],
        ["number just inside the safe range", "ok", envelope('{"data":9007199254740991.49999999999999999999999}')],
        ["number just outside the safe range", "invalid_packet", envelope('{"data":9007199254740991.50000000000000000000000}')],
        ["__proto__ and constructor as member names", "ok", envelope('{"data":{"__proto__":{"a":1},"constructor":2,"toString":3}}')],
        ["__proto__ twice", "invalid_packet", envelope('{"data":{"__proto__":1,"__proto__":2}}')],
        ["names equal after unescaping", "invalid_packet", envelope('{"data":{"é":1,"\\u00e9":2}}')],
        ["names that differ only by normalization", "ok", envelope('{"data":{"é":1,"e\u0301":2}}')],
        ["high surrogate escape before a raw character", "invalid_packet", envelope('{"data":"\\ud83d😀"}')],
        ["surrogate pair in mixed case", "ok", envelope('{"data":"\\uD83D\\uDe00"}')],
        ["raw DEL and line separators in a string", "ok", envelope('{"data":"a\u007fb\u2028c\u2029d"}')],
        ["text of U+2007 only", "invalid_packet", envelope('{"text":"\u2007"}')],
        ["text of U+180E only", "ok", envelope('{"text":"\u180e"}')],
        ["text of U+0000 only", "ok", envelope('{"text":"\\u0000"}')],
        ["tensor dimension 20e-1", "ok", envelope(tensor("[20e-1]"))],
        ["tensor dimension 2.0000000000000001", "ok", envelope(tensor("[2.0000000000000001]"))],
        ["tensor dimension -0", "invalid_packet", envelope(tensor("[-0]"))],
        ["tensor dimension true", "invalid_packet", envelope(tensor("[true]"))],
        ["tensor dtype named constructor", "invalid_packet", envelope(tensor("[2]").replace('"uint8"', '"constructor"'))],
        ["tensor meta names in another case are ignored", "ok", envelope(tensor("[2]").replace('"shape":[2]', '"shape":[2],"Shape":[3],"DType":"f32"'))],
        ["other part with tensor-like meta", "ok", envelope('{"text":"t","parts":[{"type":"application/octet-stream","bytes":"AQI","meta":{"dtype":"nope","shape":"x","space":null}}]}')],
        ["media type of 127 characters a side", "ok", envelope(`{"text":"t","parts":[{"type":"${"a".repeat(127)}/${"b".repeat(127)}","text":"x"}]}`)],
        ["media type of 128 characters", "invalid_packet", envelope(`{"text":"t","parts":[{"type":"${"a".repeat(128)}/b","text":"x"}]}`)],
        ["media type ending in a newline", "invalid_packet", envelope('{"text":"t","parts":[{"type":"a/b\\n","text":"x"}]}')],
        ["language with eight subtags", "ok", envelope('{"text":"t","accept":{"langs":["en-a-b-c-d-e-f-g-h"]}}')],
        ["language with nine subtags", "invalid_packet", envelope('{"text":"t","accept":{"langs":["en-a-b-c-d-e-f-g-h-i"]}}')],
        ["language ending in a newline", "invalid_packet", envelope('{"text":"t","accept":{"langs":["en\\n"]}}')],
        ["unknown accept members of any shape", "ok", envelope('{"text":"t","accept":{"future":null,"Types":5,"more":[[[]]]}}')],
      ];
      const differences = [];
      for (const [note, want, signed] of probes) {
        const packet = await _test.wrap(me, cliAddress, utf8(signed));
        let message;
        const js = await outcome(async () => (message = await twin.verify(me.address, packet)));
        const run = cli(["open", "--from", me.address], packet);
        const go = verdict(run);
        if (js !== want || go !== want) differences.push(`"${note}": JS ${js}, CLI ${go}, expected ${want}`);
        else if (want === "ok") assert.deepStrictEqual(message, JSON.parse(run.text), note);
      }
      // Addresses with degenerate keys, and packet framing.
      const good = await me.seal(cliAddress, { text: "x" });
      const keys = mp.b64decode(cliAddress.slice(4));
      const withBox = (edit) => {
        const copy = keys.slice();
        edit(copy.subarray(32));
        return "mp1_" + mp.b64encode(copy);
      };
      const lowOrder = withBox((box) => box.fill(0).fill(1, 0, 1));
      const highBit = withBox((box) => (box[31] |= 0x80));
      const body = '{"text":"x"}';
      const framing = [
        ["seal to a low-order X25519 key", "invalid_address", () => me.seal(lowOrder, body), () => cli(["seal", "--to", lowOrder], body)],
        ["seal to an X25519 key with its high bit set", "invalid_address", () => me.seal(highBit, body), () => cli(["seal", "--to", highBit], body)],
        ["seal a body of 262144 bytes and a newline", "too_large", () => me.seal(cliAddress, sized(mp.MAX_BODY) + "\n"), () => cli(["seal", "--to", me.address], sized(mp.MAX_BODY) + "\n")],
        ["seal a body of 262143 bytes and a newline", "ok", () => me.seal(cliAddress, sized(mp.MAX_BODY - 1) + "\n"), () => cli(["seal", "--to", me.address], sized(mp.MAX_BODY - 1) + "\n")],
        ["seal with ttl 604801", "invalid_ttl", () => me.seal(cliAddress, body, { ttl: 604801 }), () => cli(["seal", "--to", me.address, "--ttl", "604801"], body)],
        ["open from a low-order X25519 address", "invalid_address", () => twin.verify(lowOrder, good), () => cli(["open", "--from", lowOrder], good)],
        ["open a packet with a carriage return inside", "invalid_packet", () => twin.verify(me.address, good.slice(0, 20) + "\r" + good.slice(20)), () => cli(["open", "--from", me.address], good.slice(0, 20) + "\r" + good.slice(20))],
        ["open a packet in the standard alphabet", "invalid_packet", () => twin.verify(me.address, "mp1." + "+".repeat(400)), () => cli(["open", "--from", me.address], "mp1." + "+".repeat(400))],
        ["open a packet of 524289 characters", "invalid_packet", () => twin.verify(me.address, "mp1." + "A".repeat(mp.MAX_PACKET - 3)), () => cli(["open", "--from", me.address], "mp1." + "A".repeat(mp.MAX_PACKET - 3))],
      ];
      for (const [note, want, js, reference] of framing) {
        const got = [await outcome(js), verdict(reference())];
        if (got[0] !== want || got[1] !== want) differences.push(`"${note}": JS ${got[0]}, CLI ${got[1]}, expected ${want}`);
      }
      assert.equal(differences.length, 0, `${differences.length} of ${probes.length + framing.length} probes differ\n${differences.join("\n")}`);
      console.log(`     ${probes.length + framing.length} probes agree`);
    });

    await test(live[5], async () => {
      const boxes = path.join(root, "boxes");
      for (const name of ["to-cli", "to-js"]) assert.equal(cli(["mailbox", "--dir", path.join(boxes, name)]).ok, true);
      const tokenFile = (box, role) => path.join(boxes, box, `${role}.token`);
      const token = (box, role) => readFileSync(tokenFile(box, role), "utf8");
      const server = spawn(program, ["relay", "--dir", boxes, "--listen", "127.0.0.1:0"], { stdio: ["ignore", "pipe", "ignore"] });
      const stopped = new Promise((resolve) => server.once("exit", resolve));
      let url;
      try {
        // The relay prints its origin as one line of JSON once it listens.
        url = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error("relay did not start")), 10000);
          let text = "";
          server.stdout.on("data", (chunk) => {
            text += chunk;
            if (!text.includes("\n")) return;
            clearTimeout(timer);
            resolve(JSON.parse(text.slice(0, text.indexOf("\n"))).url);
          });
          server.once("exit", () => reject(new Error("relay exited")));
          server.once("error", reject);
        });
        assert.match(url, /^http:\/\/127\.0\.0\.1:[0-9]+$/);

        // JS posts to the CLI's mailbox. The CLI lists, receives and acknowledges.
        const toCli = (role) => mp.relay(url, token("to-cli", role));
        const packet = await me.seal(cliAddress, rich(), { ttl: 120 });
        const posted = await toCli("write").post(packet);
        assert.match(posted, /^r_[0-9a-f]{32}$/);
        assert.deepStrictEqual(await toCli("view").list(), [posted]);
        assert.equal(await toCli("read").fetch(posted), packet, "the relay returns the exact packet");
        const cliRead = ["--url", url, "--token-file", tokenFile("to-cli", "read")];
        assert.deepStrictEqual(json(["list", ...cliRead]).ids, [posted]);
        const received = json(["receive", "--from", me.address, "--id", posted, ...cliRead]);
        assert.deepStrictEqual(received.body, rich());
        assert.equal(received.relay_id, posted);
        assert.equal(json(["ack", "--id", posted, ...cliRead]).acked, posted);
        assert.deepStrictEqual(await toCli("read").list(), []);

        // The CLI sends to the JS mailbox. JS lists, fetches, opens and acknowledges.
        const sent = json(["send", "--to", me.address, "--url", url, "--token-file", tokenFile("to-js", "write")], JSON.stringify(rich())).id;
        const inbox = mp.relay(url + "/", token("to-js", "read"));
        const viewer = mp.relay(url, token("to-js", "view"));
        assert.deepStrictEqual(await inbox.list(), [sent]);
        assert.deepStrictEqual(await viewer.list(), [sent]);
        const fetched = await inbox.fetch(sent);
        assert.equal(await viewer.fetch(sent), fetched, "fetch does not consume");
        assert.equal(cli(["fetch", "--id", sent, "--url", url, "--token-file", tokenFile("to-js", "view")]).text, fetched, "the CLI fetches the same packet");
        const message = await me.open(cliAddress, fetched, { ledger });
        assert.deepStrictEqual(message.body, rich());
        assert.deepStrictEqual(floats(message.body.parts[1]), [0.25, -0.5]);
        // The relay redelivers until the item is acknowledged. The ledger refuses the second copy.
        assert.equal((await fails("replay", async () => me.open(cliAddress, await inbox.fetch(sent), { ledger }))).id, message.id);
        await fails("unauthorized", () => viewer.ack(sent));
        assert.equal(await inbox.ack(sent), sent);
        assert.deepStrictEqual(await inbox.list(), []);
        await fails("not_found", () => inbox.fetch(sent));
        await fails("not_found", () => inbox.ack(sent));

        // One mailbox's token does not reach another mailbox, and an unknown token reaches none.
        const second = await mp.relay(url, token("to-js", "write")).post(packet);
        await fails("not_found", () => toCli("read").fetch(second));
        await fails("not_found", () => toCli("read").ack(second));
        assert.deepStrictEqual(await toCli("read").list(), []);
        await fails("unauthorized", () => mp.relay(url, "mpr1." + "00".repeat(32)).list());
        await fails("unauthorized", () => mp.relay(url, "mpw1." + "00".repeat(32)).post(packet));
        assert.equal(await inbox.ack(second), second);
      } finally {
        server.kill();
        await stopped;
      }
      // A relay that is gone is unavailable, which a caller may retry.
      await fails("unavailable", () => mp.relay(url, token("to-js", "read"), { timeout: 5000 }).list());
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- summary

console.log(`# runtime ${runtime}`);
console.log(`# corpus cases run: ${exercised.addresses}/${corpus.addresses.length} addresses, ${exercised.bodies}/${corpus.bodies.length} bodies, ${exercised.packets}/${corpus.packets.length} packets`);
console.log(`# tests ${tally.pass + tally.fail}, pass ${tally.pass}, fail ${tally.fail}, skip ${tally.skip}`);
const complete = exercised.addresses === corpus.addresses.length && exercised.bodies === corpus.bodies.length && exercised.packets === corpus.packets.length;
if (!complete) console.log("# FAIL not every corpus case ran");
if (tally.fail > 0 || !complete) {
  if (globalThis.process) globalThis.process.exitCode = 1;
  else globalThis.Deno?.exit(1);
}
