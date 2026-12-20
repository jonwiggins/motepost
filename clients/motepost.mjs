/** Synchronous MotePost client. Only the local CLI handles private keys. */
import { spawnSync } from "node:child_process";
import { Buffer } from "node:buffer";

export class MotePostError extends Error {
  constructor(code, message, id) {
    super(message);
    this.name = "MotePostError";
    this.code = code;
    this.id = id;
  }
}

/** Convert a Uint8Array into a JSON part. Include fallback text in the body. */
export function packPart(type, content, meta) {
  if (!(content instanceof Uint8Array)) throw new TypeError("Expected a Uint8Array");
  const part = { type, bytes: Buffer.from(content).toString("base64url") };
  if (meta !== undefined) part.meta = meta;
  return part;
}

/** Decode only the bytes. The caller decides which formats it understands. */
export function unpackPart({ bytes }) {
  if (typeof bytes !== "string") throw new TypeError("Expected a base64url string");
  const raw = Buffer.from(bytes, "base64url");
  if (raw.toString("base64url") !== bytes) throw new TypeError("Noncanonical base64url");
  return raw;
}

function run({ binary, home }, args, payload = "", packet = false) {
  const proc = spawnSync(binary, args, {
    env: { ...process.env, MOTEPOST_HOME: home },
    input: payload, encoding: "utf8", timeout: 30_000, maxBuffer: 2 * 1024 * 1024,
  });
  if (proc.error?.code === "ETIMEDOUT") throw new MotePostError("client_timeout", "CLI timed out");
  if (proc.error) throw new MotePostError("client_exec", "Could not run CLI");
  if (proc.status !== 0) {
    let error;
    try {
      error = JSON.parse(proc.stderr)?.error;
    } catch {
      // Never propagate raw logs or contents of stdin.
    }
    if (typeof error?.code === "string" && typeof error?.message === "string") {
      throw new MotePostError(error.code, error.message, error.id);
    }
    throw new MotePostError("client_error", "CLI failed without a structured error");
  }
  if (packet) return proc.stdout.trimEnd();
  try {
    return JSON.parse(proc.stdout);
  } catch {
    throw new MotePostError("client_output", "Malformed CLI output");
  }
}

class LocalClient {
  constructor(home, binary = "motepost") {
    if (typeof home !== "string" || !home) throw new TypeError("Expected a private home directory");
    this.home = home;
    this.binary = binary;
  }

  relay(url, tokenFile) {
    const flags = ["--url", url, "--token-file", tokenFile];
    return {
      post: (packet) => run(this, ["post", ...flags], packet).id,
      list: () => run(this, ["list", ...flags]).ids,
      fetch: (id) => run(this, ["fetch", ...flags, "--id", id], "", true),
      ack: (id) => run(this, ["ack", ...flags, "--id", id]).acked,
    };
  }
}

function encode(value) {
  return JSON.stringify(value, (_, v) => {
    if (typeof v === "number" && !Number.isFinite(v)) throw new TypeError("Expected a finite number");
    return v;
  });
}

function ttlFlags(ttl) {
  return ttl === undefined ? [] : ["--ttl", String(ttl)];
}

export class MotePost extends LocalClient {
  init() {
    return run(this, ["init"]).address;
  }

  address() {
    return run(this, ["address"]).address;
  }

  sealId(to, body, ttl) {
    const args = ["seal", "--to", to, "--format", "json", ...ttlFlags(ttl)];
    const { packet, message_id: id } = run(this, args, encode(body));
    return { packet, id };
  }

  seal(to, body, ttl) {
    return run(this, ["seal", "--to", to, ...ttlFlags(ttl)], encode(body), true);
  }

  open(sender, packet) {
    return run(this, ["open", "--from", sender], packet);
  }

  read(sender, id) {
    return run(this, ["read", "--from", sender, "--id", id]);
  }
}

/** One-time PQ delivery. A successful open consumes the decryption key. */
export class MotePostPQ extends LocalClient {
  init() {
    return run(this, ["pq", "init"]).address;
  }

  address() {
    return run(this, ["pq", "address"]).address;
  }

  sealId(recipient, body, offerFile, ttl) {
    if (typeof offerFile !== "string" || !offerFile) throw new TypeError("Expected an offer file path");
    const args = ["pq", "seal", "--to", recipient, "--offer", offerFile, "--format", "json", ...ttlFlags(ttl)];
    const { packet, message_id: id } = run(this, args, encode(body));
    return { packet, id };
  }

  offer(sender, ttl) {
    return run(this, ["pq", "offer", "--for", sender, ...ttlFlags(ttl)]);
  }

  inspect(recipient, offer) {
    const payload = typeof offer === "string" ? offer : encode(offer);
    return run(this, ["pq", "inspect", "--from", recipient], payload);
  }

  /** Consume a verified offer at a path chosen by the local application. */
  seal(recipient, body, offerFile, ttl) {
    if (typeof offerFile !== "string" || !offerFile) throw new TypeError("Expected an offer file path");
    const args = ["pq", "seal", "--to", recipient, "--offer", offerFile, ...ttlFlags(ttl)];
    return run(this, args, encode(body), true);
  }

  open(sender, packet) {
    return run(this, ["pq", "open", "--from", sender], packet);
  }

  forget(offerId) {
    return run(this, ["pq", "forget", "--id", offerId]).forgotten;
  }

  prune() {
    return run(this, ["pq", "prune"]).removed;
  }
}
