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

export class MotePost {
  constructor(home, binary = "motepost") {
    if (typeof home !== "string" || !home) throw new TypeError("Expected a private home directory");
    this.home = home;
    this.binary = binary;
  }

  #run(args, payload = "", packet = false) {
    const proc = spawnSync(this.binary, args, {
      env: { ...process.env, MOTEPOST_HOME: this.home },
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

  init() {
    return this.#run(["init"]).address;
  }

  seal(to, body, ttl) {
    const args = ["seal", "--to", to];
    if (ttl !== undefined) args.push("--ttl", String(ttl));
    const payload = JSON.stringify(body, (_, v) => {
      if (typeof v === "number" && !Number.isFinite(v)) throw new TypeError("Expected a finite number");
      return v;
    });
    return this.#run(args, payload, true);
  }

  open(sender, packet) {
    return this.#run(["open", "--from", sender], packet);
  }

  read(sender, id) {
    return this.#run(["read", "--from", sender, "--id", id]);
  }

  relay(url, tokenFile) {
    const flags = ["--url", url, "--token-file", tokenFile];
    return {
      post: (packet) => this.#run(["post", ...flags], packet).id,
      list: () => this.#run(["list", ...flags]).ids,
      fetch: (id) => this.#run(["fetch", ...flags, "--id", id], "", true),
      ack: (id) => this.#run(["ack", ...flags, "--id", id]).acked,
    };
  }
}
