/**
 * MotePost / 1, classic profile (`mp1_` addresses, `mp1.` packets), in one
 * dependency-free ES module. It uses web-standard APIs only (WebCrypto, fetch,
 * TextEncoder), so the same file serves Node 22+, Deno, Bun, browsers and
 * Workers. clients/test_portable.mjs checks it against the reference CLI.
 *
 * Ed25519, X25519 and HMAC-SHA256 come from WebCrypto. ChaCha20-Poly1305
 * (RFC 8439) and HPKE Base mode (RFC 9180) are implemented here because
 * WebCrypto has neither. See docs/protocol.md for the wire rules.
 *
 * Pin every peer address through an authenticated channel. A verified message
 * is still untrusted input. It grants no permission to act.
 *
 * JavaScript cannot promise constant-time arithmetic. The cipher code has no
 * secret-dependent branches or table lookups, and tags are compared without an
 * early exit. Treat local timing side channels as out of scope.
 */

/** Largest body, in UTF-8 bytes. */
export const MAX_BODY = 262144;
/** Largest packet, in ASCII characters. */
export const MAX_PACKET = 524288;
/** Longest message lifetime, in seconds. */
export const MAX_TTL = 604800;
/** Lifetime used when `ttl` is omitted, in seconds. */
export const DEFAULT_TTL = 86400;
/** Longest spelling of one JSON number, in characters. */
export const MAX_NUMBER = 800;

/** Seconds a replay record outlives its message. */
const REPLAY_GRACE = 120;
/** Media type of a dense array part. See docs/content.md. */
export const TENSOR_TYPE = "application/vnd.motepost.tensor";

const MAX_DEPTH = 32;
const MAX_PARTS = 16;
const MAX_RANK = 8;
const MAX_HINTS = 64;
const FUTURE_ALLOWANCE = 120n;
const INT64_MAX = 9223372036854775807n;
const MAX_CLOCK = Number.MAX_SAFE_INTEGER - MAX_TTL - 120;

// Fixed text only. Never echo packets, plaintext, keys, tokens or relay replies.
const MESSAGES = {
  invalid_address: "expected a pinned mp1_ address",
  invalid_key: "invalid identity key",
  invalid_packet: "invalid packet, recipient, or pinned sender",
  invalid_body: "invalid message body, see docs/protocol.md",
  invalid_ttl: "ttl must be 1 to 604800 seconds",
  invalid_id: "expected r_ followed by 32 lowercase hexadecimal characters",
  expired: "message has expired",
  future: "message created too far in the future",
  replay: "already accepted",
  too_large: "body exceeds 262144 bytes",
  not_found: "relay packet not found",
  unauthorized: "invalid relay capability or operation",
  full: "relay mailbox full",
  unavailable: "relay unavailable",
  invalid_response: "invalid relay response",
  relay_config: "relay needs an HTTPS origin or a literal HTTP loopback origin, and an mpw1., mpr1. or mpv1. token",
};

/**
 * Every protocol failure. Use `code` for control flow. It is one of
 * `invalid_address`, `invalid_key`, `invalid_packet`, `invalid_body`,
 * `invalid_ttl`, `invalid_id`, `expired`, `future`, `replay`, `too_large`,
 * `unsupported`, `not_found`, `unauthorized`, `full`, `unavailable`,
 * `invalid_response` or `relay_config`. `id` is the message ID on `replay`.
 */
export class MotePostError extends Error {
  constructor(code, message, id) {
    super(message);
    this.name = "MotePostError";
    this.code = code;
    this.id = id;
  }
}

const fault = (code, id) => new MotePostError(code, MESSAGES[code], id);

// Thrown inside validation and never allowed out of this module.
const BAD = Symbol("invalid");
const BIG = Symbol("too large");

// ---------------------------------------------------------------- bytes

const EMPTY = new Uint8Array(0);
const encoder = new TextEncoder();
const utf8 = (text) => encoder.encode(text);
const hasOwn = Object.prototype.hasOwnProperty;
const has = (object, name) => hasOwn.call(object, name) && object[name] !== undefined;
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isBytes = (value) => ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === "[object Uint8Array]";
// A plain view of the same memory. A Uint8Array subclass may redefine slice() to share it.
const view = (bytes) => new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);

/** Set an own member. Plain assignment to __proto__ would change the prototype instead. */
function setMember(object, name, value) {
  if (name === "__proto__") Object.defineProperty(object, name, { value, writable: true, enumerable: true, configurable: true });
  else object[name] = value;
}

/** Strict UTF-8. A byte order mark stays in the text, where JSON rejects it. */
const strictText = (bytes) => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);

function concat(...chunks) {
  let size = 0;
  for (const chunk of chunks) size += chunk.length;
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

function isZero(bytes) {
  let seen = 0;
  for (let i = 0; i < bytes.length; i++) seen |= bytes[i];
  return seen === 0;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function hex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] >>> 4).toString(16) + (bytes[i] & 15).toString(16);
  return out;
}

function unhex(text) {
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** UTF-8 length of text[start, end), or -1 if it holds an unpaired surrogate. */
function utf8Length(text, start, end) {
  let size = 0;
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) size += 1;
    else if (c < 0x800) size += 2;
    else if (c < 0xd800 || c > 0xdfff) size += 3;
    else {
      const low = i + 1 < end ? text.charCodeAt(i + 1) : 0;
      if (c > 0xdbff || low < 0xdc00 || low > 0xdfff) return -1;
      size += 4;
      i++;
    }
  }
  return size;
}

// ---------------------------------------------------------------- base64url

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const SYMBOL = utf8(ALPHABET);
const SEXTET = new Uint8Array(128).fill(255);
for (let i = 0; i < 64; i++) SEXTET[SYMBOL[i]] = i;
// An index past a typed array reads undefined, which bitwise OR treats as 0.
const sextet = (code) => (code < 128 ? SEXTET[code] : 255);

function encode64(bytes) {
  const n = bytes.length;
  const out = new Uint8Array(Math.ceil((n * 4) / 3));
  let i = 0;
  let o = 0;
  for (; i + 2 < n; i += 3) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out[o++] = SYMBOL[v >>> 18];
    out[o++] = SYMBOL[(v >>> 12) & 63];
    out[o++] = SYMBOL[(v >>> 6) & 63];
    out[o++] = SYMBOL[v & 63];
  }
  if (n - i === 1) {
    out[o++] = SYMBOL[bytes[i] >>> 2];
    out[o++] = SYMBOL[(bytes[i] << 4) & 63];
  } else if (n - i === 2) {
    const v = (bytes[i] << 8) | bytes[i + 1];
    out[o++] = SYMBOL[v >>> 10];
    out[o++] = SYMBOL[(v >>> 4) & 63];
    out[o++] = SYMBOL[(v << 2) & 63];
  }
  return new TextDecoder().decode(out);
}

/** Decode text[from:]. Null unless it is canonical: URL alphabet, no padding, zero spare bits. */
function decode64(text, from = 0) {
  const n = text.length - from;
  const spare = n % 4;
  if (n < 0 || spare === 1) return null;
  const out = new Uint8Array((n - spare) * 0.75 + (spare ? spare - 1 : 0));
  const whole = text.length - spare;
  let i = from;
  let o = 0;
  for (; i < whole; i += 4) {
    const a = sextet(text.charCodeAt(i));
    const b = sextet(text.charCodeAt(i + 1));
    const c = sextet(text.charCodeAt(i + 2));
    const d = sextet(text.charCodeAt(i + 3));
    if ((a | b | c | d) > 63) return null;
    out[o++] = (a << 2) | (b >>> 4);
    out[o++] = (b << 4) | (c >>> 2);
    out[o++] = (c << 6) | d;
  }
  if (spare) {
    const a = sextet(text.charCodeAt(i));
    const b = sextet(text.charCodeAt(i + 1));
    const c = spare === 3 ? sextet(text.charCodeAt(i + 2)) : 0;
    if ((a | b | c) > 63 || (spare === 2 ? b & 15 : c & 3)) return null;
    out[o++] = (a << 2) | (b >>> 4);
    if (spare === 3) out[o++] = (b << 4) | (c >>> 2);
  }
  return out;
}

/** Encode bytes as unpadded base64url. */
export function b64encode(bytes) {
  if (!isBytes(bytes)) throw new TypeError("Expected a Uint8Array");
  return encode64(bytes);
}

/**
 * Decode strict base64url: the URL alphabet, no padding, no whitespace and
 * zero unused bits. Throws a TypeError otherwise.
 */
export function b64decode(text) {
  const bytes = typeof text === "string" ? decode64(text) : null;
  if (!bytes) throw new TypeError("Expected canonical unpadded base64url");
  return bytes;
}

// ---------------------------------------------------------------- strict JSON

const isDigit = (code) => code >= 48 && code <= 57;
const isSpace = (code) => code === 32 || code === 10 || code === 13 || code === 9;

/**
 * Parse one JSON value from well-formed UTF-16 text. Throws BAD on anything
 * JSON.parse would let through: duplicate names, unpaired surrogate escapes,
 * values outside RFC 8259, or more than maxDepth nested containers.
 *
 * Numbers must be finite binary64 values within the safe integer range. In an
 * envelope the top-level members are exempt, because those integers are read
 * from their text instead. `spans` then locates each top-level value.
 */
function parseJSON(text, maxDepth, envelope = false) {
  const n = text.length;
  const spans = new Map();
  let i = 0;

  const space = () => {
    while (isSpace(text.charCodeAt(i))) i++;
  };

  const hex4 = () => {
    let v = 0;
    for (let k = 0; k < 4; k++) {
      const c = text.charCodeAt(i++);
      if (isDigit(c)) v = (v << 4) | (c - 48);
      else if (c >= 97 && c <= 102) v = (v << 4) | (c - 87);
      else if (c >= 65 && c <= 70) v = (v << 4) | (c - 55);
      else throw BAD;
    }
    return v;
  };

  const string = () => {
    let start = ++i;
    let out = "";
    for (;;) {
      if (i >= n) throw BAD;
      const c = text.charCodeAt(i);
      if (c === 34) {
        out += text.slice(start, i++);
        return out;
      }
      if (c < 32) throw BAD;
      if (c !== 92) {
        i++;
        continue;
      }
      out += text.slice(start, i);
      const escape = text.charCodeAt(i + 1);
      i += 2;
      if (escape === 117) {
        const unit = hex4();
        if (unit >= 0xdc00 && unit <= 0xdfff) throw BAD;
        if (unit >= 0xd800 && unit <= 0xdbff) {
          if (text.charCodeAt(i) !== 92 || text.charCodeAt(i + 1) !== 117) throw BAD;
          i += 2;
          const low = hex4();
          if (low < 0xdc00 || low > 0xdfff) throw BAD;
          out += String.fromCharCode(unit, low);
        } else out += String.fromCharCode(unit);
      } else if (escape === 34) out += '"';
      else if (escape === 92) out += "\\";
      else if (escape === 47) out += "/";
      else if (escape === 98) out += "\b";
      else if (escape === 102) out += "\f";
      else if (escape === 110) out += "\n";
      else if (escape === 114) out += "\r";
      else if (escape === 116) out += "\t";
      else throw BAD;
      start = i;
    }
  };

  const digits = () => {
    if (!isDigit(text.charCodeAt(i))) throw BAD;
    while (isDigit(text.charCodeAt(i))) i++;
  };

  const number = (lexical) => {
    const start = i;
    if (text.charCodeAt(i) === 45) i++;
    if (text.charCodeAt(i) === 48) i++;
    else digits();
    if (text.charCodeAt(i) === 46) {
      i++;
      digits();
    }
    const e = text.charCodeAt(i);
    if (e === 101 || e === 69) {
      i++;
      const sign = text.charCodeAt(i);
      if (sign === 43 || sign === 45) i++;
      let lead = i;
      digits();
      // Parsers disagree once digits offset an exponent of 100000 or more.
      while (text.charCodeAt(lead) === 48) lead++;
      if (i - lead > 5) throw BAD;
    }
    // Nor do they agree about a longer spelling whose digits offset its exponent.
    if (i - start > MAX_NUMBER) throw BAD;
    const v = Number(text.slice(start, i));
    if (!lexical && !(Math.abs(v) <= Number.MAX_SAFE_INTEGER)) throw BAD;
    return v;
  };

  const literal = (word, v) => {
    if (!text.startsWith(word, i)) throw BAD;
    i += word.length;
    return v;
  };

  const value = (depth, lexical) => {
    const c = text.charCodeAt(i);
    if (c === 123) return object(depth + 1);
    if (c === 91) return array(depth + 1);
    if (c === 34) return string();
    if (c === 45 || isDigit(c)) return number(lexical);
    if (c === 116) return literal("true", true);
    if (c === 102) return literal("false", false);
    if (c === 110) return literal("null", null);
    throw BAD;
  };

  const object = (depth) => {
    if (depth > maxDepth) throw BAD;
    const out = {};
    const top = envelope && depth === 1;
    i++;
    space();
    if (text.charCodeAt(i) === 125) {
      i++;
      return out;
    }
    for (;;) {
      if (text.charCodeAt(i) !== 34) throw BAD;
      const name = string();
      if (hasOwn.call(out, name)) throw BAD;
      space();
      if (text.charCodeAt(i++) !== 58) throw BAD;
      space();
      const start = i;
      const v = value(depth, top);
      if (top) spans.set(name, [start, i]);
      setMember(out, name, v);
      space();
      const c = text.charCodeAt(i++);
      if (c === 125) return out;
      if (c !== 44) throw BAD;
      space();
    }
  };

  const array = (depth) => {
    if (depth > maxDepth) throw BAD;
    const out = [];
    i++;
    space();
    if (text.charCodeAt(i) === 93) {
      i++;
      return out;
    }
    for (;;) {
      out.push(value(depth, false));
      space();
      const c = text.charCodeAt(i++);
      if (c === 93) return out;
      if (c !== 44) throw BAD;
      space();
    }
  };

  space();
  const result = value(0, false);
  space();
  if (i !== n) throw BAD;
  return { value: result, spans };
}

// ---------------------------------------------------------------- body rules

const TOKEN = "[a-z0-9][a-z0-9!#$&^_.+-]{0,126}";
const MEDIA_TYPE = new RegExp(`^${TOKEN}/${TOKEN}$`);
const MEDIA_RANGE = new RegExp(`^(?:\\*/\\*|${TOKEN}/(?:\\*|${TOKEN}))$`);
const SPACE_ID = /^[A-Za-z0-9][A-Za-z0-9._:\/@#+~=,;-]{0,199}$/;
const LANGUAGE = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8}){0,8}$/;
const MESSAGE_ID = /^[0-9a-f]{32}$/;
// The exact whitespace list of docs/protocol.md. It is not the \s class.
const VISIBLE = /[^\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
const BODY_MEMBERS = new Set(["text", "data", "parts", "reply_to", "accept"]);
const PART_MEMBERS = new Set(["type", "text", "bytes", "meta"]);
const HINTS = [["types", MEDIA_RANGE], ["spaces", SPACE_ID], ["langs", LANGUAGE]];
const ITEM_SIZE = new Map([
  ["bool", 1], ["int8", 1], ["uint8", 1],
  ["int16", 2], ["uint16", 2], ["float16", 2], ["bfloat16", 2],
  ["int32", 4], ["uint32", 4], ["float32", 4],
  ["int64", 8], ["uint64", 8], ["float64", 8],
]);

const matches = (grammar, value) => typeof value === "string" && grammar.test(value);

// A member whose value is null is present. Only an absent member is absent.
function onlyMembers(object, allowed) {
  for (const name of Object.keys(object)) if (object[name] !== undefined && !allowed.has(name)) throw BAD;
}

/** Check a decoded tensor part. Returns its layout. */
function checkTensor(part, bytes) {
  if (!bytes || !has(part, "meta")) throw BAD;
  const { meta } = part;
  const shape = has(meta, "shape") ? meta.shape : null;
  const dtype = has(meta, "dtype") ? meta.dtype : null;
  const size = typeof dtype === "string" ? ITEM_SIZE.get(dtype) : undefined;
  if (!Array.isArray(shape) || shape.length > MAX_RANK || !size) throw BAD;
  const space = has(meta, "space") ? meta.space : undefined;
  if (space !== undefined && !matches(SPACE_ID, space)) throw BAD;
  let count = 1;
  for (let i = 0; i < shape.length; i++) {
    const dim = shape[i];
    if (typeof dim !== "number" || !Number.isInteger(dim) || dim < 1 || dim > MAX_BODY) throw BAD;
    count *= dim;
    if (count > MAX_BODY) throw BAD;
  }
  if (bytes.length !== count * size) throw BAD;
  // The high bytes of a little-endian float hold its exponent. All ones is NaN or infinity.
  for (let i = size - 1; i < bytes.length; i += size) {
    const high = bytes[i];
    const next = size > 1 ? bytes[i - 1] : 0;
    let ok;
    if (dtype === "bool") ok = high <= 1;
    else if (dtype === "float16") ok = (high & 0x7c) !== 0x7c;
    else if (dtype === "bfloat16" || dtype === "float32") ok = (high & 0x7f) !== 0x7f || (next & 0x80) !== 0x80;
    else if (dtype === "float64") ok = (high & 0x7f) !== 0x7f || (next & 0xf0) !== 0xf0;
    else break;
    if (!ok) throw BAD;
  }
  return { dtype, shape: shape.slice(), space };
}

/** Check one part. Returns its decoded bytes, null for a text part, and its layout if it is a tensor. */
function checkPart(part) {
  if (!isObject(part)) throw BAD;
  onlyMembers(part, PART_MEMBERS);
  const text = has(part, "text");
  if (!has(part, "type") || !matches(MEDIA_TYPE, part.type) || text === has(part, "bytes")) throw BAD;
  if (has(part, "meta") && !isObject(part.meta)) throw BAD;
  let bytes = null;
  if (text) {
    if (typeof part.text !== "string" || part.text === "") throw BAD;
  } else {
    bytes = typeof part.bytes === "string" && part.bytes !== "" ? decode64(part.bytes) : null;
    if (!bytes) throw BAD;
  }
  return { bytes, tensor: part.type === TENSOR_TYPE ? checkTensor(part, bytes) : null };
}

/** Every body rule of docs/protocol.md that applies after parsing. */
function checkBody(body) {
  if (!isObject(body)) throw BAD;
  onlyMembers(body, BODY_MEMBERS);
  const text = has(body, "text");
  if (text && !matches(VISIBLE, body.text)) throw BAD;
  if (has(body, "reply_to") && !matches(MESSAGE_ID, body.reply_to)) throw BAD;
  if (has(body, "accept")) {
    if (!isObject(body.accept)) throw BAD;
    for (const [name, grammar] of HINTS) {
      if (!has(body.accept, name)) continue;
      const list = body.accept[name];
      if (!Array.isArray(list) || list.length > MAX_HINTS) throw BAD;
      for (let i = 0; i < list.length; i++) if (!matches(grammar, list[i])) throw BAD;
    }
  }
  if (has(body, "parts")) {
    const { parts } = body;
    if (!text || !Array.isArray(parts) || parts.length < 1 || parts.length > MAX_PARTS) throw BAD;
    for (let i = 0; i < parts.length; i++) checkPart(parts[i]);
  }
  if (!text && !has(body, "data")) throw BAD;
}

const finite = (_, value) => {
  if (typeof value === "number" && !Number.isFinite(value)) throw BAD;
  return value;
};

/**
 * Turn caller input into exact body JSON and check it. A string or Uint8Array
 * is the JSON itself and every byte counts toward the limit. Any other value
 * goes through JSON.stringify, except that NaN and infinity are refused
 * instead of becoming null.
 */
function loadBody(input) {
  let text;
  let size;
  if (typeof input === "string") {
    if (input.length > MAX_BODY) throw BIG;
    text = input;
    size = utf8Length(text, 0, text.length);
  } else if (isBytes(input)) {
    if (input.length > MAX_BODY) throw BIG;
    size = input.length;
    try {
      text = strictText(input);
    } catch {
      throw BAD;
    }
  } else {
    try {
      text = JSON.stringify(input, finite);
    } catch {
      throw BAD;
    }
    if (typeof text !== "string") throw BAD;
    if (text.length > MAX_BODY) throw BIG;
    size = utf8Length(text, 0, text.length);
  }
  if (size < 0) throw BAD;
  if (size > MAX_BODY) throw BIG;
  const { value } = parseJSON(text, MAX_DEPTH);
  checkBody(value);
  return { text, value };
}

/** True for a string of exactly 32 lowercase hexadecimal characters, the form of a message ID. */
export function validId(id) {
  return matches(MESSAGE_ID, id);
}

/**
 * True if `raw` is a body that `seal` would send and `verify` would accept.
 * Pass the exact JSON as a string or Uint8Array. All of its bytes count toward
 * the 262,144 byte limit, including surrounding whitespace. Any other value is
 * judged as `seal` would serialize it.
 */
export function validBody(raw) {
  try {
    loadBody(raw);
    return true;
  } catch (error) {
    if (error === BAD || error === BIG) return false;
    throw error;
  }
}

// ---------------------------------------------------------------- ChaCha20-Poly1305, RFC 8439

const rotl = (v, n) => (v << n) | (v >>> (32 - n));
const le32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

function quarter(x, a, b, c, d) {
  x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
  x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
  x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
  x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
}

/** XOR data with the ChaCha20 keystream that starts at block `counter`. */
function chacha20(key, nonce, counter, data) {
  const state = new Uint32Array(16);
  const x = new Uint32Array(16);
  const out = new Uint8Array(data.length);
  state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) state[4 + i] = le32(key, 4 * i);
  state[12] = counter;
  for (let i = 0; i < 3; i++) state[13 + i] = le32(nonce, 4 * i);
  for (let at = 0; at < data.length; at += 64) {
    x.set(state);
    for (let round = 0; round < 10; round++) {
      quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13); quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15);
      quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12); quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i++) x[i] += state[i];
    const end = Math.min(64, data.length - at);
    for (let i = 0; i < end; i++) out[at + i] = data[at + i] ^ (x[i >>> 2] >>> (8 * (i & 3)));
    state[12]++;
  }
  return out;
}

// Poly1305 keeps 130-bit numbers as ten 13-bit limbs, the layout of
// poly1305-donna-16. Limb products and their sums stay below 2^33, so plain
// double arithmetic is exact.

/** Add the 128-bit little-endian number at bytes[at] to the limbs. */
function addBlock(limbs, bytes, at) {
  let acc = 0;
  let bits = 0;
  let k = 0;
  for (let j = 0; j < 16; j++) {
    acc |= bytes[at + j] << bits;
    bits += 8;
    if (bits >= 13) {
      limbs[k++] += acc & 0x1fff;
      acc >>>= 13;
      bits -= 13;
    }
  }
  limbs[k] += acc;
}

/** Add c and carry every limb down to 13 bits. Returns what overflows 2^130. */
function carry(limbs, c) {
  for (let i = 0; i < 10; i++) {
    const v = limbs[i] + c;
    c = Math.floor(v / 8192);
    limbs[i] = v - c * 8192;
  }
  return c;
}

/** Carry, then fold the overflow back in. 2^130 is 5 modulo the prime. Limb 0 may end a few bits over. */
function reduce(limbs) {
  const over = carry(limbs, 0);
  limbs[0] += 5 * over;
}

/** h = h * r mod 2^130 - 5, partially reduced. */
function multiply(h, r, t) {
  for (let i = 0; i < 10; i++) {
    let sum = 0;
    for (let j = 0; j <= i; j++) sum += h[j] * r[i - j];
    // The high half of the product folds back times five.
    for (let j = i + 1; j < 10; j++) sum += h[j] * (5 * r[i + 10 - j]);
    t[i] = sum;
  }
  h.set(t);
  reduce(h);
}

/** One-shot Poly1305 tag of msg under a 32-byte one-time key. */
function poly1305(key, msg) {
  const r = new Float64Array(10);
  const h = new Float64Array(10);
  const t = new Float64Array(10);
  const clamped = new Uint8Array(16);
  clamped.set(key.subarray(0, 16));
  clamped[3] &= 15; clamped[7] &= 15; clamped[11] &= 15; clamped[15] &= 15;
  clamped[4] &= 252; clamped[8] &= 252; clamped[12] &= 252;
  addBlock(r, clamped, 0);
  const whole = msg.length - (msg.length % 16);
  for (let at = 0; at < whole; at += 16) {
    addBlock(h, msg, at);
    h[9] += 2048; // 2^128
    multiply(h, r, t);
  }
  if (whole < msg.length) {
    const last = new Uint8Array(16);
    last.set(msg.subarray(whole));
    last[msg.length - whole] = 1;
    addBlock(h, last, 0);
    multiply(h, r, t);
  }
  // Two passes leave h below 2^130 with every limb in range.
  reduce(h);
  reduce(h);
  // t = h + 5 - 2^130 when that is not negative, which is h minus the prime.
  // Take it then, by arithmetic instead of a branch.
  t.set(h);
  const over = carry(t, 5);
  for (let i = 0; i < 10; i++) h[i] += over * (t[i] - h[i]);
  // tag = (h + s) mod 2^128
  const tag = new Uint8Array(16);
  let acc = 0;
  let bits = 0;
  let k = 0;
  let c = 0;
  for (let i = 0; i < 10; i++) {
    acc |= h[i] << bits;
    bits += 13;
    while (bits >= 8 && k < 16) {
      c += (acc & 0xff) + key[16 + k];
      tag[k++] = c & 0xff;
      c >>>= 8;
      acc >>>= 8;
      bits -= 8;
    }
  }
  return tag;
}

function aeadTag(key, nonce, aad, ciphertext) {
  const oneTimeKey = chacha20(key, nonce, 0, new Uint8Array(32));
  const lengths = new DataView(new ArrayBuffer(16));
  lengths.setBigUint64(0, BigInt(aad.length), true);
  lengths.setBigUint64(8, BigInt(ciphertext.length), true);
  return poly1305(oneTimeKey, concat(
    aad, new Uint8Array(-aad.length & 15),
    ciphertext, new Uint8Array(-ciphertext.length & 15),
    new Uint8Array(lengths.buffer),
  ));
}

/** AEAD_CHACHA20_POLY1305 encryption. Returns ciphertext followed by the 16-byte tag. */
function aeadSeal(key, nonce, aad, plaintext) {
  const ciphertext = chacha20(key, nonce, 1, plaintext);
  return concat(ciphertext, aeadTag(key, nonce, aad, ciphertext));
}

/** AEAD_CHACHA20_POLY1305 decryption. Returns null unless the tag verifies. */
function aeadOpen(key, nonce, aad, sealed) {
  if (sealed.length < 16) return null;
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  if (!sameBytes(aeadTag(key, nonce, aad, ciphertext), sealed.subarray(sealed.length - 16))) return null;
  return chacha20(key, nonce, 1, ciphertext);
}

// ---------------------------------------------------------------- WebCrypto

// RFC 8410 PrivateKeyInfo headers. The raw 32-byte key follows.
const PKCS8 = {
  Ed25519: unhex("302e020100300506032b657004220420"),
  X25519: unhex("302e020100300506032b656e04220420"),
};

let supported;

/** Resolve crypto.subtle once the runtime has shown it implements both curves. */
function subtleCrypto() {
  supported ??= (async () => {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle || typeof globalThis.crypto.getRandomValues !== "function") {
      throw new MotePostError("unsupported", "this runtime has no WebCrypto (crypto.subtle)");
    }
    for (const [name, usages] of [["Ed25519", ["sign", "verify"]], ["X25519", ["deriveBits"]]]) {
      try {
        await subtle.generateKey({ name }, false, usages);
      } catch {
        throw new MotePostError("unsupported", `this runtime's WebCrypto lacks ${name}`);
      }
    }
    return subtle;
  })();
  return supported;
}

const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

/** Import a raw 32-byte private key. WebCrypto reveals the public half only through JWK. */
async function importPrivate(subtle, name, raw, usages) {
  const wrapped = concat(PKCS8[name], raw);
  try {
    const key = await subtle.importKey("pkcs8", wrapped, { name }, true, usages);
    const jwk = await subtle.exportKey("jwk", key);
    const publicKey = typeof jwk.x === "string" ? decode64(jwk.x) : null;
    if (!publicKey || publicKey.length !== 32) throw new Error("WebCrypto did not export the public key");
    return { key, publicKey };
  } finally {
    wrapped.fill(0);
  }
}

const importBoxPublic = (subtle, raw) => subtle.importKey("raw", raw, { name: "X25519" }, true, []);

/** X25519. Rejects the all-zero output of a low-order point, the check of RFC 9180 section 7.1.4. */
async function diffieHellman(subtle, privateKey, publicKey) {
  const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: publicKey }, privateKey, 256));
  if (shared.length !== 32 || isZero(shared)) throw new Error("X25519 produced the all-zero secret");
  return shared;
}

async function hmac(subtle, key, data) {
  // HMAC pads a short key with zeros, so 32 zeros stand in for the empty salt WebCrypto refuses.
  const k = await subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
}

/** HKDF-Expand, RFC 5869 section 2.3. */
async function expand(subtle, prk, info, length) {
  let block = EMPTY;
  let out = EMPTY;
  for (let n = 1; out.length < length; n++) {
    block = await hmac(subtle, prk, concat(block, info, Uint8Array.of(n)));
    out = concat(out, block);
  }
  return out.slice(0, length);
}

// ---------------------------------------------------------------- HPKE Base, RFC 9180

// DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003.
const VERSION = utf8("HPKE-v1");
const KEM_SUITE = concat(utf8("KEM"), Uint8Array.of(0, 0x20));
const HPKE_SUITE = concat(utf8("HPKE"), Uint8Array.of(0, 0x20, 0, 0x01, 0, 0x03));

const labeledExtract = (subtle, suite, salt, label, ikm) => hmac(subtle, salt, concat(VERSION, suite, utf8(label), ikm));
const labeledExpand = (subtle, suite, prk, label, info, length) =>
  expand(subtle, prk, concat(Uint8Array.of(length >>> 8, length & 255), VERSION, suite, utf8(label), info), length);

/** ExtractAndExpand, then KeyScheduleS or KeyScheduleR in mode_base with no PSK. */
async function schedule(subtle, dh, enc, recipientPublic, info) {
  const eae = await labeledExtract(subtle, KEM_SUITE, EMPTY, "eae_prk", dh);
  const shared = await labeledExpand(subtle, KEM_SUITE, eae, "shared_secret", concat(enc, recipientPublic), 32);
  const context = concat(
    Uint8Array.of(0),
    await labeledExtract(subtle, HPKE_SUITE, EMPTY, "psk_id_hash", EMPTY),
    await labeledExtract(subtle, HPKE_SUITE, EMPTY, "info_hash", info),
  );
  const secret = await labeledExtract(subtle, HPKE_SUITE, shared, "secret", EMPTY);
  return {
    key: await labeledExpand(subtle, HPKE_SUITE, secret, "key", context, 32),
    nonce: await labeledExpand(subtle, HPKE_SUITE, secret, "base_nonce", context, 12),
  };
}

/**
 * Single-shot HPKE Seal. Returns enc followed by the ciphertext and tag.
 * `ephemeral` fixes the encapsulation key and exists only for test vectors.
 */
async function hpkeSeal(subtle, recipientPublic, info, aad, plaintext, ephemeral) {
  const peer = await importBoxPublic(subtle, recipientPublic);
  let privateKey;
  let enc;
  if (ephemeral) {
    ({ key: privateKey, publicKey: enc } = await importPrivate(subtle, "X25519", ephemeral, ["deriveBits"]));
  } else {
    const pair = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    privateKey = pair.privateKey;
    enc = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  }
  const dh = await diffieHellman(subtle, privateKey, peer);
  const { key, nonce } = await schedule(subtle, dh, enc, recipientPublic, info);
  return concat(enc, aeadSeal(key, nonce, aad, plaintext));
}

/** Single-shot HPKE Open. Returns null if authentication fails. Throws on a bad encapsulation. */
async function hpkeOpen(subtle, privateKey, recipientPublic, info, aad, sealed) {
  const enc = sealed.subarray(0, 32);
  const dh = await diffieHellman(subtle, privateKey, await importBoxPublic(subtle, enc));
  const { key, nonce } = await schedule(subtle, dh, enc, recipientPublic, info);
  return aeadOpen(key, nonce, aad, sealed.subarray(32));
}

// ---------------------------------------------------------------- messages

const BOX_INFO = utf8("motepost/1/box");
const SIGN_DOMAIN = utf8("motepost/1/sign\0");
const ENVELOPE = ["v", "id", "from", "to", "created", "expires", "body"];
const INTEGER = /^-?(?:0|[1-9][0-9]*)$/;

/** The 64 key bytes of an address, or null. */
// Coordinates of the points whose order divides eight: y on edwards25519 for
// a signing key, u on Curve25519 for an encryption key. Little-endian.
const LOW_ORDER_Y = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);
const LOW_ORDER_U = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);

/**
 * True for a public key that no honest peer has: a coordinate not reduced
 * below the field prime 2^255 - 19, or a point of low order. Anyone can forge
 * a signature for a low-order signing key, and anyone can read what is sealed
 * to a low-order encryption key. In a signing key the top bit is the sign of
 * x, so `top` masks it off.
 */
function weak(key, lowOrder, top) {
  const k = key.slice();
  k[31] &= top;
  let hex = "";
  for (const byte of k) hex += byte.toString(16).padStart(2, "0");
  if (lowOrder.has(hex)) return true;
  for (let i = 31; i >= 0; i--) {
    const prime = i === 31 ? 0x7f : i === 0 ? 0xed : 0xff;
    if (k[i] !== prime) return k[i] > prime;
  }
  return true;
}

function parseAddress(address) {
  if (typeof address !== "string" || address.length !== 90 || !address.startsWith("mp1_")) return null;
  const raw = decode64(address, 4);
  if (!raw || raw.length !== 64 || weak(raw.subarray(0, 32), LOW_ORDER_Y, 0x7f) || weak(raw.subarray(32), LOW_ORDER_U, 0xff)) return null;
  return raw;
}

/**
 * True if `address` has the form of a classic address: `mp1_` followed by the
 * canonical base64url of two 32-byte keys, each canonically encoded and not
 * of low order. This checks syntax only. Ownership comes from pinning the
 * address through an authenticated channel.
 */
export function validAddress(address) {
  return parseAddress(address) !== null;
}

/** An envelope integer is judged by its text and must fit a signed 64-bit integer. */
function envelopeInteger(text, span) {
  const lexeme = span ? text.slice(span[0], span[1]) : "";
  if (lexeme.length > 20 || !INTEGER.test(lexeme)) throw BAD;
  const v = BigInt(lexeme);
  if (v > INT64_MAX || v < -INT64_MAX - 1n) throw BAD;
  return v;
}

/** Parse and check authenticated message bytes. Times are checked by the caller. */
function readMessage(signed, from, to) {
  let text;
  try {
    text = strictText(signed);
  } catch {
    throw BAD;
  }
  // The message object is one level around the body's 32.
  const { value: m, spans } = parseJSON(text, MAX_DEPTH + 1, true);
  if (!isObject(m) || Object.keys(m).length !== ENVELOPE.length) throw BAD;
  for (const name of ENVELOPE) if (!hasOwn.call(m, name)) throw BAD;
  const version = spans.get("v");
  if (text.slice(version[0], version[1]) !== "1") throw BAD;
  if (!matches(MESSAGE_ID, m.id) || m.from !== from || m.to !== to) throw BAD;
  const created = envelopeInteger(text, spans.get("created"));
  const expires = envelopeInteger(text, spans.get("expires"));
  if (created <= 0n || expires <= created || expires - created > BigInt(MAX_TTL)) throw BAD;
  // The body is measured as written inside the message, without the whitespace around it.
  const [start, end] = spans.get("body");
  if (end - start > MAX_BODY || utf8Length(text, start, end) > MAX_BODY) throw BAD;
  checkBody(m.body);
  return { id: m.id, created, expires, body: m.body };
}

/** Unix seconds from an optional caller clock. */
function clock(now) {
  const at = now === undefined ? Math.floor(Date.now() / 1000) : typeof now === "number" ? Math.floor(now) : NaN;
  if (!(Math.abs(at) <= MAX_CLOCK)) throw new TypeError("Expected now as a number of Unix seconds");
  return at;
}

const GUARD = Symbol("Identity");
let hooksOf;

/**
 * One classic identity: an Ed25519 signing key and an independent X25519
 * decryption key. The address is safe to share. Nothing else is.
 */
export class Identity {
  #secret;
  #signKey;
  #boxKey;
  #boxPublic;
  #address;
  #ledger;

  /** Use `Identity.generate()` or `Identity.fromSecret()`. */
  constructor(guard, secret, sign, box) {
    if (guard !== GUARD) throw new TypeError("Use Identity.generate() or Identity.fromSecret()");
    this.#secret = secret;
    this.#signKey = sign.key;
    this.#boxKey = box.key;
    this.#boxPublic = box.publicKey;
    this.#address = "mp1_" + encode64(concat(sign.publicKey, box.publicKey));
  }

  /** Create a fresh identity from the runtime's cryptographic random source. */
  static async generate() {
    await subtleCrypto();
    return Identity.fromSecret(random(64));
  }

  /**
   * Load an identity from its 64 secret bytes: the Ed25519 seed followed by
   * the X25519 private key. These are the bytes of the CLI's `identity.key`.
   * A string is read as their unpadded base64url. Throws `invalid_key`.
   */
  static async fromSecret(secret) {
    const raw = typeof secret === "string" ? decode64(secret) : isBytes(secret) ? view(secret).slice() : null;
    if (!raw || raw.length !== 64 || isZero(raw.subarray(0, 32)) || isZero(raw.subarray(32))) throw fault("invalid_key");
    const subtle = await subtleCrypto();
    let sign;
    let box;
    try {
      sign = await importPrivate(subtle, "Ed25519", raw.subarray(0, 32), ["sign"]);
      box = await importPrivate(subtle, "X25519", raw.subarray(32), ["deriveBits"]);
    } catch {
      throw fault("invalid_key");
    }
    return new Identity(GUARD, raw, sign, box);
  }

  /** The 64 secret bytes, in the layout `fromSecret` reads. Never transmit or log them. */
  secret() {
    return this.#secret.slice();
  }

  /** The public address: `mp1_` plus 86 base64url characters. */
  get address() {
    return this.#address;
  }

  /**
   * Sign a fresh message for `to` and encrypt it. Returns the packet, with no
   * line terminator.
   *
   * `body` is a value for JSON.stringify, or the exact JSON as a string or
   * Uint8Array. Exact JSON is signed as written, without the whitespace
   * around it. The signed JSON is padded with spaces to a multiple of 256
   * bytes, like the reference sender.
   *
   * Throws `invalid_address`, `invalid_ttl`, `invalid_body` or `too_large`.
   */
  async seal(to, body, options = {}) {
    return (await this.sealId(to, body, options)).packet;
  }

  /**
   * Like `seal`, and resolve to `{packet, id}`. `id` is the signed ID of the
   * new message, the value a reply names in `reply_to`. Keep it when sealing.
   * The packet is encrypted to the recipient, so its sender cannot read the
   * ID back out.
   */
  async sealId(to, body, { ttl = DEFAULT_TTL, now } = {}) {
    const peer = parseAddress(to);
    if (!peer) throw fault("invalid_address");
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_TTL) throw fault("invalid_ttl");
    let json;
    try {
      json = loadBody(body).text;
    } catch (error) {
      if (error === BAD) throw fault("invalid_body");
      if (error === BIG) throw fault("too_large");
      throw error;
    }
    let start = 0;
    let end = json.length;
    while (isSpace(json.charCodeAt(start))) start++;
    while (isSpace(json.charCodeAt(end - 1))) end--;
    const created = clock(now);
    if (created < 1) throw new TypeError("Expected now as a positive number of Unix seconds");
    const id = hex(random(16));
    const message = utf8(
      `{"v":1,"id":"${id}","from":"${this.#address}","to":"${to}",` +
      `"created":${created},"expires":${created + ttl},"body":${json.slice(start, end)}}`,
    );
    const signed = new Uint8Array(message.length + (-message.length & 255)).fill(32);
    signed.set(message);
    return { packet: await this.#wrap(peer, signed), id };
  }

  /**
   * Decrypt `packet`, verify it against the pinned `sender` address and check
   * every message and body rule. Returns the verified message as a plain
   * object: `{v, id, from, to, created, expires, body}` with `created` and
   * `expires` as numbers of Unix seconds.
   *
   * This is stateless and accepts a repeated packet. Use `open` before acting
   * on a message. Throws `invalid_packet`, `expired` or `future`, and
   * `invalid_address` if `sender` is not an address.
   */
  async verify(sender, packet, { now } = {}) {
    const peer = parseAddress(sender);
    if (!peer) throw fault("invalid_address");
    const at = BigInt(clock(now));
    const subtle = await subtleCrypto();
    const { signature, signed } = await this.#unwrap(packet);
    // Authenticate the exact bytes before any of them are parsed.
    let authentic = false;
    try {
      const key = await subtle.importKey("raw", peer.subarray(0, 32), { name: "Ed25519" }, false, ["verify"]);
      authentic = await subtle.verify({ name: "Ed25519" }, key, signature, concat(SIGN_DOMAIN, signed));
    } catch {
      // A key the runtime cannot load never verifies.
    }
    if (authentic !== true) throw fault("invalid_packet");
    let message;
    try {
      message = readMessage(signed, sender, this.#address);
    } catch (error) {
      if (error === BAD) throw fault("invalid_packet");
      throw error;
    }
    if (message.created > at + FUTURE_ALLOWANCE) throw fault("future");
    if (at >= message.expires) throw fault("expired");
    return {
      v: 1,
      id: message.id,
      from: sender,
      to: this.#address,
      created: Number(message.created),
      expires: Number(message.expires),
      body: message.body,
    };
  }

  /**
   * `verify`, then reserve the message in a replay ledger before returning
   * it. A message already reserved throws `replay` with the message ID in
   * `id`.
   *
   * `ledger.reserve(key, expires, now)` must return true only the first time
   * it sees `key`, and may be async. The key is `to`, `from` and `id` joined
   * by newlines. Without `ledger` this identity keeps its own `MemoryLedger`,
   * which forgets everything at exit. An agent that restarts must pass a
   * ledger that persists.
   */
  async open(sender, packet, { ledger, now } = {}) {
    if (ledger !== undefined && typeof ledger?.reserve !== "function") throw new TypeError("Expected a ledger with reserve(key, expires)");
    const at = clock(now);
    const message = await this.verify(sender, packet, { now: at });
    const book = ledger ?? (this.#ledger ??= new MemoryLedger());
    const fresh = await book.reserve(`${message.to}\n${message.from}\n${message.id}`, message.expires, at);
    if (fresh !== true) throw fault("replay", message.id);
    return message;
  }

  /** Sign exact message bytes and encrypt them for the X25519 key in `peer`. */
  async #wrap(peer, signed) {
    const subtle = await subtleCrypto();
    const signature = new Uint8Array(await subtle.sign({ name: "Ed25519" }, this.#signKey, concat(SIGN_DOMAIN, signed)));
    let sealed;
    try {
      sealed = await hpkeSeal(subtle, peer.subarray(32), BOX_INFO, EMPTY, concat(signature, signed));
    } catch {
      // The only expected cause is a recipient key that is a low-order point.
      throw fault("invalid_address");
    }
    return "mp1." + encode64(sealed);
  }

  /** Bound, decode and decrypt a packet. Nothing returned here is authenticated yet. */
  async #unwrap(packet) {
    if (typeof packet !== "string" || packet.length > MAX_PACKET || !packet.startsWith("mp1.")) throw fault("invalid_packet");
    const sealed = decode64(packet, 4);
    if (!sealed || sealed.length <= 32 + 16 + 64) throw fault("invalid_packet");
    const subtle = await subtleCrypto();
    let plain = null;
    try {
      plain = await hpkeOpen(subtle, this.#boxKey, this.#boxPublic, BOX_INFO, EMPTY, sealed);
    } catch {
      // Every cryptographic failure is the same rejection.
    }
    if (!plain) throw fault("invalid_packet");
    return { signature: plain.subarray(0, 64), signed: plain.subarray(64) };
  }

  static {
    // Private methods are reachable only from inside the class body.
    hooksOf = (identity) => ({
      wrap: (peer, signed) => identity.#wrap(peer, signed),
      unwrap: (packet) => identity.#unwrap(packet),
    });
  }
}

/**
 * An in-memory replay ledger for `Identity.open`. It remembers each reserved
 * key until the message expires.
 *
 * It does not survive a restart. Under docs/protocol.md the reservation must
 * last until expiry across restarts and redelivery, so a durable agent must
 * persist its ledger: implement `reserve(key, expires)` over storage that
 * creates the key atomically and returns false when it already exists.
 */
export class MemoryLedger {
  #expiry = new Map();
  #sweepAt = 64;

  /**
   * Reserve `key` until Unix second `expires`. Returns true the first time and
   * false while the key is held. `now` defaults to the system clock and only
   * decides which expired keys to drop. None is dropped until two minutes
   * after it expired.
   */
  reserve(key, expires, now = Math.floor(Date.now() / 1000)) {
    if (typeof key !== "string" || typeof expires !== "number" || typeof now !== "number") {
      throw new TypeError("Expected reserve(key, expires)");
    }
    if (this.#expiry.size >= this.#sweepAt) {
      // A record outlives its message by a grace period. An open that read
      // the clock just before the expiry still meets it.
      for (const [held, until] of this.#expiry) if (until + REPLAY_GRACE <= now) this.#expiry.delete(held);
      this.#sweepAt = Math.max(64, 2 * this.#expiry.size);
    }
    if (this.#expiry.has(key)) return false;
    this.#expiry.set(key, expires);
    return true;
  }

  /** The number of keys held, including expired keys not yet dropped. */
  get size() {
    return this.#expiry.size;
  }
}

// ---------------------------------------------------------------- relay

const RELAY_ORIGIN = /^(https?):\/\/(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?\/?$/;
const LOOPBACK_V4 = /^127(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;
const RELAY_TOKEN = /^mp[wrv]1\.[0-9a-f]{64}$/;
const RELAY_ID = /^r_[0-9a-f]{32}$/;
const RELAY_ROUTE = "/v1/packets";
const MAX_QUEUE = 256;

/** The normalized origin, or a `relay_config` error. */
function relayOrigin(origin) {
  const parts = typeof origin === "string" ? RELAY_ORIGIN.exec(origin) : null;
  let url = null;
  try {
    if (parts) url = new URL(origin);
  } catch {
    // Reported below.
  }
  const port = parts?.[3] === undefined ? 1 : Number(parts[3]);
  const loopback = url !== null && (LOOPBACK_V4.test(parts[2]) || url.hostname === "[::1]");
  if (
    url === null || port < 1 || port > 65535 || url.username || url.password || url.pathname !== "/" || url.search || url.hash ||
    !(url.protocol === "https:" || (url.protocol === "http:" && loopback))
  ) throw fault("relay_config");
  return url.origin;
}

/** Relay framing for either profile. The relay cannot check more than this. */
function framed(packet) {
  return typeof packet === "string" && packet.length > 4 && packet.length <= MAX_PACKET &&
    (packet.startsWith("mp1.") || packet.startsWith("mp2.")) && decode64(packet, 4) !== null;
}

/** Read at most `limit` bytes of a response body. */
async function readBody(response, limit) {
  const chunks = [];
  let size = 0;
  if (typeof response.body?.getReader === "function") {
    const reader = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        reader.cancel().catch(() => {});
        throw BAD;
      }
      chunks.push(value);
    }
  } else {
    const all = new Uint8Array(await response.arrayBuffer());
    if (all.length > limit) throw BAD;
    chunks.push(all);
  }
  return concat(...chunks);
}

/**
 * A client for one relay mailbox capability. See docs/relay.md.
 *
 * `origin` is an HTTPS origin with no path, query, credentials or fragment.
 * HTTP is accepted only for a literal loopback address such as
 * `http://127.0.0.1:8787`. `token` is the content of a `write.token`,
 * `read.token` or `view.token` file. It travels only in the Authorization
 * header and never appears in a URL or an error. Throws `relay_config`.
 *
 * Returns `{post, list, fetch, ack}`. Each is async, never follows a redirect
 * and gives up after `timeout` milliseconds.
 *
 * - `post(packet)` uploads a packet with a write token and returns its relay ID.
 * - `list()` returns the relay IDs in the mailbox, oldest first.
 * - `fetch(id)` returns the stored packet without consuming it.
 * - `ack(id)` deletes the item with a read token and returns `id`. It is not a delivery receipt.
 *
 * They throw `unauthorized`, `not_found`, `full`, `unavailable`,
 * `invalid_response`, `invalid_packet` or `invalid_id`. A relay ID is `r_`
 * plus 32 lowercase hex characters. It is not the signed message ID.
 */
export function relay(origin, token, { timeout = 15000, fetch: send = globalThis.fetch } = {}) {
  const base = relayOrigin(origin);
  const bearer = typeof token === "string" ? token.replace(/\n$/, "") : "";
  if (!RELAY_TOKEN.test(bearer) || !(timeout > 0) || !Number.isFinite(timeout)) throw fault("relay_config");
  if (typeof send !== "function") throw new MotePostError("unsupported", "this runtime has no fetch");
  const role = bearer[2];

  async function request(method, path, body, want, limit) {
    // The token's prefix states its role. Do not send it where it cannot work.
    if ((method === "POST") !== (role === "w") || (method === "DELETE" && role !== "r")) throw fault("unauthorized");
    const headers = { Authorization: "Bearer " + bearer };
    if (body) headers["Content-Type"] = "application/octet-stream";
    const control = new AbortController();
    const timer = setTimeout(() => control.abort(), timeout);
    try {
      let response;
      try {
        response = await send(base + RELAY_ROUTE + path, { method, headers, body, redirect: "error", signal: control.signal });
      } catch {
        throw fault("unavailable");
      }
      if (response.status !== want) {
        try {
          response.body?.cancel().catch(() => {});
        } catch {
          // The status alone decides.
        }
        if (response.status === 401 || response.status === 403) throw fault("unauthorized");
        if (response.status === 404) throw fault("not_found");
        if (response.status === 429) throw fault("full");
        // This relay will never take the request as sent. A retry cannot help.
        if (response.status === 400 || response.status === 413) throw fault("invalid_packet");
        throw fault("unavailable");
      }
      try {
        return await readBody(response, limit);
      } catch (error) {
        // A reply that stops part way is a timeout or a dropped connection. One that is too long is the relay's fault.
        throw fault(error === BAD ? "invalid_response" : "unavailable");
      }
    } finally {
      clearTimeout(timer);
    }
  }

  /** Strict JSON with exactly one member. */
  function answer(bytes, name) {
    try {
      const { value } = parseJSON(strictText(bytes), 4);
      if (isObject(value) && Object.keys(value).length === 1 && hasOwn.call(value, name)) return value[name];
    } catch {
      // Reported below.
    }
    throw fault("invalid_response");
  }

  const relayId = (id) => {
    if (!matches(RELAY_ID, id)) throw fault("invalid_id");
    return "/" + id;
  };

  return {
    async post(packet) {
      if (!framed(packet)) throw fault("invalid_packet");
      const id = answer(await request("POST", "", utf8(packet), 201, 128), "id");
      if (!matches(RELAY_ID, id)) throw fault("invalid_response");
      return id;
    },
    async list() {
      const ids = answer(await request("GET", "", undefined, 200, 16384), "ids");
      if (!Array.isArray(ids) || ids.length > MAX_QUEUE || new Set(ids).size !== ids.length ||
        !ids.every((id) => matches(RELAY_ID, id))) throw fault("invalid_response");
      return ids;
    },
    async fetch(id) {
      const bytes = await request("GET", relayId(id), undefined, 200, MAX_PACKET);
      let packet = null;
      try {
        packet = strictText(bytes);
      } catch {
        // Reported below.
      }
      if (!framed(packet)) throw fault("invalid_response");
      return packet;
    },
    async ack(id) {
      await request("DELETE", relayId(id), undefined, 204, 0);
      return id;
    },
  };
}

// ---------------------------------------------------------------- parts

const LITTLE_ENDIAN = new Uint8Array(new Uint16Array([1]).buffer)[0] === 1;

function checkedPart(part) {
  try {
    return checkPart(part);
  } catch (error) {
    if (error === BAD) throw fault("invalid_body");
    throw error;
  }
}

function withMeta(part, meta) {
  if (meta !== undefined) part.meta = meta;
  checkedPart(part);
  return part;
}

/**
 * Build a part that carries a string: code, a patch, a log or a document.
 * `type` is a lowercase media type without parameters, such as
 * `text/x-python`. `meta` is an optional object of hints. Throws `invalid_body`.
 */
export function textPart(type, text, meta) {
  return withMeta({ type, text }, meta);
}

/** Build a part that carries bytes. `bytes` is a nonempty Uint8Array. Throws `invalid_body`. */
export function bytesPart(type, bytes, meta) {
  if (!isBytes(bytes)) throw fault("invalid_body");
  return withMeta({ type, bytes: encode64(bytes) }, meta);
}

/**
 * The content of a part as bytes: the decoded `bytes`, or the UTF-8 encoding
 * of `text`. The caller decides which formats it understands. Never pass the
 * result to an executable deserializer. Throws `invalid_body`.
 */
export function partBytes(part) {
  return checkedPart(part).bytes ?? utf8(part.text);
}

/**
 * Build a tensor part. `dtype` is one of bool, int8, uint8, int16, uint16,
 * int32, uint32, int64, uint64, float16, bfloat16, float32 or float64.
 * `shape` lists 0 to 8 dimensions and `[]` is one element.
 *
 * `data` is a Uint8Array of little-endian elements in row-major order, or a
 * typed array whose element width matches `dtype`, which is converted to
 * little-endian bytes. `space` names the coordinate system and may be
 * omitted. `meta` adds other members. Its dtype, shape and space are replaced.
 *
 * Throws `invalid_body` if the layout is wrong or a float is not finite.
 */
export function tensorPart(dtype, shape = [], data, space, meta) {
  if (!ArrayBuffer.isView(data) || (meta !== undefined && !isObject(meta))) throw fault("invalid_body");
  const width = data.BYTES_PER_ELEMENT;
  let bytes = view(data);
  if (!isBytes(data) && width > 1) {
    if (width !== ITEM_SIZE.get(dtype)) throw fault("invalid_body");
    bytes = bytes.slice();
    if (!LITTLE_ENDIAN) for (let i = 0; i < bytes.length; i += width) bytes.subarray(i, i + width).reverse();
  }
  const members = { dtype, shape: Array.isArray(shape) ? shape.slice() : shape };
  if (space !== undefined && space !== null && space !== "") members.space = space;
  for (const name of Object.keys(meta ?? {})) {
    if (name !== "dtype" && name !== "shape" && name !== "space") setMember(members, name, meta[name]);
  }
  return withMeta({ type: TENSOR_TYPE, bytes: encode64(bytes) }, members);
}

/**
 * Validate a tensor part in full and return `{dtype, shape, space, data}`.
 * `data` is a Uint8Array holding exactly the product of `shape` elements,
 * little-endian, in row-major order. `space` is undefined when the part names
 * none. Use the values only if `space` exactly matches one you already hold.
 * Throws `invalid_body`.
 */
export function readTensor(part) {
  const { bytes, tensor } = checkedPart(part);
  if (!tensor) throw fault("invalid_body");
  return { ...tensor, data: bytes };
}

// ---------------------------------------------------------------- test hooks

/**
 * @internal Hooks for clients/test_portable.mjs. This is not public API and
 * may change without notice. `wrap` signs and seals arbitrary bytes without
 * checking them.
 */
export const _test = {
  /** One 64-byte ChaCha20 block, RFC 8439 section 2.3. */
  chacha20Block: (key, counter, nonce) => chacha20(key, nonce, counter, new Uint8Array(64)),
  poly1305,
  aeadSeal,
  aeadOpen,
  /** HPKE Seal with a fixed 32-byte ephemeral private key. */
  async hpkeSeal(recipientPublic, info, aad, plaintext, ephemeral) {
    return hpkeSeal(await subtleCrypto(), recipientPublic, info, aad, plaintext, ephemeral);
  },
  /** HPKE Open with a raw 32-byte recipient private key. */
  async hpkeOpen(recipientSecret, info, aad, sealed) {
    const subtle = await subtleCrypto();
    const { key, publicKey } = await importPrivate(subtle, "X25519", recipientSecret, ["deriveBits"]);
    return hpkeOpen(subtle, key, publicKey, info, aad, sealed);
  },
  /** Sign exact bytes as `identity` and seal them for address `to`, with no validation. */
  wrap: (identity, to, signed) => hooksOf(identity).wrap(parseAddress(to), signed),
  /** Decrypt a packet addressed to `identity` without verifying it. */
  unwrap: (identity, packet) => hooksOf(identity).unwrap(packet),
};
