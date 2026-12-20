#!/usr/bin/env python3
"""MotePost/1 classic profile in one file with no dependencies.

This module implements docs/protocol.md for `mp1_` addresses and `mp1.`
packets: identities, strict body validation, seal, open, the inbox layout of
the Go CLI and the mailbox client of docs/relay.md. It needs only the Python
standard library (3.8 or later). The `mp2` post-quantum profile is not here.

Security notice
    The cryptography in this file is pure Python: X25519 (RFC 7748), Ed25519
    (RFC 8032), HKDF-SHA256 (RFC 5869), ChaCha20-Poly1305 (RFC 8439) and HPKE
    Base mode (RFC 9180). THE PURE-PYTHON PRIMITIVES ARE NOT CONSTANT-TIME.
    Python integers take data-dependent time, so secret keys can leak to an
    observer who measures timing, and secrets cannot be wiped from memory.
    The pure path exists for sandboxes where nothing can be installed. Do not
    use it where an adversary can time your operations.

    By default the module uses `cryptography` for X25519, Ed25519 and
    ChaCha20-Poly1305 if installed. A broken installation stops startup.
    Set MOTEPOST_BACKEND=cryptography to require it, or MOTEPOST_BACKEND=pure
    for the standard library path. `crypto_backend()` reports the selection.

Trust
    Pin both addresses through an independent authenticated channel. `verify`
    never takes the sender from the packet. A verified body is untrusted data
    and grants no permission to act. `Identity.verify` is stateless. Use
    `Inbox.open` for replay protection that survives a restart, or
    `Identity.open` with a `MemoryLedger` where no file system does.

Example
    alice, bob = Identity.generate(), Identity.generate()
    packet = alice.seal(bob.address, {"text": "hello"})
    message = bob.verify(alice.address, packet)

Command line (same JSON conventions and home directory as the reference CLI)
    python3 motepost_portable.py init
    python3 motepost_portable.py seal --to ADDRESS [--ttl SECONDS] < body.json
    python3 motepost_portable.py open --from ADDRESS < message.packet
    python3 motepost_portable.py read --from ADDRESS --id MESSAGE_ID
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import operator
import os
import re
import secrets
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple, Union

__all__ = [
    "MAX_BODY", "MAX_PACKET", "MAX_TTL", "DEFAULT_TTL", "MAX_NUMBER", "TENSOR_TYPE",
    "MotePostError", "Identity", "Inbox", "MemoryLedger", "Relay",
    "valid_address", "valid_id", "valid_body", "crypto_backend",
    "text_part", "bytes_part", "part_bytes", "tensor_part", "read_tensor",
]

MAX_BODY = 262144
MAX_PACKET = 524288
MAX_TTL = 604800
DEFAULT_TTL = 86400
MAX_NUMBER = 800  # characters in the spelling of one JSON number
_REPLAY_GRACE = 120  # seconds a replay record outlives its message
TENSOR_TYPE = "application/vnd.motepost.tensor"

_MAX_SAFE = 9007199254740991
_MAX_DEPTH = 32
_INT64_MAX = (1 << 63) - 1
_FUTURE_SKEW = 120
_SIGN_DOMAIN = b"motepost/1/sign\x00"
_BOX_INFO = b"motepost/1/box"

_MSG_ADDRESS = "expected a pinned mp1_ address"
_MSG_PACKET = "invalid packet, recipient, or pinned sender"
_MSG_IO = "local operation failed, check path, permissions and free space"
_MSG_PRIVATE = "use a private directory (0700) and key (0600), without symlinks"
_MSG_MISSING = "identity missing, run init"


class MotePostError(Exception):
    """A failure carrying one of the reference CLI's error codes.

    `code` is one of `invalid_address`, `invalid_key`, `invalid_packet`,
    `invalid_body`, `invalid_id`, `invalid_ttl`, `expired`, `future`,
    `replay`, `too_large`, `not_initialized`, `permissions`, `not_found`,
    `unauthorized`, `full`, `unavailable`, `invalid_response`,
    `relay_config`, `backend`, `io` or, from the command line only, `usage`.
    For `replay`, `id` is the signed message ID to pass to `Inbox.read`.
    Use the code for control flow. `message` is for people.
    """

    def __init__(self, code: str, message: str = "", id: Optional[str] = None):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.id = id

    def __str__(self) -> str:
        return "%s: %s" % (self.code, self.message)


class _Reject(ValueError):
    """Internal: input broke a wire rule. Public functions map it to a code."""


class _CryptoError(Exception):
    """Internal: a primitive refused its input or authentication failed."""


# --------------------------------------------------------------------------
# Pure primitives. Python integers: correct, but not constant-time.
# --------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_X25519_BASE = (9).to_bytes(32, "little")


def _pure_x25519(scalar: bytes, u: bytes) -> bytes:
    """RFC 7748 section 5: X25519(k, u) with the Montgomery ladder."""
    k = (int.from_bytes(scalar, "little") & ((1 << 255) - 8)) | (1 << 254)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    p = _P
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = x2 + z2
        aa = a * a % p
        b = x2 - z2
        bb = b * b % p
        e = aa - bb
        da = (x3 - z3) * a % p
        cb = (x3 + z3) * b % p
        x3 = (da + cb) * (da + cb) % p
        z3 = x1 * (da - cb) * (da - cb) % p
        x2 = aa * bb % p
        z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def _pure_x25519_public(scalar: bytes) -> bytes:
    return _pure_x25519(scalar, _X25519_BASE)


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Complete addition in extended coordinates (RFC 8032 section 5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _P
    a = (y1 - x1) * (y2 - x2) % p
    b = (y1 + x1) * (y2 + x2) % p
    c = 2 * _D * t1 * t2 % p
    d = 2 * z1 * z2 % p
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def _ed_double(p1: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, _ = p1
    p = _P
    a = x1 * x1 % p
    b = y1 * y1 % p
    c = 2 * z1 * z1 % p
    h = a + b
    e = h - (x1 + y1) * (x1 + y1) % p
    g = a - b
    f = c + g
    return (e * f % p, g * h % p, f * g % p, e * h % p)


_ED_ZERO = (0, 1, 1, 0)


def _ed_mul(scalar: int, point: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    out = _ED_ZERO
    while scalar:
        if scalar & 1:
            out = _ed_add(out, point)
        point = _ed_double(point)
        scalar >>= 1
    return out


def _ed_encode(point: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, _P - 2, _P)
    x = x * zi % _P
    y = y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decode(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    """Decode a point as Go's edwards25519 does, or return None.

    Like the reference this accepts a y coordinate that is not reduced and
    a sign bit on x = 0. RFC 8032 section 5.1.3 refuses both.
    """
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y = (y & ((1 << 255) - 1)) % _P
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    vxx = v * x * x % _P
    if vxx != u:
        if vxx != (-u) % _P:
            return None
        x = x * _SQRT_M1 % _P
    if (x & 1) != sign:
        x = (_P - x) % _P
    return (x, y, 1, x * y % _P)


_ED_BASE = _ed_decode((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))
_ED_BASE_TABLE: Tuple[Tuple[int, int, int, int], ...] = ()


def _ed_base_mul(scalar: int) -> Tuple[int, int, int, int]:
    """[scalar]B from a table of B, 2B, 4B, ... built on first use."""
    global _ED_BASE_TABLE
    table = _ED_BASE_TABLE
    if not table:
        powers, point = [], _ED_BASE
        for _ in range(253):
            powers.append(point)
            point = _ed_double(point)  # type: ignore[arg-type]
        _ED_BASE_TABLE = table = tuple(powers)  # type: ignore[assignment]
    scalar %= _L
    out = _ED_ZERO
    for point in table:
        if scalar & 1:
            out = _ed_add(out, point)
        scalar >>= 1
        if not scalar:
            break
    return out


def _ed_expand(seed: bytes) -> Tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    a = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return a, digest[32:]


def _pure_ed25519_public(seed: bytes) -> bytes:
    return _ed_encode(_ed_base_mul(_ed_expand(seed)[0]))


def _pure_ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """RFC 8032 section 5.1.6: pure Ed25519, no prehash, no context."""
    a, prefix = _ed_expand(seed)
    public = _ed_encode(_ed_base_mul(a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    big_r = _ed_encode(_ed_base_mul(r))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % _L
    return big_r + ((r + k * a) % _L).to_bytes(32, "little")


def _pure_ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Verify as Go's crypto/ed25519 does.

    Refuse S >= L, then compare the encoding of [S]B - [k]A with the first
    half of the signature byte for byte. That is the cofactorless equation,
    and it also refuses an R that is not canonically encoded.
    """
    if len(public) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    a = _ed_decode(public)
    if a is None:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    minus_a = ((_P - a[0]) % _P, a[1], 1, (_P - a[3]) % _P)
    check = _ed_add(_ed_base_mul(s), _ed_mul(k, minus_a))
    return hmac.compare_digest(_ed_encode(check), signature[:32])


_CHACHA_ROUNDS = (
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
)


def _chacha20_stream(key: bytes, counter: int, nonce: bytes, length: int) -> bytes:
    """RFC 8439 section 2.4 keystream: `length` bytes starting at block `counter`.

    All blocks are computed together. Each of the 16 state words is one big
    integer that holds the word for every block in its own 64-bit lane, so a
    32-bit sum cannot carry into the next lane and one mask finishes a
    rotation. This is about thirty times faster than a block at a time.
    """
    blocks = (length + 63) >> 6
    if blocks == 0:
        return b""
    if counter + blocks > 1 << 32:
        raise _CryptoError("ChaCha20 counter overflow")
    ones = int.from_bytes(b"\x01\x00\x00\x00\x00\x00\x00\x00" * blocks, "little")
    mask = ones * 0xFFFFFFFF
    init = [w * ones for w in struct.unpack("<12I", b"expand 32-byte k" + key)]
    init.append(int.from_bytes(struct.pack("<%dQ" % blocks, *range(counter, counter + blocks)), "little"))
    init.extend(w * ones for w in struct.unpack("<3I", nonce))
    x = list(init)
    for _ in range(10):
        for a, b, c, d in _CHACHA_ROUNDS:
            xa, xb, xc, xd = x[a], x[b], x[c], x[d]
            xa = (xa + xb) & mask
            xd ^= xa
            xd = ((xd << 16) | (xd >> 16)) & mask
            xc = (xc + xd) & mask
            xb ^= xc
            xb = ((xb << 12) | (xb >> 20)) & mask
            xa = (xa + xb) & mask
            xd ^= xa
            xd = ((xd << 8) | (xd >> 24)) & mask
            xc = (xc + xd) & mask
            xb ^= xc
            xb = ((xb << 7) | (xb >> 25)) & mask
            x[a], x[b], x[c], x[d] = xa, xb, xc, xd
    out = bytearray(blocks * 64)
    for j in range(16):
        word = ((x[j] + init[j]) & mask).to_bytes(blocks * 8, "little")
        for k in range(4):
            out[4 * j + k::64] = word[k::8]
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def _poly1305(key: bytes, message: bytes) -> bytes:
    """RFC 8439 section 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    from_bytes = int.from_bytes
    for i in range(0, len(message), 16):
        block = message[i:i + 16]
        acc = (acc + from_bytes(block, "little") + (1 << (8 * len(block)))) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_mac(one_time_key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    data = aad + bytes(-len(aad) % 16) + ciphertext + bytes(-len(ciphertext) % 16)
    return _poly1305(one_time_key, data + struct.pack("<QQ", len(aad), len(ciphertext)))


def _pure_aead_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """RFC 8439 section 2.8 AEAD_CHACHA20_POLY1305: ciphertext || tag."""
    stream = _chacha20_stream(key, 0, nonce, 64 + len(plaintext))
    ciphertext = _xor(plaintext, stream[64:])
    return ciphertext + _aead_mac(stream[:32], aad, ciphertext)


def _pure_aead_open(key: bytes, nonce: bytes, aad: bytes, boxed: bytes) -> bytes:
    if len(boxed) < 16:
        raise _CryptoError("ciphertext too short")
    ciphertext, tag = boxed[:-16], boxed[-16:]
    stream = _chacha20_stream(key, 0, nonce, 64 + len(ciphertext))
    if not hmac.compare_digest(tag, _aead_mac(stream[:32], aad, ciphertext)):
        raise _CryptoError("authentication failed")
    return _xor(ciphertext, stream[64:])


# --------------------------------------------------------------------------
# Backend selection
# --------------------------------------------------------------------------

_PURE = (_pure_x25519, _pure_x25519_public, _pure_ed25519_public, _pure_ed25519_sign,
         _pure_ed25519_verify, _pure_aead_seal, _pure_aead_open)
(_x25519, _x25519_public, _ed25519_public, _ed25519_sign,
 _ed25519_verify, _aead_seal, _aead_open) = _PURE
_BACKEND = "pure"


def _accelerated() -> Tuple[Any, ...]:
    """Build the same seven functions on the `cryptography` package.

    Raises if the package is missing or fails a known-answer check, for
    example an OpenSSL build without these algorithms.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def shared(private: bytes, public: bytes) -> bytes:
        try:
            key = x25519.X25519PrivateKey.from_private_bytes(private)
            return key.exchange(x25519.X25519PublicKey.from_public_bytes(public))
        except Exception:
            raise _CryptoError("X25519 failed") from None

    def box_public(private: bytes) -> bytes:
        return x25519.X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(*raw)

    def sign_public(seed: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(*raw)

    def sign(seed: bytes, message: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)

    def verify(public: bytes, message: bytes, signature: bytes) -> bool:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        except Exception:
            return False
        return True

    def seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)

    def open_(key: bytes, nonce: bytes, aad: bytes, boxed: bytes) -> bytes:
        try:
            return ChaCha20Poly1305(key).decrypt(nonce, boxed, aad)
        except Exception:
            raise _CryptoError("authentication failed") from None

    # RFC 7748 section 6.1 and RFC 8032 section 7.1 test 1, then one AEAD
    # round trip compared with the code above.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    key, nonce = bytes(range(32)), bytes(range(12))
    boxed = seal(key, nonce, b"aad", b"motepost")
    if (sign_public(seed) != public or not verify(public, b"", sign(seed, b""))
            or verify(public, b"x", sign(seed, b""))
            or box_public(alice).hex() != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
            or shared(alice, bob).hex() != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
            or boxed != _pure_aead_seal(key, nonce, b"aad", b"motepost")
            or open_(key, nonce, b"aad", boxed) != b"motepost"):
        raise RuntimeError("cryptography self-check failed")
    return (shared, box_public, sign_public, sign, verify, seal, open_)


def _select_backend(name: Optional[str] = None) -> str:
    """In auto mode only an absent package permits the pure implementation."""
    from importlib.util import find_spec

    global _x25519, _x25519_public, _ed25519_public, _ed25519_sign
    global _ed25519_verify, _aead_seal, _aead_open, _BACKEND
    if name is None:
        name = os.environ.get("MOTEPOST_BACKEND", "auto")
        if os.environ.get("MOTEPOST_PURE", "") not in ("", "0"):
            if name not in ("auto", "pure"):
                raise ValueError("conflicting backend selections")
            name = "pure"
    if name not in ("pure", "cryptography", "auto"):
        raise ValueError("unknown crypto backend")
    if name == "auto":
        name = "pure" if find_spec("cryptography") is None else "cryptography"
    # A missing submodule, unavailable algorithm or failed self-check must
    # stop startup before any identity is loaded. Never retry on the pure path.
    functions = _PURE if name == "pure" else _accelerated()
    (_x25519, _x25519_public, _ed25519_public, _ed25519_sign,
     _ed25519_verify, _aead_seal, _aead_open) = functions
    _BACKEND = name
    return _BACKEND


def crypto_backend() -> str:
    """Return `cryptography` or `pure` (not constant-time, see the module notice)."""
    return _BACKEND


try:
    _select_backend()
except Exception:
    _startup_error = "check MOTEPOST_BACKEND and the cryptography installation"
    if __name__ == "__main__":
        sys.stderr.write(json.dumps({"error": {"code": "backend", "message": _startup_error}}) + "\n")
        sys.exit(1)
    raise MotePostError("backend", _startup_error) from None


# --------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869) and HPKE Base mode (RFC 9180)
# DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003
# --------------------------------------------------------------------------

_KEM_SUITE = b"KEM" + struct.pack(">H", 0x0020)
_HPKE_SUITE = b"HPKE" + struct.pack(">HHH", 0x0020, 0x0001, 0x0003)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def _labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def _dh(private: bytes, public: bytes) -> bytes:
    """X25519 that refuses the all-zero output, as RFC 9180 section 7.1.4 requires."""
    shared = _x25519(private, public)
    if len(shared) != 32 or hmac.compare_digest(shared, bytes(32)):
        raise _CryptoError("all-zero X25519 shared secret")
    return shared


def _hpke_key(dh: bytes, enc: bytes, pk_r: bytes, info: bytes) -> Tuple[bytes, bytes]:
    """DHKEM ExtractAndExpand, then the Base key schedule. Returns key and base nonce."""
    eae_prk = _labeled_extract(_KEM_SUITE, b"", b"eae_prk", dh)
    shared = _labeled_expand(_KEM_SUITE, eae_prk, b"shared_secret", enc + pk_r, 32)
    context = (b"\x00" + _labeled_extract(_HPKE_SUITE, b"", b"psk_id_hash", b"")
               + _labeled_extract(_HPKE_SUITE, b"", b"info_hash", info))
    secret = _labeled_extract(_HPKE_SUITE, shared, b"secret", b"")
    key = _labeled_expand(_HPKE_SUITE, secret, b"key", context, 32)
    base_nonce = _labeled_expand(_HPKE_SUITE, secret, b"base_nonce", context, 12)
    return key, base_nonce


def _hpke_seal(pk_r: bytes, info: bytes, aad: bytes, plaintext: bytes,
               _ephemeral: Optional[bytes] = None) -> bytes:
    """Single-shot Base seal: enc || ciphertext || tag.

    The context is used for exactly one message, so the nonce is the base
    nonce (sequence number zero). `_ephemeral` exists for test vectors only.
    """
    sk_e = secrets.token_bytes(32) if _ephemeral is None else _ephemeral
    enc = _x25519_public(sk_e)
    key, nonce = _hpke_key(_dh(sk_e, pk_r), enc, pk_r, info)
    return enc + _aead_seal(key, nonce, aad, plaintext)


def _hpke_open(sk_r: bytes, pk_r: bytes, info: bytes, aad: bytes, boxed: bytes) -> bytes:
    if len(boxed) < 48:
        raise _CryptoError("packet too short")
    enc = boxed[:32]
    key, nonce = _hpke_key(_dh(sk_r, enc), enc, pk_r, info)
    return _aead_open(key, nonce, aad, boxed[32:])


# --------------------------------------------------------------------------
# base64url, addresses, IDs
# --------------------------------------------------------------------------

_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_B64URL_INDEX = {c: i for i, c in enumerate(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")}
_ID_RE = re.compile(r"[0-9a-f]{32}")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: Any) -> bytes:
    """Strict RFC 4648 section 5: URL alphabet, no padding, no whitespace, zero unused bits."""
    if not isinstance(text, str) or not _B64URL_RE.fullmatch(text):
        raise _Reject("not unpadded base64url")
    tail = len(text) % 4
    if tail == 1:
        raise _Reject("impossible base64url length")
    if tail and _B64URL_INDEX[text[-1]] & (15 if tail == 2 else 3):
        raise _Reject("nonzero unused base64url bits")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# Coordinates of the points whose order divides eight: y on edwards25519 for
# a signing key, u on Curve25519 for an encryption key. Little-endian.
_LOW_ORDER_Y = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))
_LOW_ORDER_U = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))


def _weak(key: bytes, low_order: Any, top: int) -> bool:
    """True for a public key that no honest peer has.

    That is a coordinate not reduced below the field prime, or a point of
    low order. Anyone can forge a signature for a low-order signing key, and
    anyone can read what is sealed to a low-order encryption key. In a
    signing key the top bit is the sign of x, so `top` masks it off.
    """
    key = key[:31] + bytes([key[31] & top])
    return key in low_order or int.from_bytes(key, "little") >= _P


def _parse_address(address: Any) -> Tuple[bytes, bytes]:
    """Return the Ed25519 and X25519 public keys of an `mp1_` address."""
    if not isinstance(address, str) or len(address) != 90 or not address.startswith("mp1_"):
        raise _Reject(_MSG_ADDRESS)
    try:
        raw = _b64u_decode(address[4:])
    except _Reject:
        raise _Reject(_MSG_ADDRESS) from None
    if _weak(raw[:32], _LOW_ORDER_Y, 0x7F) or _weak(raw[32:], _LOW_ORDER_U, 0xFF):
        raise _Reject(_MSG_ADDRESS)
    return raw[:32], raw[32:]


def _address_keys(address: Any) -> Tuple[bytes, bytes]:
    try:
        return _parse_address(address)
    except _Reject as err:
        raise MotePostError("invalid_address", str(err)) from None


def valid_address(address: str) -> bool:
    """True for a well-formed classic address.

    This checks syntax only: the `mp1_` prefix, 86 strict base64url
    characters, and two keys that are canonically encoded and not of low
    order. It cannot show who owns the keys.
    """
    try:
        _parse_address(address)
    except _Reject:
        return False
    return True


def valid_id(message_id: str) -> bool:
    """True for a signed message ID: exactly 32 lowercase hexadecimal characters."""
    return isinstance(message_id, str) and _ID_RE.fullmatch(message_id) is not None


# --------------------------------------------------------------------------
# Strict JSON
# --------------------------------------------------------------------------

_WS_RE = re.compile(r"[ \t\n\r]*")
_CHUNK_RE = re.compile(r'[^"\\\x00-\x1f]*')
_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class _Json:
    """Recursive-descent parser for one strict RFC 8259 text.

    It refuses duplicate member names after unescaping, unpaired surrogate
    escapes, raw control characters, comments, trailing commas and more than
    `max_depth` nested containers. The caller has already refused invalid
    UTF-8 and a byte order mark is refused here as an unexpected character.

    `safe` selects the body number rule: the nearest binary64 value has
    magnitude at most 2^53 - 1. Without it an integer token must fit a signed
    64-bit integer and any token with a fraction or exponent becomes a float,
    which the message envelope then refuses.
    """

    __slots__ = ("s", "n", "max_depth")

    def __init__(self, text: str, max_depth: int):
        self.s = text
        self.n = len(text)
        self.max_depth = max_depth

    def ws(self, i: int) -> int:
        return _WS_RE.match(self.s, i).end()  # type: ignore[union-attr]

    def document(self, safe: bool) -> Any:
        """Parse exactly one value with optional whitespace around it."""
        value, i = self.value(self.ws(0), 0, safe)
        if self.ws(i) != self.n:
            raise _Reject("content after the JSON value")
        return value

    def value(self, i: int, depth: int, safe: bool) -> Tuple[Any, int]:
        s = self.s
        if i >= self.n:
            raise _Reject("unexpected end of JSON")
        c = s[i]
        if c == '"':
            return self.string(i)
        if c == "{":
            return self.object(i, depth + 1, safe)
        if c == "[":
            return self.array(i, depth + 1, safe)
        if c == "t" and s.startswith("true", i):
            return True, i + 4
        if c == "f" and s.startswith("false", i):
            return False, i + 5
        if c == "n" and s.startswith("null", i):
            return None, i + 4
        return self.number(i, safe)

    def number(self, i: int, safe: bool) -> Tuple[Any, int]:
        m = _NUMBER_RE.match(self.s, i)
        if m is None:
            raise _Reject("invalid JSON value")
        token = m.group()
        # Parsers disagree about a longer spelling whose digits offset its exponent.
        if len(token) > MAX_NUMBER:
            raise _Reject("number too long")
        if m.group(1) is None and m.group(2) is None:
            # No valid integer token longer than 20 characters fits 64 bits.
            if len(token) > 20:
                raise _Reject("number out of range")
            number: Any = int(token)
            if safe:
                if not -_MAX_SAFE <= number <= _MAX_SAFE:
                    raise _Reject("number out of range")
            elif not -_INT64_MAX - 1 <= number <= _INT64_MAX:
                raise _Reject("number out of range")
        else:
            # Parsers disagree once digits offset an exponent of 100000 or more.
            if len((m.group(2) or "")[1:].lstrip("+-0")) > 5:
                raise _Reject("number exponent out of range")
            # float() rounds to nearest even, so 1e-400 is zero and overflow is infinite.
            number = float(token)
            if safe and not -_MAX_SAFE <= number <= _MAX_SAFE:
                raise _Reject("number out of range")
        return number, m.end()

    def string(self, i: int) -> Tuple[str, int]:
        s, n = self.s, self.n
        i += 1
        j = _CHUNK_RE.match(s, i).end()  # type: ignore[union-attr]
        if j < n and s[j] == '"':
            return s[i:j], j + 1
        out = [s[i:j]]
        i = j
        while True:
            if i >= n:
                raise _Reject("unterminated string")
            c = s[i]
            if c == '"':
                return "".join(out), i + 1
            if c != "\\":
                raise _Reject("raw control character in a string")
            i += 1
            e = s[i] if i < n else ""
            if e == "u":
                code = self.hex4(i + 1)
                i += 5
                if 0xD800 <= code <= 0xDBFF:
                    if not s.startswith("\\u", i):
                        raise _Reject("unpaired surrogate")
                    low = self.hex4(i + 2)
                    if not 0xDC00 <= low <= 0xDFFF:
                        raise _Reject("unpaired surrogate")
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    i += 6
                elif 0xDC00 <= code <= 0xDFFF:
                    raise _Reject("unpaired surrogate")
                out.append(chr(code))
            elif e in _ESCAPES:
                out.append(_ESCAPES[e])
                i += 1
            else:
                raise _Reject("invalid escape")
            j = _CHUNK_RE.match(s, i).end()  # type: ignore[union-attr]
            out.append(s[i:j])
            i = j

    def hex4(self, i: int) -> int:
        m = _HEX4_RE.match(self.s, i)
        if m is None:
            raise _Reject("invalid unicode escape")
        return int(m.group(), 16)

    def object(self, i: int, depth: int, safe: bool) -> Tuple[Dict[str, Any], int]:
        if depth > self.max_depth:
            raise _Reject("too many nested containers")
        s, n = self.s, self.n
        out: Dict[str, Any] = {}
        i = self.ws(i + 1)
        if i < n and s[i] == "}":
            return out, i + 1
        while True:
            if i >= n or s[i] != '"':
                raise _Reject("expected a member name")
            name, i = self.string(i)
            if name in out:
                raise _Reject("duplicate member name")
            i = self.ws(i)
            if i >= n or s[i] != ":":
                raise _Reject("expected a colon")
            out[name], i = self.value(self.ws(i + 1), depth, safe)
            i = self.ws(i)
            c = s[i] if i < n else ""
            if c == ",":
                i = self.ws(i + 1)
            elif c == "}":
                return out, i + 1
            else:
                raise _Reject("expected a comma or closing brace")

    def array(self, i: int, depth: int, safe: bool) -> Tuple[List[Any], int]:
        if depth > self.max_depth:
            raise _Reject("too many nested containers")
        s, n = self.s, self.n
        out: List[Any] = []
        i = self.ws(i + 1)
        if i < n and s[i] == "]":
            return out, i + 1
        while True:
            item, i = self.value(i, depth, safe)
            out.append(item)
            i = self.ws(i)
            c = s[i] if i < n else ""
            if c == ",":
                i = self.ws(i + 1)
            elif c == "]":
                return out, i + 1
            else:
                raise _Reject("expected a comma or closing bracket")


def _decode_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise _Reject("invalid UTF-8") from None


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


# --------------------------------------------------------------------------
# Body rules
# --------------------------------------------------------------------------

# Whitespace for the `text` rule, exactly as docs/protocol.md lists it. It is
# not str.isspace(), which also counts U+001C through U+001F.
_NON_SPACE_RE = re.compile(
    "[^\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
_TOKEN = r"[a-z0-9][a-z0-9!#$&^_.+-]{0,126}"
_MEDIA_TYPE_RE = re.compile(_TOKEN + "/" + _TOKEN)
_ACCEPT_TYPE_RE = re.compile(r"\*/\*|" + _TOKEN + r"/(?:\*|" + _TOKEN + ")")
_SPACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#+~=,;-]{0,199}")
_LANG_RE = re.compile(r"[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8}){0,8}")
_BODY_MEMBERS = frozenset(("text", "data", "parts", "reply_to", "accept"))
_PART_MEMBERS = frozenset(("type", "text", "bytes", "meta"))
_ACCEPT_RULES = (("types", _ACCEPT_TYPE_RE), ("spaces", _SPACE_RE), ("langs", _LANG_RE))

# dtype: (bytes per element, struct code and exponent mask for float types)
_DTYPES: Dict[str, Tuple[int, str, int]] = {
    "bool": (1, "", 0), "int8": (1, "", 0), "uint8": (1, "", 0),
    "int16": (2, "", 0), "uint16": (2, "", 0),
    "int32": (4, "", 0), "uint32": (4, "", 0),
    "int64": (8, "", 0), "uint64": (8, "", 0),
    "float16": (2, "H", 0x7C00), "bfloat16": (2, "H", 0x7F80),
    "float32": (4, "I", 0x7F800000), "float64": (8, "Q", 0x7FF0000000000000),
}


def _decode_part_bytes(part: Dict[str, Any]) -> bytes:
    encoded = part.get("bytes")
    if type(encoded) is not str or not encoded:
        raise _Reject("part bytes must be nonempty base64url")
    return _b64u_decode(encoded)


def _check_tensor(part: Dict[str, Any]) -> Tuple[str, List[int], bytes]:
    """Apply every tensor rule and return dtype, shape and the element bytes."""
    meta = part.get("meta")
    if "bytes" not in part or type(meta) is not dict:
        raise _Reject("a tensor part needs bytes and meta")
    dtype = meta.get("dtype")
    if type(dtype) is not str or dtype not in _DTYPES:
        raise _Reject("unknown tensor dtype")
    width, code, exponent = _DTYPES[dtype]
    dims = meta.get("shape")
    if type(dims) is not list or len(dims) > 8:
        raise _Reject("tensor shape must be an array of 0-8 dimensions")
    shape: List[int] = []
    count = 1
    for dim in dims:
        # Judged by value: 2.0 and 2e0 are the dimension 2. A bool is not a number.
        if type(dim) not in (int, float) or not 1 <= dim <= MAX_BODY or dim != int(dim):
            raise _Reject("tensor dimension must be a whole number from 1 to 262144")
        shape.append(int(dim))
        count *= int(dim)
        if count > MAX_BODY:
            raise _Reject("tensor has too many elements")
    if "space" in meta:
        space = meta["space"]
        if type(space) is not str or not _SPACE_RE.fullmatch(space):
            raise _Reject("invalid tensor space")
    data = _decode_part_bytes(part)
    if len(data) != count * width:
        raise _Reject("tensor bytes do not match shape and dtype")
    if dtype == "bool":
        if data.translate(None, b"\x00\x01"):
            raise _Reject("tensor bool is not 0 or 1")
    elif exponent:
        for word in struct.unpack("<%d%s" % (count, code), data):
            if word & exponent == exponent:
                raise _Reject("tensor float is not finite")
    return dtype, shape, data


def _check_part(part: Any) -> Optional[Tuple[str, List[int], bytes]]:
    """Validate one part. Returns the tensor layout for a tensor part."""
    if type(part) is not dict:
        raise _Reject("a part must be an object")
    for name in part:
        if name not in _PART_MEMBERS:
            raise _Reject("unknown part member")
    media_type = part.get("type")
    if type(media_type) is not str or not _MEDIA_TYPE_RE.fullmatch(media_type):
        raise _Reject("part type must be a lowercase media type")
    if ("text" in part) == ("bytes" in part):
        raise _Reject("a part needs exactly one of text or bytes")
    if "meta" in part and type(part["meta"]) is not dict:
        raise _Reject("part meta must be an object")
    if "text" in part and (type(part["text"]) is not str or not part["text"]):
        raise _Reject("part text must be a nonempty string")
    if media_type == TENSOR_TYPE:
        return _check_tensor(part)
    if "bytes" in part:
        _decode_part_bytes(part)
    return None


def _check_body(body: Any) -> None:
    """Structural body rules on a parsed value. The parser enforces the lexical ones."""
    if type(body) is not dict:
        raise _Reject("body must be a JSON object")
    for name in body:
        if name not in _BODY_MEMBERS:
            raise _Reject("unknown body member")
    if "text" not in body and "data" not in body:
        raise _Reject("body needs text or data")
    if "text" in body:
        text = body["text"]
        if type(text) is not str or not _NON_SPACE_RE.search(text):
            raise _Reject("text needs a non-whitespace character")
    if "reply_to" in body and not valid_id(body["reply_to"]):
        raise _Reject("reply_to must be a message ID")
    if "parts" in body:
        parts = body["parts"]
        if "text" not in body:
            raise _Reject("parts require text")
        if type(parts) is not list or not 1 <= len(parts) <= 16:
            raise _Reject("parts must be an array of 1-16 parts")
        for part in parts:
            _check_part(part)
    if "accept" in body:
        accept = body["accept"]
        if type(accept) is not dict:
            raise _Reject("accept must be an object")
        for name, pattern in _ACCEPT_RULES:
            if name in accept:
                entries = accept[name]
                if type(entries) is not list or len(entries) > 64:
                    raise _Reject("accept.%s must be an array of at most 64 strings" % name)
                for entry in entries:
                    if type(entry) is not str or not pattern.fullmatch(entry):
                        raise _Reject("invalid accept.%s entry" % name)


def _parse_body(raw: bytes) -> Dict[str, Any]:
    """Validate exact body bytes, counting every byte, and return the object."""
    if len(raw) > MAX_BODY:
        raise _Reject("body exceeds 262144 bytes")
    body = _Json(_decode_utf8(raw), _MAX_DEPTH).document(True)
    _check_body(body)
    return body


def _body_bytes(raw: Any) -> bytes:
    if isinstance(raw, str):
        try:
            return raw.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise _Reject("unpaired surrogate") from None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    raise _Reject("body must be bytes or str")


def valid_body(raw: Union[bytes, str]) -> bool:
    """True if these exact bytes are an acceptable message body.

    Applies every body rule of docs/protocol.md: one strict UTF-8 JSON object
    of at most 262,144 bytes and 32 nested containers, unique member names,
    binary64-safe numbers, and the `text`, `data`, `parts`, tensor,
    `reply_to` and `accept` rules. A `str` is judged by its UTF-8 encoding.
    """
    try:
        _parse_body(_body_bytes(raw))
    except _Reject:
        return False
    return True


# --------------------------------------------------------------------------
# Parts
# --------------------------------------------------------------------------

def _invalid_body(err: Exception) -> MotePostError:
    # Repeat only this module's fixed reasons. Python's own errors can quote the input.
    reason = str(err) if isinstance(err, _Reject) else "it is not strict JSON data"
    return MotePostError("invalid_body", "invalid message body: %s" % reason)


def _encode_content(data: Any) -> str:
    # bytes(5) would quietly make five zero bytes, so insist on a buffer.
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise _invalid_body(_Reject("part content must be bytes"))
    return _b64u_encode(bytes(data))


def _new_part(media_type: str, member: str, content: Any, meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    part: Dict[str, Any] = {"type": media_type, member: content}
    if meta is not None:
        part["meta"] = meta
    try:
        _check_part(part)
    except _Reject as err:
        raise _invalid_body(err) from None
    return part


def text_part(media_type: str, text: str, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build a part that carries text, for code, documents and anything a model reads.

    `media_type` is lowercase without parameters, such as `text/x-python`.
    Raises `MotePostError("invalid_body")` if the part breaks a rule.
    """
    return _new_part(media_type, "text", text, meta)


def bytes_part(media_type: str, data: bytes, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build a part that carries nonempty bytes as strict base64url."""
    return _new_part(media_type, "bytes", _encode_content(data), meta)


def part_bytes(part: Dict[str, Any]) -> bytes:
    """Return a part's content as bytes: UTF-8 for `text`, decoded `bytes` otherwise.

    The content is untrusted. Never execute it or hand it to a deserializer
    that can run code.
    """
    try:
        _check_part(part)
        if "text" in part:
            return part["text"].encode("utf-8", "strict")
        return _b64u_decode(part["bytes"])
    except (_Reject, UnicodeEncodeError) as err:
        raise _invalid_body(err) from None


def tensor_part(dtype: str, shape: List[int], data: bytes, space: Optional[str] = None,
                meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build a dense array part of type `application/vnd.motepost.tensor`.

    `data` holds the elements alone in row-major order, little-endian, with
    no header: `struct.pack("<4f", ...)` for four `float32` values. `space`
    names the coordinate system. Other members of `meta` are carried as
    given, but its `dtype`, `shape` and `space` are replaced by the
    arguments, as in the reference. Raises `MotePostError("invalid_body")`.
    """
    try:
        dims = list(shape)
        if any(isinstance(dim, bool) for dim in dims):
            raise _Reject("a tensor dimension must be an integer")
        info: Dict[str, Any] = {"dtype": dtype, "shape": [operator.index(dim) for dim in dims]}
        if space is not None:
            info["space"] = space
        for name, value in (meta or {}).items():
            if name not in ("dtype", "shape", "space"):
                info[name] = value
    except (_Reject, TypeError, AttributeError) as err:
        raise _invalid_body(err) from None
    return _new_part(TENSOR_TYPE, "bytes", _encode_content(data), info)


def read_tensor(part: Dict[str, Any]) -> Tuple[str, List[int], bytes]:
    """Return the validated dtype, shape and little-endian bytes of a tensor part.

    Every rule is checked first, so `len(data)` is exactly the product of
    `shape` times the element width, floats are finite and bools are 0 or 1.
    Use the values only if `part["meta"].get("space")` equals a space you
    already hold. Raises `MotePostError("invalid_body")` otherwise.
    """
    try:
        layout = _check_part(part)
        if layout is None:
            raise _Reject("not a tensor part")
        return layout
    except _Reject as err:
        raise _invalid_body(err) from None


# --------------------------------------------------------------------------
# Signed message
# --------------------------------------------------------------------------

_MESSAGE_MEMBERS = ("v", "id", "from", "to", "created", "expires", "body")


def _parse_message(raw: bytes) -> Dict[str, Any]:
    """Parse and validate the exact signed bytes. The caller checks peers and clock."""
    text = _decode_utf8(raw)
    # The message object adds one level around the body's 32.
    parser = _Json(text, _MAX_DEPTH + 1)
    s, n = text, len(text)
    i = parser.ws(0)
    if i >= n or s[i] != "{":
        raise _Reject("message must be a JSON object")
    found: Dict[str, Any] = {}
    i = parser.ws(i + 1)
    while True:
        if i >= n or s[i] != '"':
            raise _Reject("expected a member name")
        name, i = parser.string(i)
        if name in found:
            raise _Reject("duplicate member name")
        if name not in _MESSAGE_MEMBERS:
            raise _Reject("unknown message member")
        i = parser.ws(i)
        if i >= n or s[i] != ":":
            raise _Reject("expected a colon")
        start = parser.ws(i + 1)
        found[name], i = parser.value(start, 1, name == "body")
        # The body limit applies to the body's exact bytes inside the message.
        if name == "body" and len(s[start:i].encode("utf-8")) > MAX_BODY:
            raise _Reject("body exceeds 262144 bytes")
        i = parser.ws(i)
        c = s[i] if i < n else ""
        if c == ",":
            i = parser.ws(i + 1)
        elif c == "}":
            break
        else:
            raise _Reject("expected a comma or closing brace")
    if parser.ws(i + 1) != n:
        raise _Reject("content after the message")
    for name in _MESSAGE_MEMBERS:
        if name not in found:
            raise _Reject("message is missing %s" % name)
    # Envelope integers are lexical: 1.0, 1e0, true and "1" are not integers.
    if type(found["v"]) is not int or found["v"] != 1:
        raise _Reject("unsupported version")
    if not valid_id(found["id"]):
        raise _Reject("invalid message ID")
    if type(found["from"]) is not str or type(found["to"]) is not str:
        raise _Reject("from and to must be addresses")
    created, expires = found["created"], found["expires"]
    if type(created) is not int or type(expires) is not int or created <= 0 or expires <= 0:
        raise _Reject("timestamps must be positive integers")
    if expires <= created or expires - created > MAX_TTL:
        raise _Reject("lifetime must be 1 to 604800 seconds")
    _check_body(found["body"])
    return {name: found[name] for name in _MESSAGE_MEMBERS}


def _clock(now: Optional[Union[int, float]]) -> int:
    if now is None:
        return int(time.time())
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise TypeError("now must be Unix seconds")
    return int(now)


class Identity:
    """One Ed25519 signing key and one independent X25519 decryption key.

    Create one with `generate` or `from_secret`. Share `address`. Keep
    `secret()` private. `repr()` shows only the address.
    """

    __slots__ = ("_seed", "_box_key", "_sign_public", "_box_public", "_address", "_ledger")

    def __init__(self, secret: bytes):
        if not isinstance(secret, (bytes, bytearray)) or len(secret) != 64:
            raise MotePostError("invalid_key", "invalid identity key")
        seed, box_key = bytes(secret[:32]), bytes(secret[32:])
        # The reference refuses an all-zero half as a sign of an unwritten key.
        if seed == bytes(32) or box_key == bytes(32):
            raise MotePostError("invalid_key", "invalid identity key")
        self._seed = seed
        self._box_key = box_key
        self._sign_public = _ed25519_public(seed)
        self._box_public = _x25519_public(box_key)
        self._address = "mp1_" + _b64u_encode(self._sign_public + self._box_public)
        self._ledger = MemoryLedger()

    @classmethod
    def generate(cls) -> "Identity":
        """Create a new identity from the operating system's random generator."""
        return cls(secrets.token_bytes(64))

    @classmethod
    def from_secret(cls, secret: bytes) -> "Identity":
        """Load 64 raw bytes: Ed25519 seed || X25519 private key.

        This is the content of the reference CLI's `identity.key`. Raises
        `MotePostError("invalid_key")` for any other length or an all-zero half.
        """
        return cls(secret)

    def secret(self) -> bytes:
        """Return the 64 secret bytes. Never log, print or transmit them."""
        return self._seed + self._box_key

    @property
    def address(self) -> str:
        """The public address: `mp1_` plus base64url of both public keys."""
        return self._address

    def __repr__(self) -> str:
        return "Identity(%s)" % self._address

    def seal(self, to: str, body: Any, ttl: int = DEFAULT_TTL, now: Optional[int] = None) -> str:
        """Sign and encrypt one message for the pinned recipient address `to`.

        `body` is a dict, serialized compactly with `ensure_ascii=False`, or
        a `str` or bytes holding exact JSON, which is signed as given apart
        from surrounding whitespace. The body must pass `valid_body`. The
        signed JSON is padded with spaces to a multiple of 256 bytes as the
        reference does. Every call uses a fresh message ID. To retry an
        uncertain delivery, resend the returned packet instead.

        Raises `MotePostError` with `invalid_address`, `invalid_ttl`,
        `invalid_body` or `too_large` (a body over 262,144 bytes).
        """
        return self.seal_id(to, body, ttl, now)[0]

    def seal_id(self, to: str, body: Any, ttl: int = DEFAULT_TTL,
                now: Optional[int] = None) -> Tuple[str, str]:
        """Like `seal`, and return `(packet, message_id)`.

        `message_id` is the signed ID of the new message, the value a reply
        names in `reply_to`. Keep it when sealing. The packet is encrypted
        to the recipient, so its sender cannot read the ID back out.
        """
        _, box_public = _address_keys(to)
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise MotePostError("invalid_ttl", "ttl must be 1 to 604800 seconds")
        try:
            if isinstance(body, (str, bytes, bytearray, memoryview)):
                raw = _body_bytes(body)
            else:
                raw = _compact(body).encode("utf-8", "strict")
        except (_Reject, TypeError, ValueError, RecursionError) as err:
            raise _invalid_body(err) from None
        if len(raw) > MAX_BODY:
            raise MotePostError("too_large", "body exceeds 262144 bytes")
        try:
            _parse_body(raw)
        except _Reject as err:
            raise _invalid_body(err) from None
        created = _clock(now)
        if created <= 0 or created + ttl > _INT64_MAX:
            raise ValueError("now must be positive Unix seconds")
        message_id = secrets.token_hex(16)
        message = ('{"v":1,"id":"%s","from":"%s","to":"%s","created":%d,"expires":%d,"body":'
                   % (message_id, self._address, to, created, created + ttl)
                   ).encode("ascii") + raw.strip(b" \t\r\n") + b"}"
        # Trailing spaces are part of the signed bytes and hide the exact length.
        message += b" " * (-len(message) % 256)
        signature = _ed25519_sign(self._seed, _SIGN_DOMAIN + message)
        try:
            boxed = _hpke_seal(box_public, _BOX_INFO, b"", signature + message)
        except _CryptoError:
            # A recipient key of small order gives an all-zero shared secret.
            raise MotePostError("invalid_address", _MSG_ADDRESS) from None
        packet = "mp1." + _b64u_encode(boxed)
        if len(packet) > MAX_PACKET:
            raise MotePostError("too_large", "packet exceeds 524288 bytes")
        return packet, message_id

    def verify(self, sender: str, packet: str, now: Optional[int] = None) -> Dict[str, Any]:
        """Open a packet from the pinned `sender` address without replay protection.

        The signature is checked with the pinned sender's key over the exact
        decrypted bytes before they are parsed. The message must name
        `sender` as `from` and this identity as `to`. Returns a dict with
        `v`, `id`, `from`, `to`, `created`, `expires` and `body`.

        Raises `MotePostError` with `invalid_address` (the pin itself is
        malformed), `invalid_packet`, `future` or `expired`. This call is
        stateless and accepts the same packet again. Use `open` or
        `Inbox.open` unless you keep your own record of `(to, from, id)`.
        """
        return self._verify(sender, packet, now, expected_id=None)

    def _verify(self, sender: str, packet: str, now: Optional[int],
                expected_id: Optional[str]) -> Dict[str, Any]:
        sign_public, _ = _address_keys(sender)
        clock = _clock(now)
        if isinstance(packet, (bytes, bytearray)):
            packet = bytes(packet).decode("latin-1")
        try:
            if not isinstance(packet, str) or len(packet) > MAX_PACKET or not packet.startswith("mp1."):
                raise _Reject("not an mp1. packet")
            plain = _hpke_open(self._box_key, self._box_public, _BOX_INFO, b"", _b64u_decode(packet[4:]))
            signature, raw = plain[:64], plain[64:]
            if len(plain) <= 64 or not _ed25519_verify(sign_public, _SIGN_DOMAIN + raw, signature):
                raise _Reject("signature does not verify")
        except (_Reject, _CryptoError):
            # Nothing is authenticated yet, so say nothing about the content.
            raise MotePostError("invalid_packet", _MSG_PACKET) from None
        try:
            message = _parse_message(raw)
            if message["from"] != sender or message["to"] != self._address:
                raise _Reject("signed for another sender or recipient")
        except _Reject as err:
            raise MotePostError("invalid_packet", "%s: %s" % (_MSG_PACKET, err)) from None
        # A misplaced packet's expiry cannot retire another ID's replay record.
        if expected_id is not None and message["id"] != expected_id:
            raise MotePostError("invalid_packet", _MSG_PACKET)
        if message["created"] > clock + _FUTURE_SKEW:
            raise MotePostError("future", "message created too far in the future")
        if clock >= message["expires"]:
            raise MotePostError("expired", "message has expired")
        return message

    def open(self, sender: str, packet: str, ledger: Optional[Any] = None,
             now: Optional[int] = None) -> Dict[str, Any]:
        """Verify a packet, reserve `(to, from, id)` in `ledger`, then return the message.

        A message already accepted raises `MotePostError("replay")` with
        `.id` set, even if it was re-encrypted or arrived another way.
        Verification comes first, so an expired repeat raises `expired`.
        Without `ledger` the records live in this identity object and are
        lost with it. Pass one `MemoryLedger` to share records between
        identities, or your own object with the same `reserve` method to
        keep them somewhere durable. `Inbox.open` is the durable form that
        shares a home with the Go CLI.
        """
        if ledger is not None and not callable(getattr(ledger, "reserve", None)):
            raise TypeError("expected a ledger with reserve(key, expires, now)")
        clock = _clock(now)
        message = self.verify(sender, packet, clock)
        if ledger is None:
            ledger = self._ledger
        key = "%s\n%s\n%s" % (message["to"], message["from"], message["id"])
        if ledger.reserve(key, message["expires"], clock) is not True:
            raise MotePostError("replay", "already accepted", id=message["id"])
        return message


# --------------------------------------------------------------------------
# Inbox: the on-disk layout of the Go CLI (inbox.go)
#
#   HOME/                      directory, mode 0700, not a symlink
#   HOME/identity.key          64 bytes, mode 0600: Ed25519 seed || X25519 key
#   HOME/inbox-<sha256 hex of the sender address>/     mode 0700
#   HOME/inbox-<...>/<message id>    the accepted packet, no newline, mode 0600
#
# A packet file is its own replay record. It is written to `.pending-*`,
# synced, then hard-linked to its final name, which fails if the name exists.
# --------------------------------------------------------------------------

def _io_error() -> MotePostError:
    return MotePostError("io", _MSG_IO)


def _private(path: str, directory: bool) -> None:
    """Refuse symlinks, wrong file types and any group or world permission bit."""
    info = os.lstat(path)
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not kind or (os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077):
        raise MotePostError("permissions", _MSG_PRIVATE)


def _fsync(fd: int) -> None:
    try:
        import fcntl
        if hasattr(fcntl, "F_FULLFSYNC"):
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
    except (ImportError, OSError):
        pass
    os.fsync(fd)


def _sync_dir(path: str) -> None:
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        _fsync(fd)
    except OSError as err:
        # Some filesystems cannot sync a directory. The link is still atomic.
        if err.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(fd)


def _publish(path: str, data: bytes) -> None:
    """Write, sync, then link without replacement. Raises FileExistsError if taken."""
    directory = os.path.dirname(path)
    fd, pending = tempfile.mkstemp(prefix=".pending-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            _fsync(handle.fileno())
        link = getattr(os, "link", None)
        if link is None:
            # Nothing else publishes a whole file without replacing one. Fail rather than weaken that.
            raise OSError(errno.ENOSYS, "this platform has no hard links")
        link(pending, path)
        _sync_dir(directory)
    finally:
        try:
            os.unlink(pending)
        except OSError:
            pass


def _stale(path: str, clock: int) -> bool:
    """True for a stored packet too old to hold live mail, whatever it holds.

    Its message was created at most _FUTURE_SKEW after the file was written
    and lives at most MAX_TTL, and its record outlives it by _REPLAY_GRACE.
    This trusts the file's modification time, which is when the inbox stored
    the packet. A restore that sets file times back makes a record look
    older than it is.
    """
    try:
        status = os.lstat(path)
    except OSError:
        return False
    age = clock * 10 ** 9 - status.st_mtime_ns  # whole nanoseconds: a float would round the boundary
    return stat.S_ISREG(status.st_mode) and age >= (MAX_TTL + _FUTURE_SKEW + _REPLAY_GRACE) * 10 ** 9


def _read_limited(path: str, limit: int) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(limit + 1)


def _make_dirs(path: str) -> None:
    """Create a directory and any missing parents, all with mode 0700."""
    if os.path.isdir(path):
        return
    parent = os.path.dirname(path)
    if parent and parent != path:
        _make_dirs(parent)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        if not os.path.isdir(path):
            raise


class MemoryLedger:
    """Replay records held in this process only.

    For a sandbox with no file system that lasts, such as Python compiled to
    WebAssembly. A restart forgets every record, so a packet accepted before
    it is accepted once more. Use `Inbox` where a home directory survives.
    Any object with this `reserve` method can stand in, for example one that
    inserts the key into a database under a unique constraint.
    """

    def __init__(self) -> None:
        self._expiry: Dict[str, int] = {}
        self._sweep_at = 64
        self._lock = threading.Lock()

    def reserve(self, key: str, expires: int, now: Optional[int] = None) -> bool:
        """Hold `key` until Unix second `expires`. True the first time, False while it is held.

        `now` defaults to the system clock. It only decides which expired
        keys to drop, and none is dropped until two minutes after it expired.
        """
        if not isinstance(key, str) or isinstance(expires, bool) or not isinstance(expires, int):
            raise TypeError("expected reserve(key, expires)")
        clock = _clock(now)
        with self._lock:
            if len(self._expiry) >= self._sweep_at:
                # A record outlives its message by a grace period. An open
                # that read the clock just before the expiry still meets it.
                for held in [k for k, until in self._expiry.items() if until + _REPLAY_GRACE <= clock]:
                    del self._expiry[held]
                self._sweep_at = max(64, 2 * len(self._expiry))
            if key in self._expiry:
                return False
            self._expiry[key] = expires
            return True

    def __len__(self) -> int:
        """The number of keys held, including expired keys not yet dropped."""
        return len(self._expiry)


class Inbox:
    """A persistent identity with replay protection in a private home directory.

    The layout is identical to the Go CLI's, so one `MOTEPOST_HOME` can be
    shared with it: a packet opened by either is a replay to the other, and
    either can `read` it back. With `create=True` a missing home and identity
    are created (directory 0700, `identity.key` 0600). An existing identity
    is never replaced.

    Raises `MotePostError` with `not_initialized` if the home or key is
    missing, `permissions` if either is a symlink or is accessible to group
    or others, `invalid_key`, or `io`.
    """

    def __init__(self, home: Union[str, "os.PathLike[str]"], create: bool = False):
        self._home = os.fsdecode(os.fspath(home))
        key_path = os.path.join(self._home, "identity.key")
        try:
            if create:
                _make_dirs(self._home)
            try:
                _private(self._home, True)
            except FileNotFoundError:
                raise MotePostError("not_initialized", _MSG_MISSING) from None
            try:
                _private(key_path, False)
            except FileNotFoundError:
                if not create:
                    raise MotePostError("not_initialized", _MSG_MISSING) from None
                try:
                    _publish(key_path, Identity.generate().secret())
                except FileExistsError:
                    pass  # Another process initialized first. Use its key.
            _private(key_path, False)
            self._identity = Identity.from_secret(_read_limited(key_path, 64))
        except OSError:
            raise _io_error() from None

    @property
    def address(self) -> str:
        """This inbox's public address."""
        return self._identity.address

    def __repr__(self) -> str:
        return "Inbox(%s)" % self._identity.address

    def _peer_dir(self, sender: str) -> str:
        return os.path.join(self._home, "inbox-" + hashlib.sha256(sender.encode("utf-8")).hexdigest())

    def seal(self, to: str, body: Any, ttl: int = DEFAULT_TTL, now: Optional[int] = None) -> str:
        """Sign and encrypt one message. See `Identity.seal`."""
        return self._identity.seal(to, body, ttl, now)

    def seal_id(self, to: str, body: Any, ttl: int = DEFAULT_TTL,
                now: Optional[int] = None) -> Tuple[str, str]:
        """Seal and return `(packet, message_id)`. See `Identity.seal_id`."""
        return self._identity.seal_id(to, body, ttl, now)

    def open(self, sender: str, packet: str, now: Optional[int] = None) -> Dict[str, Any]:
        """Verify a packet, atomically reserve `(to, from, id)`, then return the message.

        The ciphertext is saved under the home directory. A packet whose
        message was already accepted raises `MotePostError("replay")` with
        `.id` set, even if it was re-encrypted or arrived another way.
        Recover the message with `read`. Verification comes first, so an
        expired repeat raises `expired`.
        """
        if isinstance(packet, (bytes, bytearray)):
            packet = bytes(packet).decode("latin-1")
        message = self._identity.verify(sender, packet, now)
        directory = self._peer_dir(sender)
        try:
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
            _private(directory, True)
            _sync_dir(self._home)
            try:
                _publish(os.path.join(directory, message["id"]), packet.encode("ascii"))
            except FileExistsError:
                raise MotePostError(
                    "replay", "already accepted, recover with read --from ADDRESS --id ID",
                    id=message["id"]) from None
        except OSError:
            raise _io_error() from None
        return message

    def read(self, sender: str, message_id: str, now: Optional[int] = None) -> Dict[str, Any]:
        """Return a previously accepted, unexpired message by its signed ID.

        The stored packet is verified again. Raises `MotePostError` with
        `invalid_id`, `invalid_address`, `not_found`, `expired` or
        `invalid_packet`.
        """
        if not valid_id(message_id):
            raise MotePostError("invalid_id", "expected 32 lowercase hexadecimal characters")
        _address_keys(sender)
        path = os.path.join(self._peer_dir(sender), message_id)
        try:
            try:
                _private(os.path.dirname(path), True)
                _private(path, False)
            except FileNotFoundError:
                raise MotePostError("not_found", "no such inbox message for this peer") from None
            data = _read_limited(path, MAX_PACKET)
        except OSError:
            raise _io_error() from None
        return self._identity._verify(sender, data.decode("latin-1"), now, expected_id=message_id)

    def prune(self, sender: str, now: Optional[int] = None) -> int:
        """Remove this sender's packets that expired at least two minutes ago. Returns how many.

        Only packets that still authenticate and have expired are removed, so
        live replay records stay. The two minutes keep a record in place for
        an open that read the clock just before the expiry. A stored packet
        that no longer verifies, such as one an older release accepted, is
        removed once it was stored too long ago to hold live mail. If another
        stored packet cannot be read, the first such error is raised after
        the pass completes.
        """
        _address_keys(sender)
        clock = _clock(now)
        directory = self._peer_dir(sender)
        try:
            try:
                _private(directory, True)
            except FileNotFoundError:
                return 0
            names = sorted(os.listdir(directory))
        except OSError:
            raise _io_error() from None
        removed = 0
        first: Optional[MotePostError] = None
        for name in names:
            if not valid_id(name):
                continue
            path = os.path.join(directory, name)
            try:
                self.read(sender, name, clock)
                continue
            except MotePostError as err:
                if err.code == "not_found":
                    continue
                unreadable = err.code == "invalid_packet" and _stale(path, clock)
                if err.code != "expired" and not unreadable:
                    first = first or err
                    continue
            if not unreadable:
                try:
                    self.read(sender, name, max(1, clock - _REPLAY_GRACE))
                    continue  # expired less than the grace period ago
                except MotePostError as err:
                    if err.code != "expired":
                        continue
            try:
                os.remove(path)
            except FileNotFoundError:
                continue
            except OSError:
                first = first or _io_error()
                continue
            removed += 1
        if first is not None:
            raise first
        return removed


# --------------------------------------------------------------------------
# Relay client: docs/relay.md, section "HTTP contract"
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"mp[rvw]1\.[0-9a-f]{64}")
_RELAY_ID_RE = re.compile(r"r_[0-9a-f]{32}")
_ORIGIN_RE = re.compile(r"(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?/?", re.IGNORECASE)
_ROUTE = "/v1/packets"


def _relay_config(message: str) -> MotePostError:
    return MotePostError("relay_config", message)


def _bounded(base: Any, deadline: float) -> Any:
    """Return a urllib handler like `base` whose waits on a connection all end by `deadline`.

    http.client gives every read the whole timeout again, and it reads the
    status line, headers, chunk sizes and trailers a line at a time. A relay
    that sends a byte now and then could hold such a call without limit.
    Here each wait gets only the time that is left.
    """

    def left() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("timed out")
        return remaining

    def connect(address: Any, timeout: Any = None, source_address: Any = None, **_: Any) -> Any:
        """Like socket.create_connection, which gives each address the whole timeout.

        Here the addresses not yet tried share the time that is left, so one
        that does not answer leaves time for the next.
        """
        found = socket.getaddrinfo(address[0], address[1], 0, socket.SOCK_STREAM)
        failure: Optional[OSError] = None
        for index, (family, kind, proto, _name, target) in enumerate(found):
            sock = None
            try:
                sock = socket.socket(family, kind, proto)
                sock.settimeout(left() / (len(found) - index))
                if source_address:
                    sock.bind(source_address)
                sock.connect(target)
                return sock
            except OSError as err:
                failure = err
                if sock is not None:
                    sock.close()
        raise failure if failure is not None else OSError("the name has no address")

    class Raw(io.RawIOBase):
        def __init__(self, sock: Any) -> None:
            self._sock = sock
            self._file = sock.makefile("rb", buffering=0)

        def readable(self) -> bool:
            return True

        def readinto(self, buffer: Any) -> Optional[int]:
            self._sock.settimeout(left())
            return self._file.readinto(buffer)  # type: ignore[no-any-return]

        def close(self) -> None:
            if not self.closed:
                try:
                    self._file.close()
                finally:
                    super().close()

    class Lines(io.BufferedReader):
        last = b""  # the line read last

        def readline(self, *limit: Any) -> bytes:
            self.last = super().readline(*limit)
            return self.last

    class Response(http.client.HTTPResponse):
        def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
            super().__init__(sock, *args, **kwargs)
            self.fp.close()
            self.fp = Lines(Raw(sock))

        def begin(self) -> None:
            super().begin()
            if self.fp.last not in (b"\r\n", b"\n"):
                # http.client takes the end of the input for the end of the
                # headers, so a reply cut inside them would pass for a whole one.
                self.close()
                raise http.client.RemoteDisconnected("the reply ended inside its headers")

    class Handler(base):  # type: ignore[misc, valid-type]
        def do_open(self, http_class: Any, req: Any, **http_conn_args: Any) -> Any:
            class Connection(http_class):  # type: ignore[misc, valid-type]
                response_class = Response

                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    super().__init__(*args, **kwargs)
                    self._create_connection = connect

                # http.client assigns the socket here: the plain one after
                # connecting, then the TLS one after the handshake. What
                # follows each, a handshake or the request, gets what is left.
                @property
                def sock(self) -> Any:
                    return self.__dict__.get("_held")

                @sock.setter
                def sock(self, value: Any) -> None:
                    self.__dict__["_held"] = value
                    if value is not None:
                        value.settimeout(left())

                def _tunnel(self) -> None:
                    super()._tunnel()
                    # A proxy may take most of the time to answer. The
                    # handshake that follows gets what is left, not the
                    # time set before the proxy's reply was read.
                    self.sock.settimeout(left())

            return super().do_open(Connection, req, **http_conn_args)

    return Handler()


class Relay:
    """Client for one mailbox capability on one relay origin.

    `origin` is an HTTPS origin without path, query, credentials or
    fragment. Plain HTTP is accepted only for a literal loopback IP address.
    `token` is `mpw1.` (post), `mpr1.` (list, fetch, ack) or `mpv1.` (list,
    fetch) plus 64 lowercase hex characters. One trailing line feed is
    removed, as for a token file. The token is sent only in the
    `Authorization` header of requests to this origin. Redirects are never
    followed. A relay cannot prove who sent a packet: open what you fetch
    with a pinned sender address.

    Raises `MotePostError("relay_config")` for a bad origin or token. The
    methods raise `invalid_packet`, `invalid_id`, `unauthorized`,
    `not_found`, `full`, `unavailable` or `invalid_response`. Error messages
    are fixed strings and never echo the relay's response.

    `timeout`, in seconds, bounds the call once the relay's name has been
    looked up. Every wait on the connection gets only the time that is
    left, so a relay cannot hold a call longer by answering slowly. The
    addresses the name resolves to share that time, so one that does not
    answer leaves time for the next. Looking up the name has no limit here.

    Over HTTP/1 a reply must state its length. One that does not is
    `invalid_response`.
    """

    def __init__(self, origin: str, token: str, timeout: float = 15.0):
        bad_origin = _relay_config("relay requires an HTTPS origin or literal HTTP loopback origin")
        match = _ORIGIN_RE.fullmatch(origin) if isinstance(origin, str) else None
        if match is None:
            raise bad_origin
        scheme, host, port = match.group(1).lower(), match.group(2), match.group(3)
        loopback = False
        try:
            if host.startswith("["):
                address: Any = ipaddress.IPv6Address(host[1:-1])
                address = address.ipv4_mapped or address
            else:
                address = ipaddress.IPv4Address(host)
            loopback = address.is_loopback
        except ValueError:
            if host.startswith("["):
                raise bad_origin from None
        if (port is not None and not 0 < int(port) < 65536) or (scheme != "https" and not loopback):
            raise bad_origin
        if isinstance(token, str) and token.endswith("\n"):
            token = token[:-1]
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            raise _relay_config("invalid relay token")
        self._origin = "%s://%s%s" % (scheme, host, ":" + port if port else "")
        self._token = token
        self._timeout = float(timeout)
        # Like the reference, never send a loopback request through a proxy.
        self._direct = loopback or host.lower() == "localhost"

    @classmethod
    def from_token_file(cls, origin: str, path: Union[str, "os.PathLike[str]"],
                        timeout: float = 15.0) -> "Relay":
        """Load the token from a private file, as the reference CLI's `--token-file` does.

        The file must be a regular file, not a symlink, of at most 128 bytes
        with no group or world permission bits. This keeps the token out of
        command lines and prompts.
        """
        try:
            info = os.lstat(path)
            if (not stat.S_ISREG(info.st_mode) or info.st_size > 128
                    or (os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077)):
                raise OSError
            with open(path, "rb") as handle:
                token = handle.read(129).decode("ascii")
        except (OSError, ValueError):
            raise _relay_config("invalid or insecure relay token file") from None
        return cls(origin, token, timeout)

    def __repr__(self) -> str:
        return "Relay(%s)" % self._origin

    def _request(self, method: str, path: str, data: Optional[bytes], want: int, limit: int) -> bytes:
        write = self._token.startswith("mpw1.")
        if (method == "POST") != write or (method == "DELETE" and not self._token.startswith("mpr1.")):
            raise MotePostError("unauthorized", "invalid relay capability or operation")
        request = urllib.request.Request(self._origin + _ROUTE + path, data=data, method=method)
        request.add_header("Authorization", "Bearer " + self._token)
        if data is not None:
            request.add_header("Content-Type", "application/octet-stream")
        # No redirect or error handlers are installed, so every status comes
        # back as it is and a redirect is never followed.
        opener = urllib.request.OpenerDirector()
        opener.addheaders = [("User-Agent", "motepost-portable")]
        if not self._direct:
            opener.add_handler(urllib.request.ProxyHandler(urllib.request.getproxies_environment()))
        deadline = time.monotonic() + self._timeout
        opener.add_handler(_bounded(urllib.request.HTTPHandler, deadline))
        if hasattr(urllib.request, "HTTPSHandler"):
            opener.add_handler(_bounded(urllib.request.HTTPSHandler, deadline))
        try:
            response = opener.open(request, timeout=self._timeout)
        except Exception:
            raise MotePostError("unavailable", "relay unavailable") from None
        try:
            status = response.status
            if status != want:
                if status in (401, 403):
                    raise MotePostError("unauthorized", "invalid relay capability or operation")
                if status == 404:
                    raise MotePostError("not_found", "relay packet not found")
                if status == 429:
                    raise MotePostError("full", "relay mailbox full")
                if status in (400, 413):
                    # This relay will never take the request as sent. A retry cannot help.
                    raise MotePostError("invalid_packet", "invalid relay packet")
                raise MotePostError("unavailable", "relay unavailable")
            if getattr(response, "length", 0) is None and not getattr(response, "chunked", False):
                # The reply states no length and ends where the connection
                # closes, so one that was cut would pass for a whole one.
                raise MotePostError("invalid_response", "invalid relay response")
            body = b""
            try:
                while len(body) <= limit:
                    chunk = response.read1(min(65536, limit + 1 - len(body)))
                    if not chunk:
                        break
                    body += chunk
                # read1 reports a connection that closed early as the end of
                # the reply. The length still owed tells the two apart.
                if len(body) <= limit and response.length:
                    raise OSError("the reply ended early")
            except Exception:
                # The reply stopped part way: a timeout or a dropped connection.
                raise MotePostError("unavailable", "relay unavailable") from None
            if len(body) > limit:
                raise MotePostError("invalid_response", "invalid relay response")
            return body
        finally:
            response.close()

    @staticmethod
    def _member(body: bytes, name: str) -> Any:
        """Parse `{"<name>": value}` strictly and return the value."""
        try:
            value = _Json(_decode_utf8(body), 4).document(False)
        except _Reject:
            value = None
        if type(value) is not dict or list(value) != [name]:
            raise MotePostError("invalid_response", "invalid relay response")
        return value[name]

    @staticmethod
    def _packet(packet: Any) -> bool:
        if isinstance(packet, (bytes, bytearray)):
            packet = bytes(packet).decode("latin-1")
        if not isinstance(packet, str) or not 4 < len(packet) <= MAX_PACKET or packet[:4] not in ("mp1.", "mp2."):
            return False
        try:
            _b64u_decode(packet[4:])
        except _Reject:
            return False
        return True

    @staticmethod
    def _relay_id(relay_id: Any) -> str:
        if not isinstance(relay_id, str) or not _RELAY_ID_RE.fullmatch(relay_id):
            raise MotePostError("invalid_id", "expected r_ followed by 32 lowercase hexadecimal characters")
        return relay_id

    def post(self, packet: str) -> str:
        """Upload one sealed packet with a write token and return its relay ID.

        A success means the relay stored it, not that the peer read it. If
        the response is lost, post the same saved packet again.
        """
        if not self._packet(packet):
            raise MotePostError("invalid_packet", "invalid relay packet")
        if isinstance(packet, str):
            packet = packet.encode("ascii")  # type: ignore[assignment]
        relay_id = self._member(self._request("POST", "", bytes(packet), 201, 128), "id")  # type: ignore[arg-type]
        if not isinstance(relay_id, str) or not _RELAY_ID_RE.fullmatch(relay_id):
            raise MotePostError("invalid_response", "invalid relay response")
        return relay_id

    def list(self) -> List[str]:
        """Return the relay IDs waiting in this mailbox, oldest first, without consuming them."""
        ids = self._member(self._request("GET", "", None, 200, 16384), "ids")
        if type(ids) is not list or len(ids) > 256 or len(set(map(str, ids))) != len(ids):
            raise MotePostError("invalid_response", "invalid relay response")
        for relay_id in ids:
            if not isinstance(relay_id, str) or not _RELAY_ID_RE.fullmatch(relay_id):
                raise MotePostError("invalid_response", "invalid relay response")
        return ids

    def fetch(self, relay_id: str) -> str:
        """Return the packet stored under a relay ID without consuming it.

        The packet is unauthenticated until `Inbox.open` verifies it.
        """
        body = self._request("GET", "/" + self._relay_id(relay_id), None, 200, MAX_PACKET)
        packet = body.decode("latin-1")
        if not self._packet(packet):
            raise MotePostError("invalid_response", "invalid relay response")
        return packet

    def ack(self, relay_id: str) -> None:
        """Delete a relay item with a read token. Do this after durable processing."""
        self._request("DELETE", "/" + self._relay_id(relay_id), None, 204, 0)


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

_COMMANDS = {
    "init": "",
    "address": "",
    "seal": "--to ADDRESS [--ttl SECONDS] [--format packet|json]",
    "open": "--from ADDRESS",
    "read": "--from ADDRESS --id MESSAGE_ID",
}


def _parse_flags(name: str, args: List[str]) -> Dict[str, str]:
    """Require each `--flag value` pair of the command's grammar exactly once."""
    grammar = _COMMANDS.get(name)
    if grammar is None:
        raise MotePostError("usage", "unknown command, expected init, seal, open or read")
    required = {word.strip("[")[2:]: not word.startswith("[")
                for word in grammar.split() if word.strip("[").startswith("--")}
    usage = MotePostError("usage", ("expected motepost_portable.py %s %s" % (name, grammar)).strip())
    flags: Dict[str, str] = {}
    for i in range(0, len(args), 2):
        key = args[i][2:] if args[i].startswith("--") else ""
        if key not in required or key in flags or i + 1 >= len(args) or not args[i + 1]:
            raise usage
        flags[key] = args[i + 1]
    if any(needed and key not in flags for key, needed in required.items()):
        raise usage
    return flags


def _default_home() -> str:
    home = os.environ.get("MOTEPOST_HOME", "")
    if not home:
        base = os.environ.get("USERPROFILE" if os.name == "nt" else "HOME", "")
        if not base:
            raise _io_error()
        home = os.path.join(base, ".motepost")
    return os.path.normpath(home)


def _read_stdin(limit: int) -> bytes:
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit:
        raise MotePostError("too_large", "stdin exceeds protocol limit")
    return data


def _command(args: List[str]) -> str:
    """Run one command and return its single output line."""
    if not args or args[0] in ("help", "--help"):
        return _compact({"name": "motepost_portable", "protocol": 1, "commands": _COMMANDS,
                         "home": "MOTEPOST_HOME or ~/.motepost (private, local)",
                         "crypto": crypto_backend()})
    name = args[0]
    flags = _parse_flags(name, args[1:])
    if name == "read" and not valid_id(flags["id"]):
        raise MotePostError("invalid_id", "expected 32 lowercase hexadecimal characters")
    style = flags.get("format", "packet")
    if style not in ("packet", "json"):
        raise MotePostError("usage", "expected --format packet or json")
    inbox = Inbox(_default_home(), create=name == "init")
    sender = flags.get("from", "")
    if sender:
        _address_keys(sender)
    if name in ("init", "address"):  # address reports an identity and never makes one
        return _compact({"address": inbox.address})
    if name == "read":
        return _compact(inbox.read(sender, flags["id"]))
    if name == "seal":
        ttl = flags.get("ttl", str(DEFAULT_TTL))
        if not re.fullmatch(r"[+-]?[0-9]{1,18}", ttl):
            raise MotePostError("invalid_ttl", "ttl must be 1 to 604800 seconds")
        packet, message_id = inbox.seal_id(flags["to"], _read_stdin(MAX_BODY), int(ttl))
        # Only the recipient can open the packet. Sealing is the sender's
        # one chance to keep the ID that a reply will name.
        return packet if style == "packet" else _compact({"message_id": message_id, "packet": packet})
    # open: accept the line terminator the reference CLI emits for pipes.
    packet = _read_stdin(MAX_PACKET + 2).decode("latin-1")
    if packet.endswith("\n"):
        packet = packet[:-1]
    if packet.endswith("\r"):
        packet = packet[:-1]
    return _compact(inbox.open(sender, packet))


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point. One line on stdout, or one JSON error line on stderr and exit 1."""
    try:
        line = _command(list(sys.argv[1:] if argv is None else argv))
        sys.stdout.buffer.write(line.encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()
        return 0
    except MotePostError as err:
        fault = {"code": err.code, "message": err.message}
        if err.id:
            fault["id"] = err.id
    except Exception:
        fault = {"code": "io", "message": _MSG_IO}
    sys.stderr.buffer.write(_compact({"error": fault}).encode("utf-8") + b"\n")
    sys.stderr.buffer.flush()
    return 1


if __name__ == "__main__":
    sys.exit(main())
