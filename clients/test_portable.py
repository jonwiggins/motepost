#!/usr/bin/env python3
"""Tests for motepost_portable.py.

Run from the repository root:

    python3 clients/test_portable.py [path/to/motepost]

Offline tests cover every conformance case in interop/corpus.json, the frozen
packet in interop/v1.json, published vectors for each primitive, strictness
cases beyond the corpus, the inbox, the command line and the relay client.
Live tests exchange mail with the reference CLI (default ./bin/motepost) and
are skipped with a message if it is missing.

Tests run on the pure backend and also on cryptography when selected.
MOTEPOST_BACKEND=cryptography requires the latter to run.
"""

import argparse
import base64
import hashlib
import http.server
import io
import json
import os
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import motepost_portable as mp  # noqa: E402
import motepost_wait as waiter  # noqa: E402

MODULE = HERE / "motepost_portable.py"
BINARY = ROOT / "bin" / "motepost"
CORPUS = json.loads((ROOT / "interop" / "corpus.json").read_text(encoding="utf-8"))
FROZEN = json.loads((ROOT / "interop" / "v1.json").read_text(encoding="utf-8"))

INITIAL_BACKEND = mp.crypto_backend()
REQUIRED = os.environ.get("MOTEPOST_BACKEND", "auto")
FORCED_PURE = REQUIRED == "pure" or os.environ.get("MOTEPOST_PURE", "") not in ("", "0")
BACKENDS = ["pure"]
if INITIAL_BACKEND == "cryptography":
    BACKENDS.append("cryptography")
elif REQUIRED == "cryptography":
    raise RuntimeError("the required cryptography backend was not selected")

COUNTS = {}
H = bytes.fromhex
DOMAIN = b"motepost/1/sign\x00"
INFO = b"motepost/1/box"
P25519 = (1 << 255) - 19
ID = "00112233445566778899aabbccddeeff"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def fixture_identity(entry):
    return mp.Identity.from_secret(unb64(entry["ed25519_seed"]) + unb64(entry["x25519_test_scalar"]))


def body_bytes(case):
    """The exact bytes of a corpus body. A case with no body member is the empty input."""
    if "gen" in case:
        gen = case["gen"]
        return (gen["prefix"] + gen["fill"] * gen["count"] + gen["suffix"]).encode("utf-8")
    if "body_b64" in case:
        return unb64(case["body_b64"])
    return case.get("body", "").encode("utf-8")


def outcome(function, *args, **kwargs):
    """Return ("ok", value) or (error code, MotePostError)."""
    try:
        return "ok", function(*args, **kwargs)
    except mp.MotePostError as err:
        return err.code, err


def nest(opening, closing, count, inner="0"):
    return opening * count + inner + closing * count


def envelope(sender, recipient, clock, **members):
    """Message bytes from ordered members, valid for an hour from `clock`.

    Each keyword replaces one member with raw JSON text, and None removes it.
    Write `from_` for the member `from`.
    """
    fields = {
        "v": "1", "id": '"%s"' % secrets.token_hex(16), "from": '"%s"' % sender, "to": '"%s"' % recipient,
        "created": str(clock), "expires": str(clock + 3600), "body": '{"text":"hello"}',
    }
    for name, value in members.items():
        name = name.rstrip("_")
        if value is None:
            fields.pop(name, None)
        else:
            fields[name] = value
    return ("{" + ",".join('"%s":%s' % item for item in fields.items()) + "}").encode("utf-8")


def craft(signer, recipient, message, signature=None, domain=DOMAIN, info=INFO, aad=b""):
    """Sign and box arbitrary message bytes, bypassing every sender-side check."""
    if signature is None:
        signature = mp._ed25519_sign(signer._seed, domain + message)
    _, box_public = mp._parse_address(recipient)
    return "mp1." + mp._b64u_encode(mp._hpke_seal(box_public, info, aad, signature + message))


def unbox(identity, packet):
    """Return the signature and exact signed bytes inside a packet."""
    plain = mp._hpke_open(identity._box_key, identity._box_public, INFO, b"", mp._b64u_decode(packet[4:]))
    return plain[:64], plain[64:]


class BackendCase(unittest.TestCase):
    """Runs with one crypto backend selected and restores the default afterwards."""

    backend = "pure"

    def setUp(self):
        mp._select_backend(self.backend)
        self.addCleanup(mp._select_backend, INITIAL_BACKEND)
        self.assertEqual(mp.crypto_backend(), self.backend)


def per_backend(*bases):
    """Class decorator: create one TestCase per available backend from a plain mixin.

    The mixin itself is not a TestCase, so it runs only through the classes
    made here, named `<Mixin>_pure` and `<Mixin>_cryptography`.
    """
    def decorate(mixin):
        for name in BACKENDS:
            case = type("%s_%s" % (mixin.__name__, name), (mixin, *bases, BackendCase), {"backend": name})
            case.__module__ = mixin.__module__
            globals()[case.__name__] = case
        return mixin
    return decorate


# --------------------------------------------------------------------------
# Published vectors
# --------------------------------------------------------------------------

LOW_ORDER_U = [
    0, 1, P25519 - 1, P25519, P25519 + 1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
]

ED25519_VECTORS = [  # RFC 8032 section 7.1, tests 1 to 3: secret, public, message, signature
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]

# RFC 8439 section 2.8.2
AEAD_KEY = H("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
AEAD_NONCE = H("070000004041424344454647")
AEAD_AAD = H("50515253c0c1c2c3c4c5c6c7")
AEAD_PLAIN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
              b"sunscreen would be it.")
AEAD_CIPHER = H(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116")
AEAD_TAG = H("1ae10b594f09e26a7e902ecbd0600691")

# RFC 9180 appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, Base
HPKE_INFO = H("4f6465206f6e2061204772656369616e2055726e")
HPKE_IKM_E = H("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b")
HPKE_SK_E = H("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600")
HPKE_PK_E = H("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
HPKE_IKM_R = H("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")
HPKE_SK_R = H("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
HPKE_PK_R = H("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
HPKE_SHARED = H("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7")
HPKE_KEY = H("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91")
HPKE_BASE_NONCE = H("5c4d98150661b848853b547f")
HPKE_AAD = H("436f756e742d30")
HPKE_PLAIN = H("4265617574792069732074727574682c20747275746820626561757479")
HPKE_CIPHER = H("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28")


@per_backend()
class Vectors:
    def test_x25519_rfc7748(self):
        for scalar, u, out in [  # section 5.2
            ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
            ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
        ]:
            self.assertEqual(mp._x25519(H(scalar), H(u)).hex(), out)
        nine = (9).to_bytes(32, "little")
        self.assertEqual(mp._x25519(nine, nine).hex(),  # one iteration
                         "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        # section 6.1
        alice = H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = H("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        alice_public, bob_public = mp._x25519_public(alice), mp._x25519_public(bob)
        self.assertEqual(alice_public.hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(bob_public.hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(mp._dh(alice, bob_public).hex(), shared)
        self.assertEqual(mp._dh(bob, alice_public).hex(), shared)

    def test_x25519_rejects_all_zero_shared_secret(self):
        private = H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        for u in LOW_ORDER_U:
            with self.subTest(u=u), self.assertRaises(mp._CryptoError):
                mp._dh(private, u.to_bytes(32, "little"))

    def test_x25519_ignores_the_high_bit_and_reduces(self):
        private = secrets.token_bytes(32)
        public = mp._x25519_public(secrets.token_bytes(32))
        masked = public[:31] + bytes([public[31] | 0x80])
        self.assertEqual(mp._dh(private, masked), mp._dh(private, public))
        self.assertEqual(mp._dh(private, (P25519 + 9).to_bytes(32, "little")), mp._x25519_public(private))

    def test_ed25519_rfc8032(self):
        for number, (secret, public, message, signature) in enumerate(ED25519_VECTORS, 1):
            with self.subTest(test=number):
                secret, public, message, signature = H(secret), H(public), H(message), H(signature)
                self.assertEqual(mp._ed25519_public(secret), public)
                self.assertEqual(mp._ed25519_sign(secret, message), signature)
                self.assertTrue(mp._ed25519_verify(public, message, signature))
                self.assertFalse(mp._ed25519_verify(public, message + b"\x00", signature))
                self.assertFalse(mp._ed25519_verify(public, message, signature[:63] + bytes([signature[63] ^ 1])))
                self.assertFalse(mp._ed25519_verify(public, message, bytes([signature[0] ^ 1]) + signature[1:]))
                self.assertFalse(mp._ed25519_verify(public, message, signature[:63]))
                self.assertFalse(mp._ed25519_verify(H(ED25519_VECTORS[number % 3][1]), message, signature))

    def test_ed25519_rejects_noncanonical_s(self):
        for secret, public, message, signature in ED25519_VECTORS:
            signature = H(signature)
            s = int.from_bytes(signature[32:], "little")
            for extra in (mp._L, 2 * mp._L):
                forged = signature[:32] + (s + extra).to_bytes(32, "little")
                self.assertFalse(mp._ed25519_verify(H(public), H(message), forged))

    def test_ed25519_rejects_keys_off_the_curve(self):
        y = 2
        while mp._ed_decode(y.to_bytes(32, "little")) is not None:
            y += 1
        _, _, message, signature = ED25519_VECTORS[0]
        self.assertFalse(mp._ed25519_verify(y.to_bytes(32, "little"), H(message), H(signature)))

    def test_chacha20_poly1305_rfc8439(self):
        boxed = mp._aead_seal(AEAD_KEY, AEAD_NONCE, AEAD_AAD, AEAD_PLAIN)
        self.assertEqual(boxed, AEAD_CIPHER + AEAD_TAG)
        self.assertEqual(mp._aead_open(AEAD_KEY, AEAD_NONCE, AEAD_AAD, boxed), AEAD_PLAIN)
        for damaged in (boxed[:-1] + bytes([boxed[-1] ^ 1]), bytes([boxed[0] ^ 1]) + boxed[1:], boxed[:-1], b""):
            with self.assertRaises(mp._CryptoError):
                mp._aead_open(AEAD_KEY, AEAD_NONCE, AEAD_AAD, damaged)
        with self.assertRaises(mp._CryptoError):
            mp._aead_open(AEAD_KEY, AEAD_NONCE, b"", boxed)

    def test_aead_matches_the_pure_code_at_block_boundaries(self):
        key, nonce = bytes(range(32)), bytes(range(12))
        for size in (0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 4096, 70001):
            plain = bytes((i * 131 + size) % 251 for i in range(size))
            with self.subTest(size=size):
                boxed = mp._aead_seal(key, nonce, b"a", plain)
                self.assertEqual(boxed, mp._pure_aead_seal(key, nonce, b"a", plain))
                self.assertEqual(mp._pure_aead_open(key, nonce, b"a", boxed), plain)
                self.assertEqual(mp._aead_open(key, nonce, b"a", boxed), plain)

    def test_hkdf_sha256_rfc5869(self):
        prk = mp._hkdf_extract(H("000102030405060708090a0b0c"), H("0b" * 22))  # appendix A.1
        self.assertEqual(prk.hex(), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        self.assertEqual(
            mp._hkdf_expand(prk, H("f0f1f2f3f4f5f6f7f8f9"), 42).hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_hpke_rfc9180_a2(self):
        def derive_key_pair(ikm):  # RFC 9180 section 7.1.3 for X25519
            prk = mp._labeled_extract(mp._KEM_SUITE, b"", b"dkp_prk", ikm)
            return mp._labeled_expand(mp._KEM_SUITE, prk, b"sk", b"", 32)

        self.assertEqual(derive_key_pair(HPKE_IKM_E), HPKE_SK_E)
        self.assertEqual(derive_key_pair(HPKE_IKM_R), HPKE_SK_R)
        self.assertEqual(mp._x25519_public(HPKE_SK_E), HPKE_PK_E)
        self.assertEqual(mp._x25519_public(HPKE_SK_R), HPKE_PK_R)
        dh = mp._dh(HPKE_SK_E, HPKE_PK_R)
        eae_prk = mp._labeled_extract(mp._KEM_SUITE, b"", b"eae_prk", dh)
        self.assertEqual(mp._labeled_expand(mp._KEM_SUITE, eae_prk, b"shared_secret", HPKE_PK_E + HPKE_PK_R, 32),
                         HPKE_SHARED)
        self.assertEqual(mp._hpke_key(dh, HPKE_PK_E, HPKE_PK_R, HPKE_INFO), (HPKE_KEY, HPKE_BASE_NONCE))
        # First encryption, sequence number 0
        boxed = mp._hpke_seal(HPKE_PK_R, HPKE_INFO, HPKE_AAD, HPKE_PLAIN, _ephemeral=HPKE_SK_E)
        self.assertEqual(boxed, HPKE_PK_E + HPKE_CIPHER)
        self.assertEqual(mp._hpke_open(HPKE_SK_R, HPKE_PK_R, HPKE_INFO, HPKE_AAD, boxed), HPKE_PLAIN)
        for info, aad in ((HPKE_INFO + b"\x00", HPKE_AAD), (HPKE_INFO, b"")):
            with self.assertRaises(mp._CryptoError):
                mp._hpke_open(HPKE_SK_R, HPKE_PK_R, info, aad, boxed)
        fresh = mp._hpke_seal(HPKE_PK_R, HPKE_INFO, b"", b"again")
        self.assertNotEqual(fresh[:32], HPKE_PK_E)
        self.assertEqual(mp._hpke_open(HPKE_SK_R, HPKE_PK_R, HPKE_INFO, b"", fresh), b"again")


class PureInternals(unittest.TestCase):
    def test_poly1305_rfc8439(self):  # section 2.5.2
        key = H("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        self.assertEqual(mp._poly1305(key, b"Cryptographic Forum Research Group").hex(),
                         "a8061dc1305136c6c22b8baf0c0127a9")

    def test_chacha20_block_rfc8439(self):  # section 2.3.2
        stream = mp._chacha20_stream(bytes(range(32)), 1, H("000000090000004a00000000"), 64)
        self.assertEqual(stream.hex(),
                         "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                         "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")

    def test_chacha20_lanes_equal_single_blocks(self):
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        for start, blocks in ((0, 1), (1, 2), (7, 5), (0xFFFFFF00, 200), (3, 300)):
            together = mp._chacha20_stream(key, start, nonce, 64 * blocks)
            apart = b"".join(mp._chacha20_stream(key, start + i, nonce, 64) for i in range(blocks))
            self.assertEqual(together, apart)
            self.assertEqual(mp._chacha20_stream(key, start, nonce, 64 * blocks - 37), apart[:-37])
        self.assertEqual(mp._chacha20_stream(key, 0, nonce, 0), b"")
        with self.assertRaises(mp._CryptoError):
            mp._chacha20_stream(key, 0xFFFFFFFF, nonce, 65)

    def test_strict_base64url(self):
        for size in range(0, 40):
            raw = secrets.token_bytes(size)
            self.assertEqual(mp._b64u_decode(b64(raw)), raw)
        for text in ("A", "AAAAA", "AB", "AAB", "AA==", "AA=", "A A", "AA\n", "+/8", "AA.", "\u00e9A", "QUJDRB"):
            with self.subTest(text=text), self.assertRaises(mp._Reject):
                mp._b64u_decode(text)
        # Every final character: accepted exactly when re-encoding reproduces it.
        for head in ("", "AAAA"):
            for a in ALPHABET:
                for text in (head + "A" + a, head + "AA" + a):
                    padded = text + "=" * (-len(text) % 4)
                    canonical = b64(base64.urlsafe_b64decode(padded)) == text
                    self.assertEqual(outcome_ok(mp._b64u_decode, text), canonical, text)
        for bad in (b"AAAA", None, 5):
            with self.assertRaises(mp._Reject):
                mp._b64u_decode(bad)

    def test_point_decoding_matches_the_reference(self):
        identity = bytes([1]) + bytes(31)
        self.assertEqual(mp._ed_decode(identity)[:2], (0, 1))
        # Go accepts the sign bit on x = 0 and a y that is not reduced.
        self.assertEqual(mp._ed_decode(identity[:31] + b"\x80")[:2], (0, 1))
        self.assertEqual(mp._ed_decode((P25519 + 1).to_bytes(32, "little"))[:2], (0, 1))
        for _, public, _, _ in ED25519_VECTORS:
            self.assertEqual(mp._ed_encode(mp._ed_decode(H(public))), H(public))

    def test_backend_selection(self):
        self.assertIn(INITIAL_BACKEND, ("pure", "cryptography"))
        if FORCED_PURE:
            self.assertEqual(INITIAL_BACKEND, "pure")
        else:
            self.assertEqual(INITIAL_BACKEND, BACKENDS[-1])
        with self.assertRaises(ValueError):
            mp._select_backend("openssl")
        self.assertEqual(mp.crypto_backend(), INITIAL_BACKEND)
        for value, expected in (("1", "pure"), ("0", BACKENDS[-1] if not FORCED_PURE else None)):
            if expected is None:
                continue
            done = subprocess.run(
                [sys.executable, "-B", "-c", "import motepost_portable as m; print(m.crypto_backend())"],
                cwd=str(HERE), env={**os.environ, "MOTEPOST_BACKEND": "auto", "MOTEPOST_PURE": value},
                capture_output=True, timeout=60)
            self.assertEqual(done.stdout.decode().strip(), expected, done.stderr.decode())

    def test_backend_failure_never_downgrades(self):
        for failure in (ModuleNotFoundError("missing dependency"), RuntimeError("self-check failed")):
            with mock.patch("importlib.util.find_spec", return_value=object()), \
                    mock.patch.object(mp, "_accelerated", side_effect=failure):
                for selection in ("auto", "cryptography"):
                    with self.assertRaises(type(failure)):
                        mp._select_backend(selection)
                    self.assertEqual(mp.crypto_backend(), INITIAL_BACKEND)

    def test_backend_with_standard_library_only(self):
        # -S removes site packages. An explicitly required backend must fail
        # before init can create a key, even if a legacy flag conflicts.
        with tempfile.TemporaryDirectory() as root:
            home = Path(root) / "unused"
            for backend, legacy, expect in (("auto", "0", "pure"), ("pure", "0", "pure"),
                                            ("cryptography", "0", None), ("cryptography", "1", None),
                                            ("unknown", "0", None)):
                env = {**os.environ, "MOTEPOST_HOME": str(home), "MOTEPOST_BACKEND": backend,
                       "MOTEPOST_PURE": legacy}
                result = subprocess.run([sys.executable, "-I", "-S", "-B", MODULE, "help" if expect else "init"],
                                        env=env, capture_output=True, timeout=30)
                if expect:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["crypto"], expect)
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, b""))
                    self.assertEqual(json.loads(result.stderr)["error"]["code"], "backend")
                    wait = subprocess.run(
                        [sys.executable, "-E", "-S", "-B", HERE / "motepost_wait.py", "--once"],
                        env=env, capture_output=True, timeout=30,
                    )
                    self.assertEqual((wait.returncode, wait.stdout), (2, b""))
                    self.assertEqual(json.loads(wait.stderr)["error"]["code"], "backend")
                self.assertFalse(home.exists())


def outcome_ok(function, *args):
    try:
        function(*args)
    except mp._Reject:
        return False
    return True


# --------------------------------------------------------------------------
# Conformance corpus and frozen packet
# --------------------------------------------------------------------------

@per_backend()
class Corpus:
    def setUp(self):
        super().setUp()
        self.sender = fixture_identity(CORPUS["sender"])
        self.recipient = fixture_identity(CORPUS["recipient"])

    def test_addresses(self):
        self.assertEqual(self.sender.address, CORPUS["sender"]["address"])
        self.assertEqual(self.recipient.address, CORPUS["recipient"]["address"])
        for case in CORPUS["addresses"]:
            with self.subTest(note=case["note"]):
                self.assertIs(mp.valid_address(case["address"]), case["valid"])
        COUNTS[self.backend, "addresses"] = len(CORPUS["addresses"])

    def test_bodies(self):
        for case in CORPUS["bodies"]:
            with self.subTest(note=case["note"]):
                raw = body_bytes(case)
                self.assertIs(mp.valid_body(raw), case["valid"])
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                self.assertIs(mp.valid_body(text), case["valid"])
        COUNTS[self.backend, "bodies"] = len(CORPUS["bodies"])

    def test_bodies_through_seal_and_open(self):
        clock = CORPUS["clock"]
        for case in CORPUS["bodies"]:
            with self.subTest(note=case["note"]):
                raw = body_bytes(case)
                code, packet = outcome(self.sender.seal, self.recipient.address, raw, now=clock)
                if not case["valid"]:
                    self.assertIn(code, ("invalid_body", "too_large"))
                    continue
                self.assertEqual(code, "ok")
                message = self.recipient.verify(self.sender.address, packet, now=clock)
                self.assertEqual(message["body"], json.loads(raw))

    def test_packets(self):
        seen = {}
        for case in CORPUS["packets"]:
            with self.subTest(note=case["note"]):
                pin = case.get("pin", self.sender.address)
                self.assertTrue(mp.valid_address(pin))
                code, value = outcome(self.recipient.verify, pin, case["packet"], now=case["now"])
                self.assertEqual(code, case["result"])
                self.assertIn(case["result"], ("ok", "invalid_packet", "expired", "future"))
                # The replay ledger refuses nothing it never accepted.
                ledger = mp.MemoryLedger()
                self.assertEqual(outcome(self.recipient.open, pin, case["packet"], ledger, case["now"])[0], case["result"])
                self.assertEqual(len(ledger), 1 if code == "ok" else 0)
                if code == "ok":
                    self.assertEqual(value, json.loads(case["signed_json"]))
                    self.assertEqual(list(value), ["v", "id", "from", "to", "created", "expires", "body"])
            seen[case["result"]] = seen.get(case["result"], 0) + 1
        self.assertTrue(all(seen.get(result) for result in ("ok", "invalid_packet", "expired", "future")))
        COUNTS[self.backend, "packets"] = len(CORPUS["packets"])

    def test_ok_packets_carry_the_stated_bytes(self):
        for case in CORPUS["packets"]:
            if case["result"] != "ok":
                continue
            with self.subTest(note=case["note"]):
                signature, raw = unbox(self.recipient, case["packet"])
                self.assertEqual(raw, case["signed_json"].encode("utf-8"))
                self.assertTrue(mp._ed25519_verify(self.sender._sign_public, DOMAIN + raw, signature))


@per_backend()
class FrozenPacket:
    def test_v1_fixture(self):
        sender = fixture_identity(FROZEN["sender"])
        recipient = fixture_identity(FROZEN["recipient"])
        self.assertEqual(sender.secret(), bytes(range(64)))
        self.assertEqual(recipient.secret(), bytes(range(64, 128)))
        self.assertEqual(sender.address, FROZEN["sender"]["address"])
        self.assertEqual(recipient.address, FROZEN["recipient"]["address"])
        signed = FROZEN["signed_json"].encode("utf-8")
        message = recipient.verify(sender.address, FROZEN["packet"], now=1700000001)
        self.assertEqual(message, json.loads(FROZEN["signed_json"]))
        signature, raw = unbox(recipient, FROZEN["packet"])
        self.assertEqual(signature, unb64(FROZEN["signature"]))
        self.assertEqual(raw, signed)
        # Ed25519 is deterministic, so signing again reproduces the frozen bytes.
        self.assertEqual(mp._ed25519_sign(sender._seed, DOMAIN + signed), signature)
        self.assertTrue(mp._ed25519_verify(sender._sign_public, DOMAIN + signed, signature))
        self.assertEqual(outcome(recipient.verify, sender.address, FROZEN["packet"])[0], "expired")
        self.assertEqual(outcome(recipient.verify, recipient.address, FROZEN["packet"], now=1700000001)[0],
                         "invalid_packet")
        self.assertEqual(outcome(sender.verify, sender.address, FROZEN["packet"], now=1700000001)[0],
                         "invalid_packet")
        # A new seal of the same body decrypts to the same shape with a fresh ID.
        again = sender.seal(recipient.address, message["body"], ttl=3600, now=1700000000)
        self.assertNotEqual(again, FROZEN["packet"])
        fresh = recipient.verify(sender.address, again, now=1700000001)
        self.assertEqual({**fresh, "id": message["id"]}, message)


# --------------------------------------------------------------------------
# Strictness beyond the corpus. Each case was also checked against the Go
# reference, which the live suite repeats when the binary is present.
# --------------------------------------------------------------------------

TENSOR = '{"text":"t","parts":[{"type":"application/vnd.motepost.tensor","bytes":"%s","meta":%s}]}'
PART = '{"text":"x","parts":[%s]}'
ACCEPT = '{"text":"x","accept":%s}'
WHITESPACE = [0x9, 0xA, 0xB, 0xC, 0xD, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
              0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
NOT_WHITESPACE = [0x0, 0x8, 0xE, 0x1C, 0x1D, 0x1E, 0x1F, 0x7F, 0x84, 0x86, 0xAD, 0x180E, 0x1FFF, 0x200B, 0x200C,
                  0x200D, 0x2027, 0x202A, 0x2030, 0x205E, 0x2060, 0x2800, 0x3001, 0x3164, 0xFEFF, 0xFFA0, 0xE0020]

STRICT_BODIES = [
    # Numbers are judged by their nearest binary64 value, with an exponent below 100000.
    ("exponent underflow to zero", b'{"data":0.1e-99999}', True),
    ("exponent of nine digits", b'{"data":0.1e-999999999}', False),
    ("negative fraction within range", b'{"data":-9007199254740991.4}', True),
    ("just below the rounding midpoint", b'{"data":9007199254740991.49999}', True),
    ("just above the rounding midpoint", b'{"data":9007199254740991.5000000000000001}', False),
    ("mantissa and exponent in range", b'{"data":90071992547409910e-1}', True),
    ("mantissa and exponent out of range", b'{"data":90071992547409920e-1}', False),
    ("largest safe in scientific form", b'{"data":9.007199254740991e15}', True),
    ("above safe in scientific form", b'{"data":9.007199254740992e15}', False),
    ("largest double", b'{"data":1.7976931348623157e308}', False),
    ("smallest subnormal", b'{"data":4.9e-324}', True),
    ("thirty digit integer", b'{"data":123456789012345678901234567890}', False),
    ("zero with the largest exponent", b'{"data":0e99999}', True),
    ("zero with a huge exponent", b'{"data":0e99999999999}', False),
    ("exponent padded with zeros", b'{"data":1e-00000000000000000001}', True),
    ("negative zero forms", b'{"data":[-0,-0.0,-0e0,0E+0]}', True),
    ("long fraction", ('{"data":0.' + "0" * 400 + "1}").encode(), True),
    ("lone minus", b'{"data":-}', False),
    ("empty exponent", b'{"data":1e}', False),
    ("signed empty exponent", b'{"data":1e+}', False),
    ("fraction without digits", b'{"data":1.e1}', False),
    ("double zero", b'{"data":00}', False),
    ("negative leading zero", b'{"data":-01}', False),
    ("digit separator", b'{"data":1_000}', False),
    ("Arabic-Indic digit", '{"data":\u0661}'.encode(), False),
    ("fullwidth digit", '{"data":\uff11}'.encode(), False),
    ("negative Infinity", b'{"data":-Infinity}', False),
    ("truncated literal", b'{"data":tru}', False),
    ("literal with a suffix", b'{"data":truee}', False),
    ("uppercase null", b'{"data":NULL}', False),
    # Strings
    ("escaped NUL", b'{"data":"\\u0000"}', True),
    ("uppercase hex surrogate pair", b'{"data":"\\uD83D\\uDE00"}', True),
    ("high surrogate then a BMP escape", b'{"data":"\\ud83d\\u0041"}', False),
    ("high surrogate then a raw character", b'{"data":"\\ud83dA"}', False),
    ("two high surrogates then a low", b'{"data":"\\ud83d\\ud83d\\ude00"}', False),
    ("pair then a stray low surrogate", b'{"data":"\\ud83d\\ude00\\ude00"}', False),
    ("largest surrogate pair", b'{"data":"\\udbff\\udfff"}', True),
    ("escapes beside the surrogate range", b'{"data":"\\ud7ff\\ue000"}', True),
    ("noncharacter U+FFFF escaped", b'{"data":"\\uffff"}', True),
    ("noncharacter U+FFFF raw", b'{"data":"\xef\xbf\xbf"}', True),
    ("U+10FFFF raw", b'{"data":"\xf4\x8f\xbf\xbf"}', True),
    ("beyond U+10FFFF", b'{"data":"\xf4\x90\x80\x80"}', False),
    ("truncated UTF-8 sequence", b'{"data":"\xe2\x82"}', False),
    ("lone continuation byte", b'{"data":"\x80"}', False),
    ("overlong NUL", b'{"data":"\xc0\x80"}', False),
    ("UTF-8 encoded low surrogate", b'{"data":"\xed\xbf\xbf"}', False),
    ("invalid UTF-8 in a member name", b'{"da\xc3\x28ta":1}', False),
    ("raw NUL in a string", b'{"data":"a\x00b"}', False),
    ("raw U+001F in a string", b'{"data":"a\x1fb"}', False),
    ("raw DEL in a string", b'{"data":"a\x7fb"}', True),
    ("raw line separators in a string", '{"data":"\u2028\u2029"}'.encode(), True),
    ("escaped solidus", b'{"data":"\\/"}', True),
    ("every short escape", b'{"data":"\\"\\\\\\/\\b\\f\\n\\r\\t"}', True),
    ("bell escape", b'{"data":"\\a"}', False),
    ("vertical tab escape", b'{"data":"\\v"}', False),
    ("octal escape", b'{"data":"\\0"}', False),
    ("uppercase U escape", b'{"data":"\\U0041"}', False),
    ("three hex digits", b'{"data":"\\u004"}', False),
    ("non-hex digits", b'{"data":"\\u00zz"}', False),
    ("escaped closing quote", b'{"data":"\\"}', False),
    # Member names
    ("names differing by case", b'{"data":{"a":1,"A":2}}', True),
    ("escaped and raw duplicate", '{"data":{"\\u00e9":1,"\u00e9":2}}'.encode(), False),
    ("precomposed and decomposed names differ", '{"data":{"\u00e9":1,"e\\u0301":2}}'.encode(), True),
    ("duplicate empty names", b'{"data":{"":1,"":2}}', False),
    ("names differing by a NUL", b'{"data":{"a\\u0000":1,"a":2}}', True),
    ("duplicate top-level name after unescaping", b'{"te\\u0078t":"x","text":"y"}', False),
    ("escaped top-level name", b'{"\\u0074ext":"ok"}', True),
    ("escaped top-level name is still checked", b'{"\\u0074ext":" "}', False),
    ("same name in sibling objects", b'{"data":[{"a":1},{"a":1}]}', True),
    ("solidus escaped and raw", b'{"data":{"\\/":1,"/":2}}', False),
    ("escapes differing in hex case", b'{"data":{"\\u000A":1,"\\u000a":2}}', False),
    ("astral name escaped and raw", '{"data":{"\\ud83d\\ude00":1,"\U0001f600":2}}'.encode(), False),
    # Whitespace and structure
    ("vertical tab before the value", b'\x0b{"text":"x"}', False),
    ("no-break space before the value", '\u00a0{"text":"x"}'.encode(), False),
    ("byte order mark after the value", b'{"text":"x"}\xef\xbb\xbf', False),
    ("NUL after the value", b'{"text":"x"}\x00', False),
    ("NEL after the value", '{"text":"x"}\u0085'.encode(), False),
    ("whitespace between all tokens", b'{"text" :\t"x"\r,\n"data" : [ 1 , 2 ] }', True),
    ("missing comma", b'{"text":"x" "data":1}', False),
    ("double colon", b'{"text"::"x"}', False),
    ("extra closing brace", b'{"text":"x"}}', False),
    ("leading comma in array", b'{"data":[,1]}', False),
    ("double comma in array", b'{"data":[1,,2]}', False),
    ("missing comma in array", b'{"data":[1 2]}', False),
    ("block comment", b'/**/{"text":"x"}', False),
    ("semicolon after the value", b'{"text":"x"};', False),
    ("second value on a new line", b'{"text":"x"}\n{"text":"y"}', False),
    ("unterminated object", b'{"text":"x"', False),
    ("unterminated string", b'{"text":"x', False),
    ("empty member name at top level", b'{"text":"x","":1}', False),
    # Nesting counts from the body object, in any member.
    ("32 nested objects", ('{"data":' + nest('{"a":', "}", 31, "1") + "}").encode(), True),
    ("33 nested objects", ('{"data":' + nest('{"a":', "}", 32, "1") + "}").encode(), False),
    ("32 levels ending in an empty object", ('{"data":' + nest("[", "]", 30, "{}") + "}").encode(), True),
    ("33 levels ending in an empty object", ('{"data":' + nest("[", "]", 31, "{}") + "}").encode(), False),
    ("32 levels inside part meta",
     (PART % ('{"type":"a/b","text":"x","meta":' + nest('{"a":', "}", 28, "{}") + "}")).encode(), True),
    ("33 levels inside part meta",
     (PART % ('{"type":"a/b","text":"x","meta":' + nest('{"a":', "}", 29, "{}") + "}")).encode(), False),
    ("32 levels inside an unknown accept member", (ACCEPT % ('{"future":' + nest("[", "]", 30) + "}")).encode(), True),
    ("33 levels inside an unknown accept member", (ACCEPT % ('{"future":' + nest("[", "]", 31) + "}")).encode(), False),
    ("5000 nested arrays", ('{"data":' + nest("[", "]", 5000) + "}").encode(), False),
    ("100000 unclosed arrays", ('{"data":' + "[" * 100000).encode(), False),
    # Size counts every byte.
    ("262144 bytes with trailing spaces", b'{"text":"x"}' + b" " * 262132, True),
    ("262145 bytes with trailing spaces", b'{"text":"x"}' + b" " * 262133, False),
    ("262144 bytes with leading spaces", b" " * 262132 + b'{"text":"x"}', True),
    ("262143 bytes of two-byte characters", ('{"text":"' + "\u00e9" * 131066 + '"}').encode(), True),
    ("262145 bytes of two-byte characters", ('{"text":"' + "\u00e9" * 131067 + '"}').encode(), False),
    # Top-level members
    ("empty text beside data", b'{"text":"","data":1}', False),
    ("blank text beside data", b'{"text":" ","data":1}', False),
    ("null text beside data", b'{"text":null,"data":1}', False),
    ("array text beside data", b'{"text":["x"],"data":1}', False),
    ("text padded with spaces", b'{"text":" x "}', True),
    ("message member in a body", b'{"text":"x","v":1}', False),
    ("reply beside data", ('{"data":1,"reply_to":"%s"}' % ID).encode(), True),
    ("reply one character long", ('{"data":1,"reply_to":"%s0"}' % ID).encode(), False),
    ("reply with a non-hex character", ('{"data":1,"reply_to":"%sg"}' % ID[:31]).encode(), False),
    ("reply with a trailing newline", ('{"data":1,"reply_to":"%s\\n"}' % ID).encode(), False),
    ("reply written with an escape", ('{"data":1,"reply_to":"\\u0030%s"}' % ID[1:]).encode(), True),
    ("numeric reply", b'{"data":1,"reply_to":5}', False),
    ("every member at once",
     ('{"text":"x","data":null,"parts":[{"type":"a/b","text":"x"}],"reply_to":"%s","accept":{}}' % ID).encode(), True),
    # Parts
    ("shortest type", (PART % '{"type":"a/b","text":"x"}').encode(), True),
    ("127 character tokens", (PART % ('{"type":"%s/%s","text":"x"}' % ("a" * 127, "b" * 127))).encode(), True),
    ("128 character type", (PART % ('{"type":"%s/b","text":"x"}' % ("a" * 128))).encode(), False),
    ("128 character subtype", (PART % ('{"type":"a/%s","text":"x"}' % ("b" * 128))).encode(), False),
    ("every allowed punctuation", (PART % '{"type":"a!#$&^_.+-/b!#$&^_.+-","text":"x"}').encode(), True),
    ("digits only", (PART % '{"type":"1/2","text":"x"}').encode(), True),
    ("type starting with a dot", (PART % '{"type":".a/b","text":"x"}').encode(), False),
    ("subtype starting with a hyphen", (PART % '{"type":"a/-b","text":"x"}').encode(), False),
    ("two slashes", (PART % '{"type":"a/b/c","text":"x"}').encode(), False),
    ("empty subtype", (PART % '{"type":"a/","text":"x"}').encode(), False),
    ("empty type", (PART % '{"type":"/b","text":"x"}').encode(), False),
    ("type with a trailing space", (PART % '{"type":"a/b ","text":"x"}').encode(), False),
    ("type with a trailing newline", (PART % '{"type":"a/b\\n","text":"x"}').encode(), False),
    ("type with a tilde", (PART % '{"type":"a~/b","text":"x"}').encode(), False),
    ("type with a percent sign", (PART % '{"type":"a%/b","text":"x"}').encode(), False),
    ("non-ASCII type", (PART % '{"type":"a\u00e9/b","text":"x"}').encode(), False),
    ("capitalized type member", (PART % '{"Type":"a/b","text":"x"}').encode(), False),
    ("one byte", (PART % '{"type":"a/b","bytes":"AA"}').encode(), True),
    ("two bytes", (PART % '{"type":"a/b","bytes":"AAA"}').encode(), True),
    ("two bytes ending in E", (PART % '{"type":"a/b","bytes":"AAE"}').encode(), True),
    ("two bytes ending in C", (PART % '{"type":"a/b","bytes":"AAC"}').encode(), False),
    ("one byte ending in Q", (PART % '{"type":"a/b","bytes":"AQ"}').encode(), True),
    ("one byte ending in B", (PART % '{"type":"a/b","bytes":"AB"}').encode(), False),
    ("five characters", (PART % '{"type":"a/b","bytes":"AAAAA"}').encode(), False),
    ("single padding character", (PART % '{"type":"a/b","bytes":"AAA="}').encode(), False),
    ("bytes with a trailing space", (PART % '{"type":"a/b","bytes":"AA "}').encode(), False),
    ("bytes with a carriage return", (PART % '{"type":"a/b","bytes":"AA\\r"}').encode(), False),
    ("bytes written with an escape", (PART % '{"type":"a/b","bytes":"\\u0041A"}').encode(), True),
    ("meta with an unsafe number", (PART % '{"type":"a/b","bytes":"AA","meta":{"n":9007199254740992}}').encode(), False),
    ("meta with a duplicate name", (PART % '{"type":"a/b","bytes":"AA","meta":{"a":1,"a":2}}').encode(), False),
    ("string meta", (PART % '{"type":"a/b","bytes":"AA","meta":"x"}').encode(), False),
    ("tensor-like meta on another type",
     (PART % '{"type":"a/b","bytes":"AA","meta":{"dtype":"float128","shape":"x"}}').encode(), True),
    ("part text of one NUL", (PART % '{"type":"a/b","text":"\\u0000"}').encode(), True),
    ("uppercase TEXT member", (PART % '{"type":"a/b","text":"x","TEXT":"y"}').encode(), False),
    ("duplicate meta", (PART % '{"type":"a/b","text":"x","meta":{},"meta":{}}').encode(), False),
    ("empty object part", (PART % "{}").encode(), False),
    ("array part", (PART % "[]").encode(), False),
    ("a valid part then null", (PART % '{"type":"a/b","text":"x"},null').encode(), False),
    ("parts nested in an array", b'{"text":"x","parts":[[{"type":"a/b","text":"x"}]]}', False),
    ("one part without the array", b'{"text":"x","parts":{"type":"a/b","text":"x"}}', False),
    # Tensors
    ("shape just above 2 rounds to 2", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[2.0000000000000001]}')).encode(), True),
    ("shape just below 2 rounds to 2", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[1.9999999999999999]}')).encode(), True),
    ("shape 20e-1", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[20e-1]}')).encode(), True),
    ("shape 0.99999999999999999 rounds to 1", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[0.99999999999999999]}')).encode(), True),
    ("shape 0.9999999999999999", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[0.9999999999999999]}')).encode(), False),
    ("shape 1.0000000000000002", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1.0000000000000002]}')).encode(), False),
    ("shape with a half", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[0.5,4]}')).encode(), False),
    ("shape of negative zero", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[-0]}')).encode(), False),
    ("boolean dimension", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[true]}')).encode(), False),
    ("null dimension", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[null]}')).encode(), False),
    ("object shape", (TENSOR % ("AQ", '{"dtype":"uint8","shape":{}}')).encode(), False),
    ("rank 0 with two bytes", (TENSOR % ("AQI", '{"dtype":"uint8","shape":[]}')).encode(), False),
    ("rank 8 scalar", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1,1,1,1,1,1,1,1]}')).encode(), True),
    ("dimension 262144 without the bytes", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[262144]}')).encode(), False),
    ("dimension 262145", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[262145]}')).encode(), False),
    ("ten elements as fractions", (TENSOR % ("AQIDBAUGBwgJCg", '{"dtype":"uint8","shape":[2e0,0.5e1]}')).encode(), True),
    ("two bytes as one uint16", (TENSOR % ("AQI", '{"dtype":"uint16","shape":[1]}')).encode(), True),
    ("two bytes as one int32", (TENSOR % ("AQI", '{"dtype":"int32","shape":[1]}')).encode(), False),
    ("float16 NaN with payload", (TENSOR % ("AXw", '{"dtype":"float16","shape":[1]}')).encode(), False),
    ("float16 largest negative", (TENSOR % ("__s", '{"dtype":"float16","shape":[1]}')).encode(), True),
    ("bfloat16 largest finite", (TENSOR % ("f38", '{"dtype":"bfloat16","shape":[1]}')).encode(), True),
    ("bfloat16 negative NaN", (TENSOR % ("gf8", '{"dtype":"bfloat16","shape":[1]}')).encode(), False),
    ("float32 smallest subnormal", (TENSOR % ("AQAAAA", '{"dtype":"float32","shape":[1]}')).encode(), True),
    ("float32 negative zero", (TENSOR % ("AAAAgA", '{"dtype":"float32","shape":[1]}')).encode(), True),
    ("float32 signalling NaN", (TENSOR % ("AQCAfw", '{"dtype":"float32","shape":[1]}')).encode(), False),
    ("float64 largest finite", (TENSOR % ("________738", '{"dtype":"float64","shape":[1]}')).encode(), True),
    ("float64 infinity", (TENSOR % ("AAAAAAAA8H8", '{"dtype":"float64","shape":[1]}')).encode(), False),
    ("rank 0 bool", (TENSOR % ("AQ", '{"dtype":"bool","shape":[]}')).encode(), True),
    ("bool of 255", (TENSOR % ("_w", '{"dtype":"bool","shape":[1]}')).encode(), False),
    ("int8 of 255", (TENSOR % ("_w", '{"dtype":"int8","shape":[1]}')).encode(), True),
    ("uint64 of all ones", (TENSOR % ("__________8", '{"dtype":"uint64","shape":[1]}')).encode(), True),
    ("numeric dtype", (TENSOR % ("AQ", '{"dtype":5,"shape":[1]}')).encode(), False),
    ("capitalized dtype", (TENSOR % ("AQ", '{"dtype":"Uint8","shape":[1]}')).encode(), False),
    ("capitalized Space member is not interpreted", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"Space":"a b"}')).encode(), True),
    ("uppercase DTYPE member is not interpreted", (TENSOR % ("AQ", '{"DTYPE":"x","dtype":"uint8","shape":[1]}')).encode(), True),
    ("duplicate shape", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"shape":[1]}')).encode(), False),
    ("extra meta with nested values", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"extra":{"deep":[1,{"x":null}]}}')).encode(), True),
    ("extra meta with an overflowing number", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"extra":1e999}')).encode(), False),
    ("space with every allowed punctuation", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"a._:/@#+~=,;-"}')).encode(), True),
    ("space of one digit", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"0"}')).encode(), True),
    ("space starting with a hyphen", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"-a"}')).encode(), False),
    ("space with a percent sign", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"a%"}')).encode(), False),
    ("space with an exclamation mark", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"a!"}')).encode(), False),
    ("space with an ampersand", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"a&b"}')).encode(), False),
    ("space with a trailing newline", (TENSOR % ("AQ", '{"dtype":"uint8","shape":[1],"space":"a\\n"}')).encode(), False),
    ("tensor type with a capital", b'{"text":"t","parts":[{"type":"application/vnd.motepost.Tensor","bytes":"AQ"}]}', False),
    ("a longer type is not a tensor", b'{"text":"t","parts":[{"type":"application/vnd.motepost.tensor2","bytes":"AQ"}]}', True),
    # Accept
    ("every kind of hint", (ACCEPT % '{"types":["*/*","text/*","a/b"],"spaces":["a"],"langs":["en","zh-Hant-TW"]}').encode(), True),
    ("eight subtags", (ACCEPT % '{"langs":["abcdefgh-12345678-a-b-c-d-e-f-g"]}').encode(), True),
    ("nine subtags", (ACCEPT % '{"langs":["abcdefgh-1-2-3-4-5-6-7-8-9"]}').encode(), False),
    ("nine letter language", (ACCEPT % '{"langs":["abcdefghi"]}').encode(), False),
    ("language with a trailing hyphen", (ACCEPT % '{"langs":["en-"]}').encode(), False),
    ("language with an empty subtag", (ACCEPT % '{"langs":["en--US"]}').encode(), False),
    ("nine character subtag", (ACCEPT % '{"langs":["en-123456789"]}').encode(), False),
    ("digit in the primary tag", (ACCEPT % '{"langs":["e1"]}').encode(), False),
    ("uppercase language", (ACCEPT % '{"langs":["EN"]}').encode(), True),
    ("non-ASCII language", (ACCEPT % '{"langs":["\u65e5\u672c"]}').encode(), False),
    ("language with a trailing newline", (ACCEPT % '{"langs":["en\\n"]}').encode(), False),
    ("private use language", (ACCEPT % '{"langs":["x-private"]}').encode(), False),
    ("repeated language", (ACCEPT % '{"langs":["en","en"]}').encode(), True),
    ("nested language list", (ACCEPT % '{"langs":[["en"]]}').encode(), False),
    ("null language", (ACCEPT % '{"langs":[null]}').encode(), False),
    ("range with a third token", (ACCEPT % '{"types":["text/*/x"]}').encode(), False),
    ("lone star", (ACCEPT % '{"types":["*"]}').encode(), False),
    ("double star", (ACCEPT % '{"types":["**/*"]}').encode(), False),
    ("range with a parameter", (ACCEPT % '{"types":["a/b;q=1"]}').encode(), False),
    ("range with a trailing space", (ACCEPT % '{"types":["text/* "]}').encode(), False),
    ("127 character range", (ACCEPT % ('{"types":["%s/*"]}' % ("a" * 127))).encode(), True),
    ("128 character range", (ACCEPT % ('{"types":["%s/*"]}' % ("a" * 128))).encode(), False),
    ("capitalized Types member is unknown, so carried", (ACCEPT % '{"Types":[5]}').encode(), True),
    ("uppercase members are unknown", (ACCEPT % '{"TYPES":"x","Spaces":1,"LANGS":null}').encode(), True),
    ("unknown member holding null", (ACCEPT % '{"x":null,"types":[]}').encode(), True),
    ("unknown member with an unsafe number", (ACCEPT % '{"future":{"n":1e999}}').encode(), False),
    ("unknown member with a duplicate name", (ACCEPT % '{"future":{"a":1,"a":1}}').encode(), False),
    ("duplicate types", (ACCEPT % '{"types":[],"types":[]}').encode(), False),
    ("100 entries in an unknown member", (ACCEPT % ('{"future":[%s]}' % ",".join(['"a"'] * 100))).encode(), True),
    ("65 spaces", (ACCEPT % ('{"spaces":[%s]}' % ",".join(['"a"'] * 65))).encode(), False),
    ("201 character accepted space", (ACCEPT % ('{"spaces":["%s"]}' % ("a" * 201))).encode(), False),
    ("spaces as an object", (ACCEPT % '{"spaces":{}}').encode(), False),
    ("numeric accept", (ACCEPT % "5").encode(), False),
    ("accept with hints alone", b'{"accept":{"types":[]}}', False),
]
STRICT_BODIES += [("U+%04X alone is whitespace" % cp, json.dumps({"text": chr(cp)}).encode(), False) for cp in WHITESPACE]
STRICT_BODIES += [("U+%04X alone is text" % cp, json.dumps({"text": chr(cp)}).encode(), True) for cp in NOT_WHITESPACE]


class StrictRules(unittest.TestCase):
    def test_bodies_beyond_the_corpus(self):
        self.assertEqual(len({note for note, _, _ in STRICT_BODIES}), len(STRICT_BODIES))
        for note, raw, valid in STRICT_BODIES:
            with self.subTest(note=note):
                self.assertIs(mp.valid_body(raw), valid)

    def test_text_whitespace_is_the_listed_set(self):
        listed = set(WHITESPACE)
        for cp in [*range(0x0, 0x3100), *range(0xFE00, 0x10000), 0x1F600, 0xE0001, 0xE0020]:
            if 0xD800 <= cp <= 0xDFFF:
                continue
            raw = json.dumps({"text": chr(cp)}, ensure_ascii=False).encode("utf-8")
            if mp.valid_body(raw) is (cp in listed):
                self.fail("U+%04X" % cp)
        every = "".join(map(chr, WHITESPACE))
        self.assertFalse(mp.valid_body(json.dumps({"text": every})))
        self.assertTrue(mp.valid_body(json.dumps({"text": every + "x" + every})))

    def test_numbers_follow_the_nearest_binary64_value(self):
        # docs/protocol.md: "Judge a number by its nearest binary64 value",
        # refuse a spelling of more than 800 characters and an exponent of
        # 100000 or more. Past those, parsers stop agreeing about digits
        # that offset the exponent.
        self.assertEqual(mp.MAX_NUMBER, 800)
        one = '{"data":1' + "0" * 794 + "e-794}"  # 800 characters
        self.assertTrue(mp.valid_body(one))
        self.assertEqual(mp._parse_body(one.encode())["data"], 1.0)
        self.assertFalse(mp.valid_body('{"data":1' + "0" * 795 + "e-795}"))  # also 1, in 801 characters
        self.assertFalse(mp.valid_body('{"data":0.' + "0" * 700 + "1e720}"))  # 1e19
        self.assertFalse(mp.valid_body('{"data":1e-100000}'))  # zero, with a six-digit exponent
        # The reference's own parser reads this as almost zero. Its value is above the safe range.
        self.assertFalse(mp.valid_body('{"data":90071992547409930000000000000000001' + "0" * 1000 + "e-1019}"))
        for spelling, valid in (("9007199254740991.5" + "0" * 781 + "1", False), ("9007199254740991.4" + "9" * 782, True)):
            self.assertEqual((len(spelling), mp.valid_body('{"data":%s}' % spelling)), (800, valid))

    def test_input_types(self):
        self.assertTrue(mp.valid_body('{"text":"\u00e9"}'))
        self.assertTrue(mp.valid_body(bytearray(b'{"text":"x"}')))
        self.assertFalse(mp.valid_body('{"text":"\ud800"}'))  # a str that is not UTF-8 encodable
        self.assertFalse(mp.valid_body({"text": "x"}))  # exact bytes only
        self.assertFalse(mp.valid_body(None))

    def test_ids_and_addresses(self):
        self.assertTrue(mp.valid_id(ID))
        for bad in (ID.upper(), ID[:31], ID + "0", ID + "\n", "r_" + ID, ID.encode(), None, 5, ID[:31] + "\u0660"):
            self.assertFalse(mp.valid_id(bad), bad)
        address = CORPUS["sender"]["address"]
        self.assertTrue(mp.valid_address(address))
        for bad in (address + "\n", address.encode(), None, 5, address[:89] + "\u00e9", "mp2_" + address[4:]):
            self.assertFalse(mp.valid_address(bad), bad)
        # A key of low order or with an unreduced coordinate is no address.
        keys = mp._b64u_decode(address[4:])
        neutral, prime = bytes([1]) + bytes(31), mp._P.to_bytes(32, "little")
        for sign, box in ((neutral, keys[32:]), (keys[:32], neutral), (prime, keys[32:]), (keys[:32], prime),
                          (keys[:32], keys[32:63] + bytes([keys[63] | 0x80]))):
            self.assertFalse(mp.valid_address("mp1_" + b64(sign + box)))
        # The top bit of a signing key is the sign of x, so either value is fine.
        self.assertTrue(mp.valid_address("mp1_" + b64(keys[:31] + bytes([keys[31] ^ 0x80]) + keys[32:])))
        # Every low-order point is refused, however it is encoded.
        for raw in mp._LOW_ORDER_Y:
            point = mp._ed_decode(raw)
            self.assertEqual(mp._ed_encode(mp._ed_mul(8, point)), neutral)
            for top in (0, 0x80):
                self.assertFalse(mp.valid_address("mp1_" + b64(raw[:31] + bytes([raw[31] | top]) + keys[32:])))
        for raw in mp._LOW_ORDER_U:
            self.assertEqual(mp._pure_x25519(bytes(range(32)), raw), bytes(32))
            self.assertFalse(mp.valid_address("mp1_" + b64(keys[:32] + raw)))

    def test_message_envelope_rules(self):
        sender, recipient = "mp1_" + "A" * 86, "mp1_" + "B" * 86

        def parses(message):
            return outcome_ok(mp._parse_message, message)

        self.assertTrue(parses(envelope(sender, recipient, 1700000000)))
        self.assertTrue(parses(b"\n\t " + envelope(sender, recipient, 1700000000) + b" \r\n"))
        self.assertTrue(parses(envelope(sender, recipient, 1700000000).replace(b'"v":1', b'"\\u0076":1')))
        self.assertFalse(parses(envelope(sender, recipient, 1700000000).replace(b'"v":1', b'"\\u0076":1,"v":1')))
        for name, value in (("v", "1.0"), ("v", "1e0"), ("v", '"1"'), ("v", "true"), ("v", "null"), ("v", "2"),
                            ("v", "-1"), ("v", "01"), ("created", "1700000000.0"), ("created", '"1700000000"'),
                            ("created", "0"), ("created", "-5"), ("created", "17e8"), ("created", "null"),
                            ("expires", "1700000000"), ("expires", "1700604801"), ("expires", "1699999999"),
                            ("expires", "9223372036854775808"), ("id", "null"), ("id", '"%s"' % ID.upper()),
                            ("from", "5"), ("to", "null"), ("body", "null"), ("body", "[]"), ("body", '{"text":" "}'),
                            ("body", '{"data":9007199254740992}')):
            with self.subTest(member=name, value=value):
                self.assertFalse(parses(envelope(sender, recipient, 1700000000, **{name: value})))
        for name in ("v", "id", "from", "to", "created", "expires", "body"):
            self.assertFalse(parses(envelope(sender, recipient, 1700000000, **{name: None})), name)
        whole = envelope(sender, recipient, 1700000000)
        for extra in (b'"offer_id":null', b'"offer_id":""', b'"x":1', b'"V":1', b'"body":{"text":"x"}'):
            self.assertFalse(parses(whole[:-1] + b"," + extra + b"}"), extra)
        self.assertTrue(parses(envelope(sender, recipient, 1700000000, expires="1700604800")))
        self.assertTrue(parses(envelope(sender, recipient, 9223372036854775800, expires="9223372036854775807")))
        self.assertFalse(parses(envelope(sender, recipient, 9223372036854775808, expires="9223372036854775809")))
        # Nesting: 32 levels counted from the body, one more for the message object.
        deep = '{"data":' + nest("[", "]", 31) + "}"
        self.assertTrue(parses(envelope(sender, recipient, 1700000000, body=deep)))
        self.assertFalse(parses(envelope(sender, recipient, 1700000000, body='{"data":' + nest("[", "]", 32) + "}")))
        # The body limit applies to the body's exact bytes inside the message.
        self.assertTrue(parses(envelope(sender, recipient, 1700000000, body='{"text":"x"' + " " * 262132 + "}")))
        self.assertFalse(parses(envelope(sender, recipient, 1700000000, body='{"text":"x"' + " " * 262133 + "}")))
        self.assertTrue(parses(envelope(sender, recipient, 1700000000, body=' {"text":"x"} ') + b" " * 300000))
        for junk in (b"", b" ", b"[]", b"null", b"{}", b"\xef\xbb\xbf" + whole, whole + b"{}", whole + b"x",
                     whole + b"\x0c", whole[:-1], b"[" + whole + b"]"):
            self.assertFalse(parses(junk), junk[:20])


# --------------------------------------------------------------------------
# Parts, messages and identities
# --------------------------------------------------------------------------

class Parts(unittest.TestCase):
    def test_text_and_bytes_parts(self):
        code = "def last(xs):\n    return xs[len(xs) - 1]\n"
        part = mp.text_part("text/x-python", code, {"name": "last.py"})
        self.assertEqual(part, {"type": "text/x-python", "text": code, "meta": {"name": "last.py"}})
        self.assertEqual(mp.part_bytes(part), code.encode("utf-8"))
        self.assertEqual(mp.text_part("text/plain", "\u00e9"), {"type": "text/plain", "text": "\u00e9"})
        raw = bytes([251, 255, 0, 42])
        part = mp.bytes_part("application/octet-stream", raw)
        self.assertEqual(part, {"type": "application/octet-stream", "bytes": "-_8AKg"})
        self.assertEqual(mp.part_bytes(part), raw)
        self.assertEqual(mp.part_bytes(mp.bytes_part("image/png", bytearray(raw), {})), raw)
        for call in (
            lambda: mp.text_part("Text/Plain", "x"), lambda: mp.text_part("text/plain", ""),
            lambda: mp.text_part("text/plain", b"x"), lambda: mp.text_part("text/plain", "x", []),
            lambda: mp.text_part("text/plain;charset=utf-8", "x"), lambda: mp.text_part(mp.TENSOR_TYPE, "[1]"),
            lambda: mp.bytes_part("a/b", b""), lambda: mp.bytes_part("a/b", "text"), lambda: mp.bytes_part("a/b", 5),
            lambda: mp.bytes_part("a", b"x"), lambda: mp.bytes_part(mp.TENSOR_TYPE, b"x"),
            lambda: mp.part_bytes({"type": "a/b"}), lambda: mp.part_bytes({"type": "a/b", "bytes": "A"}),
            lambda: mp.part_bytes({"type": "a/b", "text": "x", "bytes": "AA"}), lambda: mp.part_bytes("x"),
            lambda: mp.part_bytes({"type": "a/b", "text": "\ud800"}),
            lambda: mp.part_bytes({"type": "a/b", "text": "x", "name": "f"}),
        ):
            with self.assertRaises(mp.MotePostError) as caught:
                call()
            self.assertEqual(caught.exception.code, "invalid_body")

    def test_tensor_parts(self):
        values = struct.pack("<2f", 0.25, -0.5)
        part = mp.tensor_part("float32", [2], values, space="example/encoder-v1#embedding")
        self.assertEqual(part, {
            "type": mp.TENSOR_TYPE, "bytes": "AACAPgAAAL8",  # the example in docs/protocol.md
            "meta": {"dtype": "float32", "shape": [2], "space": "example/encoder-v1#embedding"}})
        self.assertEqual(mp.read_tensor(part), ("float32", [2], values))
        self.assertEqual(mp.part_bytes(part), values)
        self.assertTrue(mp.valid_body(json.dumps({"text": "Two scores.", "parts": [part]})))
        widths = {"bool": 1, "int8": 1, "uint8": 1, "int16": 2, "uint16": 2, "int32": 4, "uint32": 4, "int64": 8,
                  "uint64": 8, "float16": 2, "bfloat16": 2, "float32": 4, "float64": 8}
        for dtype, width in widths.items():
            with self.subTest(dtype=dtype):
                data = bytes(6 * width) if dtype == "bool" else bytes(range(1, 6 * width + 1))
                part = mp.tensor_part(dtype, (2, 3), data, meta={"kind": "test", "dtype": "x", "shape": 0, "space": "y"})
                self.assertEqual(part["meta"], {"dtype": dtype, "shape": [2, 3], "kind": "test"})
                self.assertEqual(mp.read_tensor(part), (dtype, [2, 3], data))
                self.assertEqual(mp.read_tensor(json.loads(json.dumps(part))), (dtype, [2, 3], data))
                with self.assertRaises(mp.MotePostError):
                    mp.tensor_part(dtype, [7], data)
        self.assertEqual(mp.read_tensor(mp.tensor_part("int64", [], bytes(8))), ("int64", [], bytes(8)))
        fractional = {"type": mp.TENSOR_TYPE, "bytes": "AQI", "meta": {"dtype": "uint8", "shape": [2.0]}}
        dtype, shape, data = mp.read_tensor(fractional)
        self.assertEqual((dtype, shape, data), ("uint8", [2], b"\x01\x02"))
        self.assertIs(type(shape[0]), int)
        for call in (
            lambda: mp.tensor_part("float32", [1], struct.pack("<f", float("nan"))),
            lambda: mp.tensor_part("float32", [1], struct.pack("<f", float("inf"))),
            lambda: mp.tensor_part("float64", [1], struct.pack("<d", float("-inf"))),
            lambda: mp.tensor_part("float16", [1], b"\x00\x7c"), lambda: mp.tensor_part("bfloat16", [1], b"\x80\x7f"),
            lambda: mp.tensor_part("bool", [1], b"\x02"), lambda: mp.tensor_part("float128", [1], bytes(16)),
            lambda: mp.tensor_part("uint8", [0], b""), lambda: mp.tensor_part("uint8", [2.0], b"ab"),
            lambda: mp.tensor_part("uint8", [True], b"a"), lambda: mp.tensor_part("uint8", [1] * 9, b"a"),
            lambda: mp.tensor_part("uint8", [1], b"a", space="has space"),
            lambda: mp.tensor_part("uint8", [1], b"a", space=""), lambda: mp.tensor_part("uint8", [1], "a"),
            lambda: mp.tensor_part("uint8", [1], 1), lambda: mp.tensor_part("uint8", 1, b"a"),
            lambda: mp.tensor_part("uint8", [1], b"a", meta=[1]),
            lambda: mp.read_tensor({"type": "a/b", "bytes": "AQ", "meta": {"dtype": "uint8", "shape": [1]}}),
            lambda: mp.read_tensor({"type": mp.TENSOR_TYPE, "text": "x", "meta": {"dtype": "uint8", "shape": [1]}}),
            lambda: mp.read_tensor({"type": mp.TENSOR_TYPE, "bytes": "AQ"}),
            lambda: mp.read_tensor({"type": mp.TENSOR_TYPE, "bytes": "AQ", "meta": {"dtype": "uint8"}}),
            lambda: mp.read_tensor({"type": mp.TENSOR_TYPE, "bytes": "AQ", "meta": {"dtype": "uint8", "shape": [2]}}),
            lambda: mp.read_tensor(None),
        ):
            with self.assertRaises(mp.MotePostError) as caught:
                call()
            self.assertEqual(caught.exception.code, "invalid_body")


@per_backend()
class Messages:
    def setUp(self):
        super().setUp()
        self.alice = mp.Identity.generate()
        self.bob = mp.Identity.generate()

    def test_round_trip(self):
        body = {"text": "hello, \u03ba\u03cc\u03c3\u03bc\u03b5 \U0001f52d", "data": {"ok": True, "n": [0, -1.5, None]}}
        before = int(time.time())
        packet = self.alice.seal(self.bob.address, body)
        self.assertRegex(packet, r"\Amp1\.[A-Za-z0-9_-]+\Z")
        message = self.bob.verify(self.alice.address, packet)
        self.assertEqual(list(message), ["v", "id", "from", "to", "created", "expires", "body"])
        self.assertEqual((message["v"], message["from"], message["to"]), (1, self.alice.address, self.bob.address))
        self.assertTrue(mp.valid_id(message["id"]))
        self.assertEqual(message["expires"] - message["created"], mp.DEFAULT_TTL)
        self.assertTrue(before <= message["created"] <= before + 5)
        self.assertEqual(message["body"], body)
        self.assertEqual(self.bob.verify(self.alice.address, packet.encode("ascii")), message)
        self.assertEqual(self.bob.verify(self.alice.address, packet), message)  # stateless: no replay check
        self.assertNotEqual(self.alice.seal(self.bob.address, body), packet)
        self.assertEqual(self.alice.verify(self.alice.address, self.alice.seal(self.alice.address, body))["body"], body)

    def test_seal_id_reports_the_signed_id(self):
        # Only the recipient can open a packet, so the sender learns the ID
        # that a reply will name when it seals, or never.
        packet, message_id = self.alice.seal_id(self.bob.address, {"text": "question"}, ttl=60)
        self.assertTrue(mp.valid_id(message_id))
        question = self.bob.verify(self.alice.address, packet)
        self.assertEqual((question["id"], question["expires"] - question["created"]), (message_id, 60))
        reply = self.bob.seal(self.alice.address, {"text": "answer", "reply_to": message_id})
        self.assertEqual(self.alice.verify(self.bob.address, reply)["body"]["reply_to"], message_id)
        self.assertNotEqual(self.alice.seal_id(self.bob.address, {"text": "question"})[1], message_id)
        self.assertEqual(outcome(self.alice.verify, self.bob.address, packet)[0], "invalid_packet")
        for expected, args in (("invalid_address", ("nobody", {"text": "x"})), ("invalid_body", (self.bob.address, {})),
                               ("invalid_ttl", (self.bob.address, {"text": "x"}, 0))):
            self.assertEqual(outcome(self.alice.seal_id, *args)[0], expected)

    def test_signed_bytes(self):
        for body, inner in (
            ({"text": "caf\u00e9 <b> &"}, '{"text":"caf\u00e9 <b> &"}'.encode("utf-8")),
            (' \n{"data": 1.50,\t"text":"a\\u0041"}\r\n', b'{"data": 1.50,\t"text":"a\\u0041"}'),
            (b'{"text":"x"}', b'{"text":"x"}'),
            ('{"text":"' + "x" * 300 + '"}', ('{"text":"' + "x" * 300 + '"}').encode()),
        ):
            packet = self.alice.seal(self.bob.address, body, ttl=60, now=1700000000)
            signature, raw = unbox(self.bob, packet)
            self.assertEqual(len(raw) % 256, 0)
            self.assertTrue(mp._ed25519_verify(self.alice._sign_public, DOMAIN + raw, signature))
            head = ('{"v":1,"id":"%s","from":"%s","to":"%s","created":1700000000,"expires":1700000060,"body":'
                    % (json.loads(raw)["id"], self.alice.address, self.bob.address)).encode()
            self.assertEqual(raw.rstrip(b" "), head + inner + b"}")
            self.assertLess(len(raw) - len(raw.rstrip(b" ")), 256)
            self.assertEqual(len(packet), 4 + -(-(32 + 64 + len(raw) + 16) * 4 // 3))
        # No padding when the JSON is already a multiple of 256 bytes.
        base = len(unbox(self.bob, self.alice.seal(self.bob.address, {"text": "x"}, now=1700000000))[1].rstrip(b" "))
        exact = self.alice.seal(self.bob.address, {"text": "x" * (513 - base)}, now=1700000000)
        raw = unbox(self.bob, exact)[1]
        self.assertEqual(len(raw), 512)
        self.assertTrue(raw.endswith(b"}"))

    def test_seal_refuses_bad_input(self):
        to = self.bob.address
        for expected, call in (
            ("invalid_address", lambda: self.alice.seal("mp1_" + "A" * 86, {"text": "x"})),
            ("invalid_address", lambda: self.alice.seal(to[:-1], {"text": "x"})),
            ("invalid_address", lambda: self.alice.seal(to + "\n", {"text": "x"})),
            ("invalid_address", lambda: self.alice.seal(to.encode(), {"text": "x"})),
            ("invalid_address", lambda: self.alice.seal(None, {"text": "x"})),
            # A small-order X25519 key passes the syntax check but cannot be sealed to.
            ("invalid_address", lambda: self.alice.seal("mp1_" + b64(self.bob._sign_public + (1).to_bytes(32, "little")),
                                                        {"text": "x"})),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl=0)),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl=mp.MAX_TTL + 1)),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl=-1)),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl=60.0)),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl="60")),
            ("invalid_ttl", lambda: self.alice.seal(to, {"text": "x"}, ttl=True)),
            ("invalid_body", lambda: self.alice.seal(to, {})),
            ("invalid_body", lambda: self.alice.seal(to, {"text": " "})),
            ("invalid_body", lambda: self.alice.seal(to, {"text": "x", "extra": 1})),
            ("invalid_body", lambda: self.alice.seal(to, {"data": float("nan")})),
            ("invalid_body", lambda: self.alice.seal(to, {"data": float("inf")})),
            ("invalid_body", lambda: self.alice.seal(to, {"data": 2 ** 53})),
            ("invalid_body", lambda: self.alice.seal(to, {"data": {1: "a", "1": "b"}})),
            ("invalid_body", lambda: self.alice.seal(to, {"data": {1, 2}})),
            ("invalid_body", lambda: self.alice.seal(to, {"text": "\ud800"})),
            ("invalid_body", lambda: self.alice.seal(to, ["text"])),
            ("invalid_body", lambda: self.alice.seal(to, None)),
            ("invalid_body", lambda: self.alice.seal(to, "")),
            ("invalid_body", lambda: self.alice.seal(to, '{"text":"x"}{}')),
            ("invalid_body", lambda: self.alice.seal(to, b'{"text":"\xff"}')),
            ("invalid_body", lambda: self.alice.seal(to, {"text": "x", "parts": [{"type": "a/b"}]})),
            ("too_large", lambda: self.alice.seal(to, {"text": "x" * mp.MAX_BODY})),
            ("too_large", lambda: self.alice.seal(to, b'{"text":"x"}' + b" " * mp.MAX_BODY)),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(mp.MotePostError) as caught:
                    call()
                self.assertEqual(caught.exception.code, expected)
        self.assertEqual(self.alice.seal(to, {"text": "x"}, ttl=1)[:4], "mp1.")
        self.assertEqual(self.alice.seal(to, {"text": "x"}, ttl=mp.MAX_TTL)[:4], "mp1.")
        for now in (0, -5):
            with self.assertRaises(ValueError):
                self.alice.seal(to, {"text": "x"}, now=now)
        with self.assertRaises(TypeError):
            self.alice.seal(to, {"text": "x"}, now="1700000000")

    def test_verify_checks_the_pinned_peers(self):
        carol = mp.Identity.generate()
        packet = self.alice.seal(self.bob.address, {"text": "for bob"})
        for expected, call in (
            ("invalid_packet", lambda: self.bob.verify(carol.address, packet)),    # another pinned sender
            ("invalid_packet", lambda: carol.verify(self.alice.address, packet)),  # another recipient
            ("invalid_packet", lambda: self.alice.verify(self.alice.address, packet)),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, packet + "\n")),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, " " + packet)),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, packet[:-2])),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, "mp2." + packet[4:])),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, "")),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, None)),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, "mp1." + "A" * mp.MAX_PACKET)),
            ("invalid_packet", lambda: self.bob.verify(self.alice.address, b"mp1.\xff\xfe")),
            ("invalid_address", lambda: self.bob.verify("alice", packet)),
            ("invalid_address", lambda: self.bob.verify(None, packet)),
        ):
            with self.assertRaises(mp.MotePostError) as caught:
                call()
            self.assertEqual(caught.exception.code, expected)
        # A message signed by Alice for Carol, re-encrypted to Bob by a relay or by Carol.
        for_carol = unbox(carol, self.alice.seal(carol.address, {"text": "for carol"}))
        redirected = "mp1." + mp._b64u_encode(mp._hpke_seal(self.bob._box_public, INFO, b"", b"".join(for_carol)))
        self.assertEqual(outcome(self.bob.verify, self.alice.address, redirected)[0], "invalid_packet")
        # Carol signs a message that claims to be from Alice.
        forged = craft(carol, self.bob.address, envelope(self.alice.address, self.bob.address, int(time.time())))
        self.assertEqual(outcome(self.bob.verify, self.alice.address, forged)[0], "invalid_packet")
        self.assertEqual(outcome(self.bob.verify, carol.address, forged)[0], "invalid_packet")

    def test_verify_checks_the_clock(self):
        packet = self.alice.seal(self.bob.address, {"text": "x"}, ttl=600, now=1700000000)
        verify = self.bob.verify
        for now, expected in ((1700000000, "ok"), (1699999880, "ok"), (1699999879, "future"), (1, "future"),
                              (1700000599, "ok"), (1700000600, "expired"), (1700000600.9, "expired"),
                              (1700000599.9, "ok"), (2 ** 62, "expired")):
            self.assertEqual(outcome(verify, self.alice.address, packet, now=now)[0], expected, now)
        self.assertEqual(outcome(verify, self.alice.address, packet)[0], "expired")

    def test_signature_is_checked_before_parsing(self):
        fixed = "invalid packet, recipient, or pinned sender"
        clock = int(time.time())
        good = envelope(self.alice.address, self.bob.address, clock)
        unsigned = craft(self.alice, self.bob.address, good, signature=bytes(64))
        code, err = outcome(self.bob.verify, self.alice.address, unsigned)
        self.assertEqual((code, err.message), ("invalid_packet", fixed))  # nothing about the content
        for message in (b"not json", b"", envelope(self.alice.address, self.bob.address, clock, v="2"),
                        envelope(self.alice.address, self.bob.address, clock, body='{"text":" "}')):
            code, err = outcome(self.bob.verify, self.alice.address, craft(self.alice, self.bob.address, message))
            self.assertEqual(code, "invalid_packet")
            self.assertTrue(err.message.startswith(fixed))
            self.assertNotIn(self.alice.address, err.message)
        for domain in (b"", b"motepost/1/sign", b"motepost/2/sign\x00"):
            wrong = craft(self.alice, self.bob.address, good, domain=domain)
            self.assertEqual(outcome(self.bob.verify, self.alice.address, wrong)[0], "invalid_packet")
        for info, aad in ((INFO + b"\x00", b""), (b"motepost/2/box", b""), (INFO, b"x")):
            wrong = craft(self.alice, self.bob.address, good, info=info, aad=aad)
            self.assertEqual(outcome(self.bob.verify, self.alice.address, wrong)[0], "invalid_packet")
        self.assertEqual(outcome(self.bob.verify, self.alice.address, craft(self.alice, self.bob.address, good))[0], "ok")

    def test_identity(self):
        secret = self.alice.secret()
        self.assertEqual(len(secret), 64)
        again = mp.Identity.from_secret(secret)
        self.assertEqual((again.address, again.secret()), (self.alice.address, secret))
        self.assertEqual(mp.Identity.from_secret(bytearray(secret)).address, self.alice.address)
        self.assertNotEqual(self.alice.address, self.bob.address)
        self.assertEqual(len(self.alice.address), 90)
        self.assertTrue(mp.valid_address(self.alice.address))
        self.assertEqual(unb64(self.alice.address[4:]),
                         mp._ed25519_public(secret[:32]) + mp._x25519_public(secret[32:]))
        for text in (repr(self.alice), str(self.alice)):
            self.assertIn(self.alice.address, text)
            self.assertNotIn(secret.hex()[:16], text)
            self.assertNotIn(b64(secret)[:16], text)
        for bad in (secret[:63], secret + b"\x00", b"", bytes(32) + secret[32:], secret[:32] + bytes(32),
                    secret.hex(), None):
            with self.assertRaises(mp.MotePostError) as caught:
                mp.Identity.from_secret(bad)
            self.assertEqual(caught.exception.code, "invalid_key")

    def test_error_type(self):
        err = mp.MotePostError("replay", "already accepted", id=ID)
        self.assertEqual((err.code, err.message, err.id, str(err)), ("replay", "already accepted", ID, "replay: already accepted"))
        self.assertIsNone(mp.MotePostError("io").id)
        self.assertIsInstance(err, Exception)


# --------------------------------------------------------------------------
# Inbox and command line, without the reference binary
# --------------------------------------------------------------------------

class TempCase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        temp = tempfile.TemporaryDirectory(prefix="motepost portable ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@unittest.skipIf(os.name == "nt", "POSIX permission bits and hard links")
class WaitForMail(TempCase):
    """motepost_wait.py ends only for verified mail from a pinned sender, and says nothing else about it."""

    def setUp(self):
        super().setUp()
        self.home = self.root / "bob"
        self.bob = mp.Inbox(self.home, create=True)
        self.alice, self.carol, self.dave = (mp.Identity.generate() for _ in range(3))
        self.from_alice, self.from_carol = self.root / "from alice", self.root / "from-carol"
        for drop in (self.from_alice, self.from_carol):
            drop.mkdir(mode=0o700)

    def command(self, *args):
        return [sys.executable, "-B", str(HERE / "motepost_wait.py"), "--home", str(self.home), *map(str, args)]

    def run_wait(self, *args):
        done = subprocess.run(self.command(*args), capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout, done.stderr

    def report(self, *args):
        code, out, err = self.run_wait(*args)
        self.assertEqual(err, "")
        self.assertEqual(out.count("\n"), 1)
        found = json.loads(out)
        self.assertEqual(list(found), ["mail", "ignored", "next"])
        self.assertIn("motepost read --from FROM --id ID", found["next"])
        return code, found["mail"], found["ignored"]

    def fault(self, *args):
        code, out, err = self.run_wait(*args)
        self.assertEqual((code, out), (2, ""))
        return json.loads(err)["error"]["code"]

    def put(self, drop, name, data):
        """Publish a whole file under its final name, as a sender should."""
        pending = drop / (".pending-" + secrets.token_hex(4))
        pending.write_bytes(data if isinstance(data, bytes) else data.encode("ascii"))
        os.link(pending, drop / name)
        pending.unlink()

    def seal(self, sender, text, **options):
        return sender.seal(self.bob.address, {"text": text}, **options)

    def told(self, sender):
        return self.home / ("told-" + hashlib.sha256(sender.address.encode("ascii")).hexdigest())

    def test_nothing_new(self):
        self.assertEqual(self.report("--once", "--peer", self.from_alice, self.alice.address), (1, [], 0))
        # Its own record of announcements, and nothing else.
        self.assertEqual(sorted(os.listdir(self.home)), ["identity.key", self.told(self.alice).name])
        self.assertEqual((os.listdir(self.told(self.alice)), stat.S_IMODE(self.told(self.alice).stat().st_mode)), ([], 0o700))

    def test_accepted_mail_is_announced_at_least_once(self):
        peer = ("--peer", self.from_alice, self.alice.address)
        # Mail in the inbox before the first wait counts as announced.
        before = self.seal(self.alice, "opened by hand before any wait")
        self.put(self.from_alice, "0.packet", before)
        early = self.bob.open(self.alice.address, before)["id"]
        self.assertEqual(self.report("--once", *peer), (1, [], 0))
        self.assertEqual(os.listdir(self.told(self.alice)), [early])

        # Accepted, then killed before the notice: the next run announces it.
        lost = self.seal(self.alice, "accepted and never announced")
        self.put(self.from_alice, "1.packet", lost)
        missed = self.bob.open(self.alice.address, lost)["id"]
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, mail), (0, [{"from": self.alice.address, "id": missed}]))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # A notice that nobody could read was not an announcement.
        self.put(self.from_alice, "2.packet", self.seal(self.alice, "the reader had gone"))
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            gone = subprocess.run(self.command("--once", *peer), stdout=write_end, stderr=subprocess.PIPE, text=True, timeout=60)
        finally:
            os.close(write_end)
        # Status 2, not the 120 that the interpreter gives when its own flush at exit fails.
        self.assertEqual((gone.returncode, json.loads(gone.stderr)["error"]["code"]), (2, "io"))
        closed = subprocess.run(self.command("--once", *peer), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                                timeout=60, preexec_fn=lambda: os.close(1))
        self.assertEqual((closed.returncode, json.loads(closed.stderr)["error"]["code"]), (2, "io"))
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, len(mail)), (0, 1))
        self.assertEqual(self.bob.read(self.alice.address, mail[0]["id"])["body"]["text"], "the reader had gone")
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # A fault after the inbox stored the message: the open fails, yet the mail is there.
        stored = self.seal(self.alice, "stored while the open failed")
        self.put(self.from_alice, "3.packet", stored)
        held = self.home / ("inbox-" + self.told(self.alice).name[len("told-"):])

        def unsynced(path):
            if os.path.basename(path).startswith("inbox-"):  # the sync that follows the link
                raise OSError("the directory cannot be synced")

        with mock.patch.object(mp, "_sync_dir", unsynced):
            with self.assertRaises(waiter._Stop) as stopped:
                waiter.wait(str(self.home), [(str(self.from_alice), self.alice.address)], once=True, out=io.StringIO())
        self.assertEqual(stopped.exception.code, "io")
        self.assertEqual(outcome(self.bob.open, self.alice.address, stored)[0], "replay")
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, len(mail)), (0, 1))
        self.assertEqual(self.bob.read(self.alice.address, mail[0]["id"])["body"]["text"], "stored while the open failed")
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # A record goes once the inbox no longer holds its message.
        self.assertIn(early, os.listdir(self.told(self.alice)))
        os.remove(held / early)
        os.remove(self.from_alice / "0.packet")  # or the same packet would be accepted afresh
        self.assertEqual(self.report("--once", *peer)[0], 1)
        self.assertNotIn(early, os.listdir(self.told(self.alice)))
        # The record directory must stay private, and writable: without a
        # record, every run would announce the same mail again.
        os.chmod(self.told(self.alice), 0o755)
        self.assertEqual(self.fault("--once", *peer), "permissions")
        if os.geteuid():  # the superuser writes anywhere
            os.chmod(self.told(self.alice), 0o500)
            self.assertEqual(self.fault("--once", *peer), "io")
        os.chmod(self.told(self.alice), 0o700)
        # A record is never written through a link.
        os.symlink(self.root / "elsewhere", self.told(self.alice) / ("f" * 32))
        waiter._mark_told(str(self.home), self.alice.address, "f" * 32)
        self.assertFalse((self.root / "elsewhere").exists())

    def test_stored_mail_is_announced_when_its_file_has_gone(self):
        peer = ("--peer", self.from_alice, self.alice.address)
        pairs = [(str(self.from_alice), self.alice.address)]
        self.assertEqual(self.report("--once", *peer), (1, [], 0))  # the first wait

        def unread():
            """Accept what is there, with nobody to read the notice."""
            done = subprocess.run(self.command("--once", *peer), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                                  timeout=60, preexec_fn=lambda: os.close(1))
            self.assertEqual((done.returncode, json.loads(done.stderr)["error"]["code"]), (2, "io"))

        def texts(mail):
            return [self.bob.read(item["from"], item["id"])["body"]["text"] for item in mail]

        # The sender keeps one file and replaces it before the next run.
        self.put(self.from_alice, "latest.packet", self.seal(self.alice, "replaced before it was announced"))
        unread()
        os.remove(self.from_alice / "latest.packet")
        self.put(self.from_alice, "latest.packet", self.seal(self.alice, "the replacement"))
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, texts(mail)), (0, ["replaced before it was announced", "the replacement"]))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # The file is removed outright.
        self.put(self.from_alice, "gone.packet", self.seal(self.alice, "removed before it was announced"))
        unread()
        os.remove(self.from_alice / "gone.packet")
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, texts(mail)), (0, ["removed before it was announced"]))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # The file stays, or sits there under two names: one announcement all the same.
        twice = self.seal(self.alice, "under two names")
        self.put(self.from_alice, "a.packet", twice)
        self.put(self.from_alice, "b.packet", twice)
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, texts(mail)), (0, ["under two names"]))
        self.put(self.from_alice, "c.packet", self.seal(self.alice, "still in its directory"))
        unread()
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, texts(mail)), (0, ["still in its directory"]))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # More than one notice holds: the rest follow in the next run.
        for i in range(waiter._MAX_BATCH + 2):
            self.bob.open(self.alice.address, self.seal(self.alice, "opened by hand %d" % i))
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, len(mail)), (0, waiter._MAX_BATCH))
        code, more, _ = self.report("--once", *peer)
        self.assertEqual((code, len(more)), (0, 2))
        self.assertEqual(sorted(texts(mail + more)), sorted("opened by hand %d" % i for i in range(waiter._MAX_BATCH + 2)))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # A run whose clock is wrong reads live mail as expired, or as not
        # yet due. It announces nothing and records nothing, so the mail is
        # still there for a run whose clock is right.
        live = self.bob.open(self.alice.address, self.seal(self.alice, "live under a wrong clock", ttl=3600))["id"]
        clock = time.time
        for skew in (2 * 86400, -3600):
            with mock.patch.object(time, "time", lambda: clock() + skew):
                out = io.StringIO()
                self.assertEqual(waiter.wait(str(self.home), pairs, once=True, out=out), 1)
            self.assertEqual(json.loads(out.getvalue())["mail"], [])
            self.assertNotIn(live, os.listdir(self.told(self.alice)))
        # The clock comes right half a second into a wait. That same wait announces the message.
        right = time.monotonic() + 0.5
        with mock.patch.object(time, "time", lambda: clock() - (3600 if time.monotonic() < right else 0)):
            out = io.StringIO()
            self.assertEqual(waiter.wait(str(self.home), pairs, every=0.1, hours=10 / 3600, out=out), 0)
        self.assertEqual(texts(json.loads(out.getvalue())["mail"]), ["live under a wrong clock"])
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # A stored copy that no longer reads is not announced. While its
        # packet file is there, the notice counts that file as ignored.
        packet = self.seal(self.alice, "damaged in the inbox")
        damaged = self.home / ("inbox-" + self.told(self.alice).name[len("told-"):]) / self.bob.open(self.alice.address, packet)["id"]
        os.chmod(damaged, 0o600)
        damaged.write_bytes(b"mp1.garbage")
        self.put(self.from_alice, "damaged.packet", packet)
        self.assertEqual(self.report("--once", *peer), (1, [], 1))
        os.remove(self.from_alice / "damaged.packet")
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

        # No stream, a closed one and one that fails: none of them is an announcement.
        self.put(self.from_alice, "d.packet", self.seal(self.alice, "nobody could be told"))
        shut = io.StringIO()
        shut.close()
        broken = mock.Mock(**{"write.side_effect": OSError("broken pipe")})
        for out in (None, shut, broken):
            with self.assertRaises(waiter._Stop) as stopped:
                waiter.wait(str(self.home), pairs, once=True, out=out)
            self.assertEqual(stopped.exception.code, "io")
        # A record that cannot be written after the notice costs a second announcement, not a fault.
        with mock.patch.object(waiter, "_mark_told", side_effect=OSError("no space left")):
            out = io.StringIO()
            self.assertEqual(waiter.wait(str(self.home), pairs, once=True, out=out), 0)
        self.assertEqual(texts(json.loads(out.getvalue())["mail"]), ["nobody could be told"])
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, texts(mail)), (0, ["nobody could be told"]))
        self.assertEqual(self.report("--once", *peer), (1, [], 0))

    def test_the_watch_on_a_parent_is_released(self):
        seen = []

        class Watch:
            def __init__(self, pid):
                seen.append(("opened", pid))

            def alive(self):
                return True

            def close(self):
                seen.append(("closed",))

        pairs = [(str(self.from_alice), self.alice.address)]
        with mock.patch.object(waiter, "_Process", Watch):
            self.assertEqual(waiter.wait(str(self.home), pairs, once=True, parent=os.getpid(), out=io.StringIO()), 1)
            self.assertEqual(seen, [("opened", os.getpid()), ("closed",)])
            # And when the wait ends in a fault. On Windows the watch is a handle.
            del seen[:]
            with self.assertRaises(waiter._Stop):
                waiter.wait(str(self.home), pairs, once=True, parent=os.getpid(), out=None)
            self.assertEqual(seen, [("opened", os.getpid()), ("closed",)])
            # The watch is taken before the setup, so a fault there finds it held too.
            del seen[:]
            with self.assertRaises(waiter._Stop):
                waiter.wait(str(self.home), [(str(self.root / "missing"), self.alice.address)], once=True, parent=os.getpid())
            self.assertEqual(seen, [("opened", os.getpid()), ("closed",)])

    def test_a_stored_message_that_cannot_be_read_does_not_hold_back_the_rest(self):
        peers = ("--peer", self.from_alice, self.alice.address, "--peer", self.from_carol, self.carol.address)
        self.assertEqual(self.report("--once", *peers), (1, [], 0))  # the first wait
        # Two stored messages that nobody was told of. The one that comes
        # first cannot be used, and its packet file is still in its directory.
        packets = {}
        for _ in range(2):
            packet = self.seal(self.alice, "stored by hand")
            packets[self.bob.open(self.alice.address, packet)["id"]] = packet
        unsafe, behind = sorted(packets)
        held = self.home / ("inbox-" + self.told(self.alice).name[len("told-"):])
        os.chmod(held / unsafe, 0o640)
        self.put(self.from_alice, "unsafe.packet", packets[unsafe])
        self.put(self.from_carol, "c.packet", self.seal(self.carol, "from another sender"))
        # The run announces the mail it can: the stored message behind it and the other sender's.
        code, mail, ignored = self.report("--once", *peers)
        self.assertEqual((code, len(mail), mail[0], ignored), (0, 2, {"from": self.alice.address, "id": behind}, 1))
        self.assertEqual(self.bob.read(mail[1]["from"], mail[1]["id"])["body"]["text"], "from another sender")
        # With nothing else to announce, every run ends in the fault until the file is put right.
        self.assertEqual(self.fault("--once", *peers), "permissions")
        self.assertEqual(self.fault("--once", *peers), "permissions")
        if os.geteuid():  # a file that cannot be read at all is such a fault too. The superuser reads anything.
            os.chmod(held / unsafe, 0)
            self.assertEqual(self.fault("--once", *peers), "io")
        os.chmod(held / unsafe, 0o600)
        code, mail, _ = self.report("--once", *peers)
        self.assertEqual((code, mail), (0, [{"from": self.alice.address, "id": unsafe}]))
        self.assertEqual(self.report("--once", *peers), (1, [], 0))

    def test_a_file_that_comes_to_hold_mail_is_no_longer_counted_as_ignored(self):
        self.put(self.from_alice, "note.packet", "mp1.AAAA")
        waiting = subprocess.Popen(self.command("--every", "0.2", "--peer", self.from_alice, self.alice.address),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)  # time for a pass to count the file as ignored
            self.assertIsNone(waiting.poll(), "a file without valid mail ended the wait")
            # The sender publishes mail under the same name.
            pending = self.from_alice / ".pending-swap"
            pending.write_text(self.seal(self.alice, "now it holds mail"))
            os.replace(pending, self.from_alice / "note.packet")
            out, err = waiting.communicate(timeout=30)
        finally:
            waiting.kill()
            waiting.wait()
        found = json.loads(out)
        self.assertEqual((waiting.returncode, err, found["ignored"], len(found["mail"])), (0, "", 0, 1))

    def test_mail_stored_by_another_process_during_the_wait_is_announced(self):
        peer = ("--peer", self.from_alice, self.alice.address)
        self.assertEqual(self.report("--once", *peer), (1, [], 0))  # the first wait
        waiting = subprocess.Popen(self.command("--every", "0.2", *peer), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)  # past its start, which would find the message in the inbox
            packet = self.seal(self.alice, "opened by hand while it waits")
            opened = self.bob.open(self.alice.address, packet)["id"]
            self.put(self.from_alice, "by-hand.packet", packet)
            out, err = waiting.communicate(timeout=15)
        finally:
            waiting.kill()
            waiting.wait()
        self.assertEqual((waiting.returncode, err, json.loads(out)["mail"]), (0, "", [{"from": self.alice.address, "id": opened}]))

    def test_a_fault_keeps_its_status_with_nowhere_to_report_it(self):
        peer = ("--peer", self.from_alice, self.alice.address)
        self.assertEqual(self.report("--once", *peer), (1, [], 0))  # the first wait
        # Help that nobody reads is no fault, and not the 120 of a failed flush at exit.
        read_end, unread = os.pipe()
        os.close(read_end)
        self.addCleanup(os.close, unread)
        self.assertEqual(subprocess.run(self.command("--help"), stdout=unread, stderr=subprocess.PIPE, timeout=60).returncode, 0)
        # An unexpected failure with no stderr at all.
        with mock.patch.object(waiter, "wait", side_effect=RuntimeError("unexpected")), mock.patch.object(sys, "stderr", None):
            self.assertEqual(waiter.main(["--home", str(self.home), *map(str, peer)]), 2)
        gone_read, gone = os.pipe()
        os.close(gone_read)
        self.addCleanup(os.close, gone)

        def status(stdout, stderr, close=()):
            done = subprocess.run(self.command("--once", *peer), stdout=stdout, stderr=stderr, timeout=60,
                                  preexec_fn=lambda: [os.close(descriptor) for descriptor in close])
            return done.returncode

        # A fault at startup. Status 1 would say "nothing new", and 120 says nothing.
        os.chmod(self.from_alice, 0o755)
        self.assertEqual(status(subprocess.PIPE, None, close=[2]), 2)
        self.assertEqual(status(subprocess.PIPE, gone), 2)
        os.chmod(self.from_alice, 0o700)
        # Mail, and neither stream can be written.
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "no stream at all"))
        self.assertEqual(status(None, None, close=[1, 2]), 2)
        self.assertEqual(status(gone, gone), 2)
        code, mail, _ = self.report("--once", *peer)
        self.assertEqual((code, len(mail)), (0, 1))
        self.assertEqual(self.bob.read(self.alice.address, mail[0]["id"])["body"]["text"], "no stream at all")

    def test_only_verified_mail_ends_the_wait(self):
        marker = "body-marker-7d1f"
        good, hidden, linked, texted = (self.seal(self.alice, marker + str(i)) for i in range(4))
        self.put(self.from_alice, "a.packet", good + "\n")
        self.put(self.from_alice, "junk.packet", b"not a packet\n")
        self.put(self.from_alice, "wrong sender.packet", self.seal(self.carol, marker))
        self.put(self.from_alice, "old.packet", self.seal(self.alice, marker, ttl=1, now=int(time.time()) - 1000))
        self.put(self.from_alice, "big.packet", b"m" * (mp.MAX_PACKET + 10))
        self.put(self.from_alice, "not ascii.packet", good.encode("ascii") + b"\xff")
        self.put(self.from_alice, ".hidden.packet", hidden)
        self.put(self.from_alice, "note.txt", texted)
        self.put(self.root, "elsewhere", linked)
        os.symlink(self.root / "elsewhere", self.from_alice / "link.packet")
        os.mkfifo(self.from_alice / "pipe.packet")
        (self.from_alice / "folder.packet").mkdir()

        code, out, err = self.run_wait("--once", "--peer", self.from_alice, self.alice.address)
        self.assertEqual((code, err), (0, ""))
        found = json.loads(out)
        self.assertEqual(found["ignored"], 5)  # junk, wrong sender, old, big, not ascii
        self.assertEqual([item["from"] for item in found["mail"]], [self.alice.address])
        message = self.bob.read(self.alice.address, found["mail"][0]["id"])
        self.assertEqual(message["body"], {"text": marker + "0"})
        for leak in (marker, "junk", "wrong", "a.packet", str(self.from_alice), good[:40]):
            self.assertNotIn(leak, out)

        # A second run finds the accepted message already there and nothing new.
        self.assertEqual(self.report("--once", "--peer", self.from_alice, self.alice.address), (1, [], 5))
        # Files that were never looked at were never accepted.
        for untouched in (hidden, linked, texted):
            self.assertEqual(outcome(mp.Inbox(self.home).open, self.alice.address, untouched)[0], "ok")

    def test_mail_from_the_future_is_looked_at_again(self):
        self.put(self.from_alice, "soon.packet", self.seal(self.alice, "x", now=int(time.time()) + 600))
        self.assertEqual(self.report("--once", "--peer", self.from_alice, self.alice.address), (1, [], 0))

    def test_waits_until_mail_arrives(self):
        # --parent names this process. Checking on it must leave it running.
        waiting = subprocess.Popen(self.command("--every", "0.2", "--parent", os.getpid(), "--peer", self.from_alice, self.alice.address),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)
            self.assertIsNone(waiting.poll(), "it ended with nothing to report")
            self.put(self.from_alice, "junk.packet", "mp1.AAAA")
            time.sleep(0.6)
            self.assertIsNone(waiting.poll(), "a file without valid mail ended the wait")
            packet = self.seal(self.alice, "now")
            self.put(self.from_alice, "late.packet", packet)
            out, err = waiting.communicate(timeout=30)
        finally:
            waiting.kill()
            waiting.wait()
        found = json.loads(out)
        self.assertEqual((waiting.returncode, err, found["ignored"], len(found["mail"])), (0, "", 1, 1))
        code, replay = outcome(self.bob.open, self.alice.address, packet)
        self.assertEqual((code, replay.id), ("replay", found["mail"][0]["id"]))

    def test_directories_take_turns(self):
        for i in range(11):
            self.put(self.from_alice, "%02d.packet" % i, self.seal(self.alice, "a%d" % i))
        for i in range(2):
            self.put(self.from_carol, "%02d.packet" % i, self.seal(self.carol, "c%d" % i))
        peers = ("--peer", self.from_alice, self.alice.address, "--peer", self.from_carol, self.carol.address)
        code, mail, ignored = self.report("--once", *peers)
        senders = ["a" if item["from"] == self.alice.address else "c" for item in mail]
        self.assertEqual((code, ignored, "".join(senders)), (0, 0, "acacaaaa"))
        code, more, _ = self.report("--once", *peers)
        self.assertEqual((code, len(more)), (0, 5))
        self.assertEqual(len({item["id"] for item in mail + more}), 13)
        self.assertEqual(self.report("--once", *peers)[:2], (1, []))

    def test_two_senders_share_a_directory(self):
        shared = self.from_carol
        self.put(shared, "1.packet", self.seal(self.carol, "from carol"))
        self.put(shared, "2.packet", self.seal(self.alice, "from alice"))
        self.put(shared, "3.packet", self.seal(self.dave, "from a stranger"))
        code, mail, ignored = self.report("--once", "--peer", shared, self.alice.address,
                                          "--peer", shared, self.carol.address, "--peer", shared, self.alice.address)
        self.assertEqual((code, ignored), (0, 1))
        self.assertEqual([item["from"] for item in mail], [self.carol.address, self.alice.address])
        texts = [self.bob.read(item["from"], item["id"])["body"]["text"] for item in mail]
        self.assertEqual(texts, ["from carol", "from alice"])

    def test_gives_up_when_told_to(self):
        peer = ("--peer", self.from_alice, self.alice.address)
        self.assertEqual(self.report("--every", "0.1", "--hours", "0.0001", *peer), (1, [], 0))
        self.assertEqual(self.fault("--once", "--hours", "inf", *peer), "usage")
        gone = subprocess.Popen([sys.executable, "-c", "pass"])
        gone.wait()
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "pending"))
        self.assertEqual(self.run_wait("--every", "0.1", "--parent", gone.pid, *peer), (1, "", ""))
        self.assertEqual(self.report("--once", *peer)[0], 0)

    def test_short_deadline_stops_before_the_next_poll(self):
        pairs = [(str(self.from_alice), self.alice.address)]
        now = 0

        def sleep(seconds):
            nonlocal now
            now += seconds
            self.put(self.from_alice, "late.packet", self.seal(self.alice, "arrived too late"))

        with mock.patch.object(time, "monotonic", lambda: now), mock.patch.object(time, "sleep", sleep):
            out = io.StringIO()
            self.assertEqual(waiter.wait(str(self.home), pairs, every=3600, hours=1 / 3600, out=out), 1)
        self.assertEqual(now, 1)
        self.assertEqual(json.loads(out.getvalue())["mail"], [])

    def test_parent_exits_during_a_scan(self):
        pairs = [(str(self.from_alice), self.alice.address)]
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "accepted before exit"))
        scan = waiter._scan
        watch = mock.Mock()
        watch.alive.return_value = True

        def last_scan(*args):
            scan(*args)
            watch.alive.return_value = False

        with mock.patch.object(waiter, "_Process", return_value=watch), mock.patch.object(waiter, "_scan", last_scan):
            out = io.StringIO()
            self.assertEqual(waiter.wait(str(self.home), pairs, once=True, parent=os.getpid(), out=out), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(os.listdir(self.told(self.alice)), [])
        (self.from_alice / "a.packet").unlink()
        self.assertEqual(self.report("--once", "--peer", self.from_alice, self.alice.address)[0], 0)

    def test_mail_accepted_before_a_fault_is_still_announced(self):
        # Accepting comes before announcing. A fault later in the same pass
        # must not swallow the announcement: the next run would meet that
        # mail as a replay and stay silent.
        packet = self.seal(self.alice, "kept")
        self.put(self.from_alice, "a.packet", packet)
        self.put(self.from_carol, "c.packet", self.seal(self.carol, "behind the fault"))
        pairs = [(str(self.from_alice), self.alice.address), (str(self.from_carol), self.carol.address)]
        real = waiter._open_drop

        def opened_to_others(drop, identity):
            if drop == str(self.from_carol):
                os.chmod(drop, 0o755)  # after the startup check, before this directory's turn
            return real(drop, identity)

        out = io.StringIO()
        with mock.patch.object(waiter, "_open_drop", opened_to_others):
            status = waiter.wait(str(self.home), pairs, once=True, out=out)
        found = json.loads(out.getvalue())
        self.assertEqual((status, [item["from"] for item in found["mail"]]), (0, [self.alice.address]))
        self.assertEqual(outcome(self.bob.open, self.alice.address, packet)[0], "replay")
        # The fault shows on the next run, and the mail is not announced twice.
        peers = ("--peer", self.from_alice, self.alice.address, "--peer", self.from_carol, self.carol.address)
        self.assertEqual(self.fault("--once", *peers), "permissions")
        os.chmod(self.from_carol, 0o700)
        code, mail, _ = self.report("--once", *peers)
        self.assertEqual((code, [item["from"] for item in mail]), (0, [self.carol.address]))
        # With nothing accepted, the fault itself is the result.
        with mock.patch.object(waiter, "_open_drop", opened_to_others):
            with self.assertRaises(waiter._Stop) as stopped:
                waiter.wait(str(self.home), pairs, once=True, out=io.StringIO())
        self.assertEqual(stopped.exception.code, "permissions")

    def test_a_directory_that_changes_ends_the_wait(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.put(elsewhere, "planted.packet", self.seal(self.alice, "from another directory"))
        for change in ("replaced", "linked", "opened"):
            with self.subTest(change=change):
                drop = self.root / ("drop " + change)
                drop.mkdir(mode=0o700)
                waiting = subprocess.Popen(self.command("--every", "0.2", "--peer", drop, self.alice.address),
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    time.sleep(1.0)
                    self.assertIsNone(waiting.poll(), "it ended with nothing to report")
                    if change == "opened":
                        os.chmod(drop, 0o750)
                    else:
                        drop.rename(self.root / ("old " + change))
                        if change == "replaced":
                            drop.mkdir(mode=0o700)  # another private directory under the same name
                        else:
                            os.symlink(elsewhere, drop)
                    out, err = waiting.communicate(timeout=30)
                finally:
                    waiting.kill()
                    waiting.wait()
                self.assertEqual((waiting.returncode, out, json.loads(err)["error"]["code"]), (2, "", "permissions"))
                self.assertNotIn(str(self.root), err)
        # Nothing was read through the link.
        self.assertEqual([name for name in os.listdir(self.home) if name.startswith("inbox-")], [])

    @unittest.skipUnless(waiter._BY_DESCRIPTOR, "needs a descriptor for a directory")
    def test_files_come_from_the_directory_that_was_checked(self):
        # The directory is opened once and checked. Its names are listed and
        # its files opened through that descriptor, so replacing the path
        # afterwards changes nothing in this pass.
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.put(elsewhere, "a.packet", self.seal(self.alice, "from another directory"))
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "first"))
        self.put(self.from_alice, "only-here.packet", self.seal(self.alice, "second"))
        real = waiter._open_drop

        def replaced_after_the_check(drop, identity):
            descriptor = real(drop, identity)
            os.rename(drop, self.root / "moved away")
            os.rename(elsewhere, drop)
            return descriptor

        out = io.StringIO()
        with mock.patch.object(waiter, "_open_drop", replaced_after_the_check):
            status = waiter.wait(str(self.home), [(str(self.from_alice), self.alice.address)], once=True, out=out)
        mail = json.loads(out.getvalue())["mail"]
        texts = [self.bob.read(item["from"], item["id"])["body"]["text"] for item in mail]
        self.assertEqual((status, texts), (0, ["first", "second"]))

    def test_a_fault_leaves_no_descriptor_open(self):
        if not os.path.isdir("/dev/fd"):
            self.skipTest("no list of open descriptors")
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "one"))
        self.put(self.from_alice, "b.packet", self.seal(self.alice, "two"))
        pairs = [(str(self.from_alice), self.alice.address)]
        kept = []  # a caller that keeps the exception keeps its frames, and what they hold
        before = len(os.listdir("/dev/fd"))
        with mock.patch.object(waiter, "_accept", side_effect=waiter._Stop("io", "the home cannot accept mail")):
            for _ in range(5):
                try:
                    waiter.wait(str(self.home), pairs, once=True, out=io.StringIO())
                except waiter._Stop as stop:
                    kept.append(stop)
        self.assertEqual((len(kept), len(os.listdir("/dev/fd"))), (5, before))

    def test_a_parent_that_nobody_reaped_is_gone(self):
        # An exited process keeps its ID until its own parent collects it.
        # The wait is its child here, and must notice all the same.
        read_end, write_end = os.pipe()
        script = (
            "import os, subprocess, sys, time\n"
            "wait = subprocess.Popen(sys.argv[2:] + ['--parent', str(os.getpid())], stdout=int(sys.argv[1]), stderr=int(sys.argv[1]))\n"
            "print(wait.pid, flush=True)\n"
            "time.sleep(1.5)\n"  # let it start, then exit without anyone collecting this process
        )
        parent = subprocess.Popen([sys.executable, "-c", script, str(write_end)]
                                  + self.command("--every", "0.2", "--peer", self.from_alice, self.alice.address),
                                  stdout=subprocess.PIPE, pass_fds=[write_end], text=True)
        os.close(write_end)
        child = int(parent.stdout.readline())
        try:
            # The pipe closes when the wait ends, having said nothing.
            ready, _, _ = select.select([read_end], [], [], 20)
            self.assertTrue(ready, "it went on waiting for a process that had exited")
            self.assertEqual(os.read(read_end, 4096), b"")
        finally:
            os.close(read_end)
            try:
                os.kill(child, signal.SIGKILL)
            except OSError:
                pass
            parent.stdout.close()
            parent.wait()

    def test_the_same_checks_run_by_path(self):
        # Some platforms cannot open a directory as a descriptor. The checks then go by path.
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.put(elsewhere, "planted.packet", self.seal(self.alice, "from another directory"))
        self.put(self.from_alice, "a.packet", self.seal(self.alice, "by path"))
        self.put(self.root, "target", self.seal(self.alice, "behind a link"))
        os.symlink(self.root / "target", self.from_alice / "link.packet")
        os.mkfifo(self.from_alice / "pipe.packet")
        pairs = [(str(self.from_alice), self.alice.address)]
        with mock.patch.object(waiter, "_BY_DESCRIPTOR", False):
            out = io.StringIO()
            self.assertEqual(waiter.wait(str(self.home), pairs, once=True, out=out), 0)
            found = json.loads(out.getvalue())
            texts = [self.bob.read(item["from"], item["id"])["body"]["text"] for item in found["mail"]]
            self.assertEqual((texts, found["ignored"]), (["by path"], 0))
            self.assertEqual(waiter.wait(str(self.home), pairs, once=True, out=io.StringIO()), 1)
            # Where the platform also has no flag against following a link, the file is examined first.
            self.put(self.from_alice, "b.packet", self.seal(self.alice, "by path, without the flag"))
            with mock.patch.object(waiter, "_NOFOLLOW", 0):
                out = io.StringIO()
                self.assertEqual(waiter.wait(str(self.home), pairs, once=True, out=out), 0)
            found = json.loads(out.getvalue())
            texts = [self.bob.read(item["from"], item["id"])["body"]["text"] for item in found["mail"]]
            self.assertEqual((texts, found["ignored"]), (["by path, without the flag"], 0))
            real, moved = waiter._open_drop, []

            def replaced(drop, identity):
                if not moved:
                    os.rename(drop, drop + " old")
                    os.symlink(elsewhere, drop)
                    moved.append(drop)
                return real(drop, identity)

            with mock.patch.object(waiter, "_open_drop", replaced):
                with self.assertRaises(waiter._Stop) as stopped:
                    waiter.wait(str(self.home), pairs, once=True, out=io.StringIO())
            self.assertEqual(stopped.exception.code, "permissions")

    def test_unusable_setups_are_refused(self):
        alice, drop = self.alice.address, self.from_alice
        open_drop = self.root / "open"
        open_drop.mkdir(mode=0o755)
        os.chmod(open_drop, 0o755)
        link = self.root / "link"
        os.symlink(drop, link)
        self.assertEqual(self.fault("--peer", open_drop, alice), "permissions")
        self.assertEqual(self.fault("--peer", link, alice), "permissions")
        for tail in (os.sep, os.sep + ".", os.sep + "." + os.sep + os.sep):
            self.assertEqual(self.fault("--peer", str(link) + tail, alice), "permissions")  # a link all the same
            self.assertEqual(self.report("--once", "--peer", str(drop) + tail, alice)[0], 1)
        import ntpath
        import posixpath
        for path, rules, plain in (("/", posixpath, "/"), ("/.", posixpath, "/"), ("/a/b.", posixpath, "/a/b."),
                                   ("/a/..", posixpath, "/a/.."), ("C:\\", ntpath, "C:\\"), ("C:\\drop\\.\\", ntpath, "C:\\drop"),
                                   ("C:/drop/", ntpath, "C:/drop"), ("\\\\host\\share\\", ntpath, "\\\\host\\share\\")):
            self.assertEqual(waiter._plain(path, rules), plain)
        self.assertEqual(self.fault("--peer", self.root / "missing", alice), "permissions")
        self.assertEqual(self.fault("--peer", "relative", alice), "usage")
        self.assertEqual(self.fault("--peer", drop, self.bob.address), "invalid_address")
        self.assertEqual(self.fault("--peer", drop, alice[:-1]), "invalid_address")
        self.assertEqual(self.fault("--peer", drop, "mp1_" + "A" * 86), "invalid_address")  # a weak key
        self.assertEqual(self.fault(), "usage")
        self.assertEqual(self.fault("--peer", drop), "usage")
        self.assertEqual(self.fault("--every", "0", "--peer", drop, alice), "usage")
        for pid in ("0", "-1", "99999999999"):
            self.assertEqual(self.fault("--parent", pid, "--peer", drop, alice), "usage")
        # Inside a container the host that starts this command is often process 1.
        self.assertEqual(self.report("--once", "--parent", "1", "--peer", drop, alice)[0], 1)
        self.assertEqual(self.fault("--unknown", "--peer", drop, alice), "usage")
        done = subprocess.run([sys.executable, "-B", str(HERE / "motepost_wait.py"), "--home", str(self.root / "nobody"),
                               "--peer", str(drop), alice], capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, json.loads(done.stderr)["error"]["code"]), (2, "not_initialized"))


class ParentCheck(unittest.TestCase):
    """Runs on every platform: on Windows the check must not use os.kill, which ends the process there."""

    def test_checking_on_a_process_leaves_it_running(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            for _ in range(3):
                self.assertIs(waiter._alive(child.pid), True)
            self.assertIs(waiter._alive(os.getpid()), True)
            self.assertIsNone(child.poll(), "the check ended the process")
        finally:
            child.kill()
            child.wait()
        self.assertIs(waiter._alive(child.pid), False)

    def test_a_watched_process_is_followed_to_its_end(self):
        # On Windows the watcher keeps a handle, because a process ID passes
        # to a new process once the old one has ended.
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        watched = waiter._Process(child.pid)
        try:
            for _ in range(3):
                self.assertIs(watched.alive(), True)
            self.assertIsNone(child.poll(), "the check ended the process")
            child.kill()
            child.wait()
            self.assertIs(watched.alive(), False)
        finally:
            watched.close()
            child.kill()
            child.wait()
        watched.close()  # closing twice is harmless
        gone = waiter._Process(child.pid)
        self.assertIs(gone.alive(), False)
        gone.close()


@unittest.skipUnless(os.name == "nt", "Windows directory junctions")
class Junctions(TempCase):
    def test_a_junction_is_not_a_drop_directory(self):
        # lstat calls a junction a directory. It leads to another one, and
        # that one can be changed without the junction's own identity changing.
        target, link = self.root / "target", self.root / "link"
        target.mkdir()
        made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        self.assertEqual(made.returncode, 0)
        try:
            self.assertIsNotNone(waiter._drop_identity(str(target)))
            self.assertIsNone(waiter._drop_identity(str(link)))
        finally:
            os.rmdir(link)  # removes the junction, not what it leads to
        self.assertTrue(target.is_dir())


class ErrorText(unittest.TestCase):
    def test_no_error_quotes_its_input(self):
        marker = "PAYLOAD-MARKER"
        alice, bob = mp.Identity.generate(), mp.Identity.generate()
        loop = {"text": marker}
        loop["data"] = loop
        good = alice.seal(bob.address, {"text": marker})
        calls = [
            lambda: alice.seal(bob.address, {"text": marker + "\ud800"}),
            lambda: alice.seal(bob.address, {"text": marker, "data": float("nan")}),
            lambda: alice.seal(bob.address, {"text": marker, "data": {1, 2}}),
            lambda: alice.seal(bob.address, {"text": marker, "data": {(1, 2): marker}}),
            lambda: alice.seal(bob.address, loop),
            lambda: alice.seal(bob.address, '{"text":"%s","extra":"%s"}' % (marker, marker)),
            lambda: alice.seal(bob.address, {"text": " ", "data": marker}),
            lambda: alice.seal(marker, {"text": "x"}),
            lambda: alice.seal(bob.address, {"text": marker}, ttl=0),
            lambda: mp.part_bytes({"type": "text/plain", "text": marker + "\ud800"}),
            lambda: mp.part_bytes({"type": marker, "text": marker}),
            lambda: mp.text_part(marker.lower() + " x", marker),
            lambda: mp.bytes_part("application/octet-stream", marker),
            lambda: mp.tensor_part("float32", [marker], bytes(4)),
            lambda: mp.tensor_part(marker, [1], bytes(4)),
            lambda: mp.read_tensor({"type": "text/plain", "text": marker}),
            lambda: bob.verify(alice.address, marker),
            lambda: bob.verify(alice.address, "mp1." + marker),
            lambda: bob.verify(marker, good),
            lambda: alice.verify(alice.address, good),
            lambda: mp.Relay("https://relay.example/" + marker, "mpr1." + "0" * 64),
            lambda: mp.Relay("https://relay.example", marker),
        ]
        for index, call in enumerate(calls):
            with self.subTest(call=index):
                with self.assertRaises(mp.MotePostError) as raised:
                    call()
                for text in (str(raised.exception), raised.exception.message, repr(raised.exception)):
                    self.assertNotIn(marker, text)
                    self.assertNotIn(marker.lower(), text)
                    self.assertNotIn("ud800", text)


class Ledgers(TempCase):
    def test_reserve(self):
        ledger = mp.MemoryLedger()
        self.assertIs(ledger.reserve("a", 100, 50), True)
        self.assertIs(ledger.reserve("a", 100, 50), False)
        self.assertIs(ledger.reserve("a", 100, 500), False)  # held until swept, never handed out twice early
        self.assertIs(ledger.reserve("b", 100, 50), True)
        self.assertEqual(len(ledger), 2)
        for bad in ((5, 100), ("a", "100"), ("a", True), ("a", 1.5), (b"a", 100)):
            with self.assertRaises(TypeError):
                ledger.reserve(*bad)
        # Expired keys are dropped once the table fills, and live ones are kept.
        for i in range(70):
            ledger.reserve("old%d" % i, 10, 5)
        ledger.reserve("live", 10**12, 5)
        for i in range(200):
            ledger.reserve("new%d" % i, 10**12, 1000)
        self.assertIs(ledger.reserve("old0", 2000, 1000), True)
        self.assertIs(ledger.reserve("live", 2000, 1000), False)

    def test_a_key_outlives_its_message_by_two_minutes(self):
        # One open reads the clock at 999 and verifies a message that expires
        # at 1000. Another caller reaches the ledger first with a later clock
        # and sweeps. The first open must still find its key held.
        for clock, held in ((1000, True), (1119, True), (1120, False), (5000, False)):
            ledger = mp.MemoryLedger()
            self.assertIs(ledger.reserve("message", 1000, 990), True)
            for i in range(300):
                ledger.reserve("other%d" % i, 10**12, clock)  # fills the table, so it sweeps
            self.assertIs(ledger.reserve("message", 1000, 999), not held, clock)

    def test_identity_open_refuses_a_repeat(self):
        alice, bob = mp.Identity.generate(), mp.Identity.generate()
        packet = alice.seal(bob.address, {"text": "once"}, 60, 1000)
        message = bob.open(alice.address, packet, now=1001)
        self.assertEqual(message, bob.verify(alice.address, packet, 1001))
        code, err = outcome(bob.open, alice.address, packet, now=1002)
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(outcome(bob.open, alice.address, packet.encode(), now=1002)[0], "replay")
        # Verification comes first: an expired repeat is expired, and a bad packet reserves nothing.
        self.assertEqual(outcome(bob.open, alice.address, packet, now=2000)[0], "expired")
        ledger = mp.MemoryLedger()
        self.assertEqual(outcome(bob.open, alice.address, packet[:-2] + "AA", ledger, 1001)[0], "invalid_packet")
        self.assertEqual(outcome(bob.open, bob.address, packet, ledger, 1001)[0], "invalid_packet")
        self.assertEqual(len(ledger), 0)
        # A shared ledger carries the record across identity objects. A fresh one does not.
        twin = mp.Identity.from_secret(bob.secret())
        self.assertEqual(twin.open(alice.address, packet, ledger, 1001)["id"], message["id"])
        self.assertEqual(outcome(bob.open, alice.address, packet, ledger, 1001)[0], "replay")
        self.assertEqual(mp.Identity.from_secret(bob.secret()).open(alice.address, packet, now=1001)["id"], message["id"])
        # The same signed message under fresh encryption is still the same message.
        plain = mp._hpke_open(bob._box_key, bob._box_public, INFO, b"", mp._b64u_decode(packet[4:]))
        again = "mp1." + mp._b64u_encode(mp._hpke_seal(bob._box_public, INFO, b"", plain))
        self.assertNotEqual(again, packet)
        self.assertEqual(bob.verify(alice.address, again, 1001)["id"], message["id"])
        self.assertEqual(outcome(bob.open, alice.address, again, ledger, 1001)[0], "replay")
        # A different message is not.
        other = alice.seal(bob.address, {"text": "second"}, 60, 1000)
        self.assertEqual(bob.open(alice.address, other, ledger, 1001)["body"], {"text": "second"})

    def test_custom_ledger(self):
        class Rows:
            def __init__(self):
                self.rows = {}

            def reserve(self, key, expires, now=None):
                return self.rows.setdefault(key, (expires, now)) == (expires, now) and len(self.rows) == 1

        alice, bob = mp.Identity.generate(), mp.Identity.generate()
        packet = alice.seal(bob.address, {"text": "x"}, 60, 1000)
        rows = Rows()
        message = bob.open(alice.address, packet, rows, 1001)
        self.assertEqual(list(rows.rows), ["%s\n%s\n%s" % (bob.address, alice.address, message["id"])])
        self.assertEqual(rows.rows[list(rows.rows)[0]], (message["expires"], 1001))
        for bad in (object(), {"reserve": 1}, "ledger", 5):
            with self.assertRaises(TypeError):
                bob.open(alice.address, packet, bad, 1001)

        class Refuses:
            def reserve(self, key, expires, now=None):
                return None  # anything but True is a refusal

        self.assertEqual(outcome(bob.open, alice.address, packet, Refuses(), 1001)[0], "replay")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_inbox_fails_closed_without_hard_links(self):
        # Emscripten has no os.link. The durable inbox must refuse cleanly, not crash or weaken its guarantee.
        link = os.link
        del os.link
        try:
            code, err = outcome(mp.Inbox, self.root / "nolinks", True)
            self.assertEqual(code, "io")
            self.assertFalse((self.root / "nolinks" / "identity.key").exists())
        finally:
            os.link = link
        box = mp.Inbox(self.root / "links", create=True)
        packet = mp.Identity.generate()
        sealed = packet.seal(box.address, {"text": "x"})
        del os.link
        try:
            self.assertEqual(outcome(box.open, packet.address, sealed)[0], "io")
        finally:
            os.link = link
        self.assertEqual(box.open(packet.address, sealed)["body"], {"text": "x"})  # nothing was reserved by the failure


class Readme(TempCase):
    def test_python_example_runs_as_written(self):
        text = (HERE / "README.md").read_text(encoding="utf-8")
        section = text.split("## Without the executable", 1)[1].split("\n## ", 1)[0]
        blocks = section.split("```python\n")[1:]
        self.assertEqual(len(blocks), 1)
        written = blocks[0].split("```", 1)[0]
        source = written.replace('"/path/to/', '"' + self.root.as_posix() + "/")
        self.assertNotEqual(source, written)
        # The example reads the message back only after a replay error. Count that.
        reads, read = [], mp.Inbox.read

        def counted(inbox, *args, **kwargs):
            reads.append(args)
            return read(inbox, *args, **kwargs)

        mp.Inbox.read = counted
        try:
            exec(compile(source, "clients/README.md", "exec"), {"__name__": "readme"})
        finally:
            mp.Inbox.read = read
        self.assertEqual(len(reads), 1)


@unittest.skipIf(os.name == "nt", "POSIX permission bits")
class InboxLocal(TempCase):
    def setUp(self):
        super().setUp()
        self.home = self.root / "bob"
        self.bob = mp.Inbox(self.home, create=True)
        self.alice = mp.Identity.generate()

    def test_layout_and_permissions(self):
        self.assertEqual(mode(self.home), 0o700)
        key = self.home / "identity.key"
        self.assertEqual((mode(key), key.stat().st_size), (0o600, 64))
        self.assertEqual(sorted(os.listdir(self.home)), ["identity.key"])
        self.assertEqual(mp.Identity.from_secret(key.read_bytes()).address, self.bob.address)
        self.assertEqual(mp.Inbox(self.home).address, self.bob.address)
        self.assertEqual(mp.Inbox(str(self.home), create=True).address, self.bob.address)  # never replaced
        self.assertNotIn(key.read_bytes().hex()[:16], repr(self.bob))
        nested = self.root / "a" / "b" / "home"
        mp.Inbox(nested, create=True)
        self.assertEqual([mode(nested), mode(nested.parent), mode(nested.parent.parent)], [0o700] * 3)
        packet = self.alice.seal(self.bob.address, {"text": "x"})
        message = self.bob.open(self.alice.address, packet)
        peer = self.home / ("inbox-" + hashlib.sha256(self.alice.address.encode()).hexdigest())
        self.assertEqual(sorted(os.listdir(self.home)), ["identity.key", peer.name])
        self.assertEqual(mode(peer), 0o700)
        self.assertEqual(os.listdir(peer), [message["id"]])
        stored = peer / message["id"]
        self.assertEqual((mode(stored), stored.read_bytes()), (0o600, packet.encode("ascii")))

    def test_missing_and_insecure_homes(self):
        def code(home, create=False):
            return outcome(mp.Inbox, home, create)[0]

        self.assertEqual(code(self.root / "absent"), "not_initialized")
        empty = self.root / "empty"
        empty.mkdir(mode=0o700)
        self.assertEqual(code(empty), "not_initialized")
        self.assertEqual(os.listdir(empty), [])
        key = self.home / "identity.key"
        for bits in (0o640, 0o604, 0o644, 0o660, 0o666, 0o601):
            os.chmod(key, bits)
            self.assertEqual(code(self.home), "permissions", oct(bits))
            self.assertEqual(code(self.home, True), "permissions", oct(bits))
        os.chmod(key, 0o400)
        self.assertEqual(code(self.home), "ok")
        os.chmod(key, 0o600)
        for bits in (0o750, 0o705, 0o755, 0o770, 0o777):
            os.chmod(self.home, bits)
            self.assertEqual(code(self.home), "permissions", oct(bits))
        os.chmod(self.home, 0o700)
        link = self.root / "link"
        os.symlink(self.home, link)
        self.assertEqual(code(link), "permissions")  # the home itself may not be a symlink
        moved = self.root / "moved.key"
        os.rename(key, moved)
        os.symlink(moved, key)
        self.assertEqual(code(self.home), "permissions")  # nor the key
        os.unlink(key)
        key.mkdir()
        self.assertEqual(code(self.home), "permissions")
        key.rmdir()
        for content in (b"", bytes(63), os.urandom(65), bytes(64), os.urandom(32) + bytes(32)):
            fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, content)
            os.close(fd)
            self.assertEqual(code(self.home), "invalid_key", len(content))
        self.assertEqual(code(self.home, True), "invalid_key")  # an existing key is never replaced
        file_home = self.root / "file"
        file_home.write_bytes(b"x")
        os.chmod(file_home, 0o600)
        self.assertEqual(code(file_home), "permissions")
        self.assertEqual(code(file_home / "below", True), "io")

    def test_replay_and_read(self):
        body = {"text": "once", "data": [1, 2]}
        packet = self.alice.seal(self.bob.address, body)
        message = self.bob.open(self.alice.address, packet)
        self.assertEqual(message["body"], body)
        code, err = outcome(self.bob.open, self.alice.address, packet)
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(mp.Inbox(self.home).read(self.alice.address, err.id), message)
        # The same signed message under new ciphertext is still a replay.
        signature, raw = unbox(self.bob._identity, packet)
        again = "mp1." + mp._b64u_encode(mp._hpke_seal(self.bob._identity._box_public, INFO, b"", signature + raw))
        self.assertNotEqual(again, packet)
        self.assertEqual(self.bob._identity.verify(self.alice.address, again), message)
        code, err = outcome(self.bob.open, self.alice.address, again.encode("ascii"))
        self.assertEqual((code, err.id), ("replay", message["id"]))
        # A new seal of the same body is a new message.
        other = self.bob.open(self.alice.address, self.alice.seal(self.bob.address, body))
        self.assertNotEqual(other["id"], message["id"])
        self.assertEqual(self.bob.read(self.alice.address, other["id"]), other)
        # Reservations are per sender.
        carol = mp.Identity.generate()
        self.assertEqual(outcome(self.bob.read, carol.address, message["id"])[0], "not_found")
        self.assertEqual(outcome(self.bob.read, self.alice.address, ID)[0], "not_found")
        for bad in ("zz", ID.upper(), ID + "0", "../" + ID[3:], "", None):
            self.assertEqual(outcome(self.bob.read, self.alice.address, bad)[0], "invalid_id", bad)
        self.assertEqual(outcome(self.bob.read, "nobody", message["id"])[0], "invalid_address")
        self.assertEqual(outcome(self.bob.open, "nobody", packet)[0], "invalid_address")
        self.assertEqual(outcome(self.bob.open, carol.address, packet)[0], "invalid_packet")
        self.assertEqual(outcome(self.bob.open, self.alice.address, packet[:-4])[0], "invalid_packet")
        self.assertEqual(len(os.listdir(self.home)), 2)  # nothing stored for rejected packets
        # A stored file that no longer matches its name does not read back.
        peer = Path(self.bob._peer_dir(self.alice.address))
        os.link(peer / other["id"], peer / ("f" * 32))
        self.assertEqual(outcome(self.bob.read, self.alice.address, "f" * 32)[0], "invalid_packet")
        os.chmod(peer / other["id"], 0o644)
        self.assertEqual(outcome(self.bob.read, self.alice.address, other["id"])[0], "permissions")

    def test_prune_after_misplaced_restore(self):
        sent = 1700000000
        sender = self.alice.address
        short = self.alice.seal(self.bob.address, {"text": "short"}, ttl=60, now=sent)
        live = self.alice.seal(self.bob.address, {"text": "live"}, ttl=mp.MAX_TTL, now=sent)
        message = self.bob.open(sender, live, now=sent)
        # Restoring another valid packet to this ID must not shorten its reservation.
        path = Path(self.bob._peer_dir(sender)) / message["id"]
        path.write_bytes(short.encode("ascii"))
        os.utime(path, (sent, sent))
        for now in (sent - 180, sent, sent + 180):
            self.assertEqual(outcome(self.bob.read, sender, message["id"], now=now)[0], "invalid_packet")
        self.assertEqual(outcome(self.bob.prune, sender, now=sent + 180)[0], "invalid_packet")
        self.assertEqual(outcome(self.bob.open, sender, live, now=sent + 180)[0], "replay")
        self.assertEqual(self.bob.prune(sender, now=sent + mp.MAX_TTL + 240), 1)

    def test_expiry_and_prune(self):
        sent = 1700000000
        short = self.alice.seal(self.bob.address, {"text": "short"}, ttl=60, now=sent)
        long = self.alice.seal(self.bob.address, {"text": "long"}, ttl=6000, now=sent)
        first = self.bob.open(self.alice.address, short, now=sent)
        second = self.bob.open(self.alice.address, long, now=sent)
        self.assertEqual(outcome(self.bob.open, self.alice.address, short, now=sent + 59)[0], "replay")
        # Verification comes first, so an expired repeat is reported as expired.
        self.assertEqual(outcome(self.bob.open, self.alice.address, short, now=sent + 60)[0], "expired")
        self.assertEqual(outcome(self.bob.read, self.alice.address, first["id"], now=sent + 60)[0], "expired")
        self.assertEqual(self.bob.read(self.alice.address, first["id"], now=sent + 59), first)
        peer = Path(self.bob._peer_dir(self.alice.address))
        (peer / ".pending-leftover").write_bytes(b"x")
        (peer / "notes.txt").write_bytes(b"x")
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + 59), 0)
        # A record outlives its message by two minutes. An open that read the
        # clock just before the expiry still meets it, whenever a prune runs.
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + 60), 0)
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + 60 + 119), 0)
        self.assertEqual(outcome(self.bob.open, self.alice.address, short, now=sent + 59)[0], "replay")
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + 60 + 120), 1)
        self.assertEqual(sorted(os.listdir(peer)), sorted([".pending-leftover", "notes.txt", second["id"]]))
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + 60 + 120), 0)
        self.assertEqual(self.bob.read(self.alice.address, second["id"], now=sent + 60), second)
        self.assertEqual(self.bob.prune(mp.Identity.generate().address), 0)
        self.assertEqual(outcome(self.bob.prune, "nobody")[0], "invalid_address")
        # A damaged file is reported and kept. Expired ones are still removed.
        (peer / ("e" * 32)).write_bytes(b"mp1.garbage")
        os.chmod(peer / ("e" * 32), 0o600)
        self.assertEqual(outcome(self.bob.prune, self.alice.address, now=sent + 6000 + 120)[0], "invalid_packet")
        self.assertEqual(sorted(name for name in os.listdir(peer) if mp.valid_id(name)), ["e" * 32])
        self.assertEqual(outcome(self.bob.open, self.alice.address, long, now=sent + 6000)[0], "expired")
        # A file that does not verify cannot say when it expires. Its age can:
        # the longest lifetime, the allowed clock difference and the two minutes.
        os.utime(peer / ("e" * 32), (sent, sent))
        bound = mp.MAX_TTL + 120 + 120
        self.assertEqual(outcome(self.bob.prune, self.alice.address, now=sent + bound - 1)[0], "invalid_packet")
        # The bound is exact, as in the executable: a file written 50
        # nanoseconds into the second is not stale at the second itself.
        os.utime(peer / ("e" * 32), ns=(sent * 10 ** 9 + 50, sent * 10 ** 9 + 50))
        if os.lstat(peer / ("e" * 32)).st_mtime_ns == sent * 10 ** 9 + 50:  # the file system keeps such times
            self.assertEqual(outcome(self.bob.prune, self.alice.address, now=sent + bound)[0], "invalid_packet")
        os.utime(peer / ("e" * 32), (sent, sent))
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + bound), 1)
        self.assertEqual([name for name in os.listdir(peer) if mp.valid_id(name)], [])
        # Age alone never removes mail that verifies and is still alive.
        late = self.bob.open(self.alice.address, self.alice.seal(self.bob.address, {"text": "late"}, ttl=mp.MAX_TTL, now=sent),
                             now=sent)
        os.utime(peer / late["id"], (sent - 10 * bound, sent - 10 * bound))
        self.assertEqual(self.bob.prune(self.alice.address, now=sent + mp.MAX_TTL - 1), 0)
        self.assertEqual(self.bob.read(self.alice.address, late["id"], now=sent + mp.MAX_TTL - 1), late)
        # Only a packet that fails to verify is judged by its age. Mail ahead
        # of the clock stays, and so does a file the inbox refuses to examine.
        self.assertEqual(outcome(self.bob.prune, self.alice.address, now=sent - 3600)[0], "future")
        self.assertEqual(self.bob.read(self.alice.address, late["id"], now=sent), late)
        (peer / ("d" * 32)).write_bytes(b"mp1.garbage")
        os.chmod(peer / ("d" * 32), 0o640)
        os.utime(peer / ("d" * 32), (sent - 10 * bound, sent - 10 * bound))
        self.assertEqual(outcome(self.bob.prune, self.alice.address, now=sent)[0], "permissions")
        self.assertEqual(sorted(name for name in os.listdir(peer) if mp.valid_id(name)), sorted(["d" * 32, late["id"]]))
        if os.name != "nt" and os.geteuid():  # nor a file that cannot be read. The superuser reads anything.
            os.chmod(peer / ("d" * 32), 0)
            self.assertNotIn(outcome(self.bob.prune, self.alice.address, now=sent)[0], ("ok", "invalid_packet", "expired"))
            self.assertIn("d" * 32, os.listdir(peer))

    def test_concurrent_opens_have_one_winner(self):
        packet = self.alice.seal(self.bob.address, {"text": "race"})
        start = threading.Barrier(8)

        def attempt(_):
            start.wait()
            return outcome(mp.Inbox(self.home).open, self.alice.address, packet)[0]

        with ThreadPoolExecutor(8) as pool:
            results = sorted(pool.map(attempt, range(8)))
        self.assertEqual(results, ["ok"] + ["replay"] * 7)
        peer = Path(self.bob._peer_dir(self.alice.address))
        self.assertEqual(len(os.listdir(peer)), 1)  # no pending files left behind

    def test_seal_from_an_inbox(self):
        carol = mp.Inbox(self.root / "carol", create=True)
        packet = carol.seal(self.bob.address, {"text": "hi"}, ttl=30)
        message = self.bob.open(carol.address, packet)
        self.assertEqual((message["from"], message["expires"] - message["created"]), (carol.address, 30))
        self.assertEqual(outcome(carol.seal, self.bob.address, {})[0], "invalid_body")
        packet, message_id = carol.seal_id(self.bob.address, {"text": "hi"})
        self.assertEqual(self.bob.open(carol.address, packet)["id"], message_id)


class CommandLine(TempCase):
    def run_module(self, home, *args, stdin=b"", env=None):
        environment = {**os.environ, "MOTEPOST_HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1"}
        environment.update(env or {})
        done = subprocess.run([sys.executable, "-B", str(MODULE), *args], input=stdin, env=environment,
                              capture_output=True, timeout=120)
        self.assertEqual(done.stdout.count(b"\n") + done.stderr.count(b"\n"), 1, (done.stdout, done.stderr))
        if done.returncode == 0:
            self.assertEqual(done.stderr, b"")
            return 0, done.stdout.decode("utf-8")[:-1]
        self.assertEqual((done.returncode, done.stdout), (1, b""))
        fault = json.loads(done.stderr)
        self.assertEqual(list(fault), ["error"])
        self.assertTrue(set(fault["error"]) <= {"code", "message", "id"})
        return 1, fault["error"]

    def test_exchange(self):
        alice, bob = self.root / "alice home", self.root / "bob home"
        # address reports an identity and never makes one.
        status, fault = self.run_module(alice, "address")
        self.assertEqual((status, fault["code"], alice.exists()), (1, "not_initialized", False))
        status, out = self.run_module(alice, "init")
        self.assertEqual(status, 0)
        alice_address = json.loads(out)["address"]
        self.assertEqual(out, '{"address":"%s"}' % alice_address)
        self.assertEqual(self.run_module(alice, "init")[1], out)
        self.assertEqual(self.run_module(alice, "address"), (0, out))
        self.assertEqual(self.run_module(alice, "address", "--from", alice_address)[1]["code"], "usage")
        if os.name != "nt":
            self.assertEqual((mode(alice), mode(alice / "identity.key")), (0o700, 0o600))
        bob_address = json.loads(self.run_module(bob, "init")[1])["address"]
        body = '{"text":"caf\u00e9 \u2028","data":{"n":1.5}}'
        status, packet = self.run_module(alice, "seal", "--to", bob_address, "--ttl", "90", stdin=body.encode("utf-8"))
        self.assertEqual((status, packet[:4]), (0, "mp1."))
        status, out = self.run_module(bob, "open", "--from", alice_address, stdin=packet.encode() + b"\n")
        message = json.loads(out)
        self.assertEqual((status, message["body"], message["expires"] - message["created"]), (0, json.loads(body), 90))
        self.assertEqual(out, json.dumps(message, ensure_ascii=False, separators=(",", ":")))
        status, fault = self.run_module(bob, "open", "--from", alice_address, stdin=packet.encode())
        self.assertEqual((status, fault["code"], fault["id"]), (1, "replay", message["id"]))
        status, again = self.run_module(bob, "read", "--from", alice_address, "--id", message["id"])
        self.assertEqual((status, again), (0, out))
        # With --format json the sender also gets the signed ID, which a reply names.
        self.assertEqual(self.run_module(alice, "seal", "--to", bob_address, "--format", "packet", stdin=b'{"text":"x"}')[1][:4],
                         "mp1.")
        status, out = self.run_module(alice, "seal", "--to", bob_address, "--format", "json", stdin=b'{"text":"question"}')
        sealed = json.loads(out)
        self.assertEqual((status, list(sealed)), (0, ["message_id", "packet"]))
        self.assertEqual(out, '{"message_id":"%s","packet":"%s"}' % (sealed["message_id"], sealed["packet"]))
        question = json.loads(self.run_module(bob, "open", "--from", alice_address, stdin=sealed["packet"].encode())[1])
        self.assertEqual(question["id"], sealed["message_id"])
        answer = ('{"text":"answer","reply_to":"%s"}' % sealed["message_id"]).encode()
        reply = self.run_module(bob, "seal", "--to", alice_address, stdin=answer)[1]
        opened = json.loads(self.run_module(alice, "open", "--from", bob_address, stdin=reply.encode())[1])
        self.assertEqual(opened["body"]["reply_to"], sealed["message_id"])
        # The line terminator of either convention is accepted, and nothing else.
        for ending, expected in ((b"\r\n", "ok"), (b"", "ok"), (b"\n\n", "invalid_packet"), (b" \n", "invalid_packet")):
            fresh = self.run_module(alice, "seal", "--to", bob_address, stdin=b'{"text":"x"}')[1]
            status, result = self.run_module(bob, "open", "--from", alice_address, stdin=fresh.encode() + ending)
            self.assertEqual("ok" if status == 0 else result["code"], expected, ending)

    def test_failures(self):
        home = self.root / "home"
        address = json.loads(self.run_module(home, "init")[1])["address"]
        packet = self.run_module(home, "seal", "--to", address, stdin=b'{"text":"x"}')[1]
        for expected, args, stdin in (
            ("usage", ["seal"], b""), ("usage", ["bogus"], b""), ("usage", ["seal", "--to"], b""),
            ("usage", ["seal", "--to", address, "--to", address], b""), ("usage", ["seal", "--to", ""], b""),
            ("usage", ["init", "--to", address], b""), ("usage", ["open", "--from", address, "extra"], b""),
            ("usage", ["read", "--from", address], b""), ("usage", ["seal", "to", address], b""),
            ("invalid_address", ["seal", "--to", "nobody"], b'{"text":"x"}'),
            ("invalid_ttl", ["seal", "--to", address, "--ttl", "0"], b'{"text":"x"}'),
            ("invalid_ttl", ["seal", "--to", address, "--ttl", "604801"], b'{"text":"x"}'),
            ("invalid_ttl", ["seal", "--to", address, "--ttl", "1e2"], b'{"text":"x"}'),
            ("invalid_ttl", ["seal", "--to", address, "--ttl", " 5"], b'{"text":"x"}'),
            ("usage", ["seal", "--to", address, "--format", "xml"], b'{"text":"x"}'),
            ("usage", ["open", "--from", address, "--format", "json"], b""),
            ("invalid_body", ["seal", "--to", address], b"{}"), ("invalid_body", ["seal", "--to", address], b""),
            ("too_large", ["seal", "--to", address], b'{"text":"x"}' + b" " * mp.MAX_BODY),
            ("invalid_address", ["open", "--from", "nobody"], packet.encode()),
            ("invalid_packet", ["open", "--from", address], b"mp1.AAAA"),
            ("invalid_packet", ["open", "--from", address], b""),
            ("too_large", ["open", "--from", address], b"mp1." + b"A" * mp.MAX_PACKET),
            ("invalid_id", ["read", "--from", address, "--id", "zz"], b""),
            ("invalid_address", ["read", "--from", "nobody", "--id", ID], b""),
            ("not_found", ["read", "--from", address, "--id", ID], b""),
        ):
            with self.subTest(args=args[:4]):
                status, fault = self.run_module(home, *args, stdin=stdin)
                self.assertEqual((status, fault["code"]), (1, expected))
                self.assertNotIn("id", fault)
        self.assertEqual(self.run_module(self.root / "absent", "seal", "--to", address, stdin=b"{}")[1]["code"],
                         "not_initialized")
        # A bad argument is reported before the home is looked at, as the executable does.
        self.assertEqual(self.run_module(self.root / "absent", "seal", "--to", address, "--format", "xml",
                                         stdin=b'{"text":"x"}')[1]["code"], "usage")
        self.assertFalse((self.root / "absent").exists())
        if os.name != "nt":  # Windows has no permission bits to refuse
            os.chmod(home / "identity.key", 0o644)
            self.assertEqual(self.run_module(home, "init")[1]["code"], "permissions")
            self.assertEqual(self.run_module(home, "seal", "--to", address, "--ttl", "5", stdin=b'{"text":"x"}')[1]["code"],
                             "permissions")
        status, out = self.run_module(home)
        described = json.loads(out)
        self.assertEqual((status, sorted(described["commands"])), (0, ["address", "init", "open", "read", "seal"]))
        self.assertIn(described["crypto"], ("pure", "cryptography"))
        env = {"MOTEPOST_BACKEND": "auto", "MOTEPOST_PURE": "1"}
        self.assertEqual(json.loads(self.run_module(home, "help", env=env)[1])["crypto"], "pure")

    def test_default_home(self):
        base = self.root / "user"
        base.mkdir()
        environment = {"HOME": str(base), "USERPROFILE": str(base), "MOTEPOST_HOME": ""}
        status, out = self.run_module("", "init", env=environment)
        self.assertEqual(status, 0)
        self.assertTrue((base / ".motepost" / "identity.key").is_file())
        self.assertEqual(mp.Inbox(base / ".motepost").address, json.loads(out)["address"])


# --------------------------------------------------------------------------
# Relay client against a scripted loopback server
# --------------------------------------------------------------------------

READ_TOKEN = "mpr1." + "a1" * 32
WRITE_TOKEN = "mpw1." + "b2" * 32
VIEW_TOKEN = "mpv1." + "c3" * 32
RELAY_ID = "r_" + ID


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        seen = {
            "method": self.command, "path": self.path, "body": self.rfile.read(length),
            "authorization": self.headers.get_all("Authorization"), "type": self.headers.get("Content-Type"),
            "headers": {name.lower(): value for name, value in self.headers.items()},
        }
        self.server.seen.append(seen)
        status, headers, payload = self.server.script(seen)
        try:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            if callable(payload):
                self.close_connection = True
                return payload(self)  # the test writes the rest of the reply itself
            if status != 204:
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            pass

    do_GET = do_POST = do_DELETE = do_PUT = _serve


class RelayClient(TempCase):
    def setUp(self):
        super().setUp()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.server.seen = []
        self.server.script = lambda seen: (500, {}, b"")
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.packet = mp.Identity.generate().seal(mp.Identity.generate().address, {"text": "x"})

    def reply(self, status, payload=b"", **headers):
        self.server.script = lambda seen: (status, headers, payload)
        del self.server.seen[:]

    def test_requests_follow_the_http_contract(self):
        self.reply(201, json.dumps({"id": RELAY_ID}).encode())
        self.assertEqual(mp.Relay(self.url, WRITE_TOKEN).post(self.packet), RELAY_ID)
        (seen,) = self.server.seen
        self.assertEqual((seen["method"], seen["path"], seen["body"]), ("POST", "/v1/packets", self.packet.encode()))
        self.assertEqual(seen["authorization"], ["Bearer " + WRITE_TOKEN])
        self.assertEqual(seen["type"], "application/octet-stream")
        self.assertNotIn(WRITE_TOKEN, seen["path"])
        self.assertNotIn("cookie", seen["headers"])
        self.assertEqual(seen["headers"]["user-agent"], "motepost-portable")
        self.assertEqual(seen["headers"]["host"], "127.0.0.1:%d" % self.server.server_address[1])

        ids = ["r_%032x" % n for n in range(256)]
        self.reply(200, json.dumps({"ids": ids}).encode())
        self.assertEqual(mp.Relay(self.url + "/", READ_TOKEN + "\n").list(), ids)
        (seen,) = self.server.seen
        self.assertEqual((seen["method"], seen["path"], seen["body"], seen["type"]), ("GET", "/v1/packets", b"", None))
        self.assertEqual(seen["authorization"], ["Bearer " + READ_TOKEN])
        self.reply(200, b' {"ids" : [ ] } ')
        self.assertEqual(mp.Relay(self.url, VIEW_TOKEN).list(), [])

        self.reply(200, self.packet.encode())
        self.assertEqual(mp.Relay(self.url, VIEW_TOKEN).fetch(RELAY_ID), self.packet)
        self.assertEqual((self.server.seen[0]["method"], self.server.seen[0]["path"]), ("GET", "/v1/packets/" + RELAY_ID))
        self.reply(200, b"mp2." + self.packet.encode()[4:])
        self.assertEqual(mp.Relay(self.url, READ_TOKEN).fetch(RELAY_ID)[:4], "mp2.")  # the relay carries both profiles

        self.reply(204)
        self.assertIsNone(mp.Relay(self.url, READ_TOKEN).ack(RELAY_ID))
        (seen,) = self.server.seen
        self.assertEqual((seen["method"], seen["path"], seen["body"]), ("DELETE", "/v1/packets/" + RELAY_ID, b""))

    def test_statuses_map_to_codes(self):
        reader, writer = mp.Relay(self.url, READ_TOKEN), mp.Relay(self.url, WRITE_TOKEN)
        for status, expected in ((401, "unauthorized"), (403, "unauthorized"), (404, "not_found"), (429, "full"),
                                 (400, "invalid_packet"), (405, "unavailable"), (413, "invalid_packet"), (500, "unavailable"),
                                 (503, "unavailable"), (201, "unavailable"), (204, "unavailable"), (206, "unavailable")):
            with self.subTest(status=status):
                self.reply(status, json.dumps({"ids": [], "error": "token " + READ_TOKEN}).encode())
                code, err = outcome(reader.list)
                self.assertEqual(code, expected)
                self.assertNotIn(READ_TOKEN, str(err))
                self.assertNotIn("error", str(err))
        self.reply(200, json.dumps({"id": RELAY_ID}).encode())
        self.assertEqual(outcome(writer.post, self.packet)[0], "unavailable")  # POST must answer 201
        self.reply(200)
        self.assertEqual(outcome(reader.ack, RELAY_ID)[0], "unavailable")  # DELETE must answer 204

    def test_redirects_are_never_followed(self):
        target = "%s/v1/packets?moved=1" % self.url
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                self.reply(status, b"", Location=target)
                self.assertEqual(outcome(mp.Relay(self.url, READ_TOKEN).list)[0], "unavailable")
                self.assertEqual(len(self.server.seen), 1)
                self.reply(status, b"", Location=target)
                self.assertEqual(outcome(mp.Relay(self.url, WRITE_TOKEN).post, self.packet)[0], "unavailable")
                self.assertEqual([seen["path"] for seen in self.server.seen], ["/v1/packets"])

    def test_malformed_responses(self):
        reader, writer = mp.Relay(self.url, READ_TOKEN), mp.Relay(self.url, WRITE_TOKEN)
        good = '"%s"' % RELAY_ID
        for payload in (b"", b"null", b"[]", b"{}", b'{"id":null}', b'{"id":5}', b'{"id":"' + ID.encode() + b'"}',
                        ('{"id":%s,"extra":1}' % good).encode(), ('{"id":%s,"id":%s}' % (good, good)).encode(),
                        ('{"ID":%s}' % good).encode(), ('{"id":%s}x' % good).encode(), ('{"id":"%s"}' % RELAY_ID.upper()).encode(),
                        b'{"id":"r_\xff"}', ('{"id":%s}' % good).encode() + b" " * 100, b"\xef\xbb\xbf" + ('{"id":%s}' % good).encode()):
            with self.subTest(post=payload[:40]):
                self.reply(201, payload)
                self.assertEqual(outcome(writer.post, self.packet)[0], "invalid_response")
        many = ",".join('"r_%032x"' % n for n in range(257))
        for payload in (b"", b"{}", b'{"ids":null}', b'{"ids":{}}', b'{"ids":"x"}', b'{"ids":[5]}', b'{"ids":[null]}',
                        ('{"ids":[%s,%s]}' % (good, good)).encode(), ('{"ids":["%s"]}' % ID).encode(),
                        ('{"ids":[%s],"next":1}' % good).encode(), ('{"ids":[%s]}' % many).encode(),
                        ('{"ids":[%s]' % good).encode(), b'{"ids":[]}' + b" " * 16384):
            with self.subTest(list=payload[:40]):
                self.reply(200, payload)
                self.assertEqual(outcome(reader.list)[0], "invalid_response")
        for payload in (b"", b"mp1.", b"mp3.AAAA", self.packet.encode() + b"\n", self.packet.encode()[:-1] + b"=",
                        b" " + self.packet.encode(), b"mp1." + b"A" * mp.MAX_PACKET, b'{"error":"x"}'):
            with self.subTest(fetch=payload[:40]):
                self.reply(200, payload)
                self.assertEqual(outcome(reader.fetch, RELAY_ID)[0], "invalid_response")

    def test_capabilities_are_checked_before_any_request(self):
        self.reply(200, b'{"ids":[]}')
        for token, call, args in (
            (WRITE_TOKEN, "list", ()), (WRITE_TOKEN, "fetch", (RELAY_ID,)), (WRITE_TOKEN, "ack", (RELAY_ID,)),
            (READ_TOKEN, "post", (self.packet,)), (VIEW_TOKEN, "post", (self.packet,)), (VIEW_TOKEN, "ack", (RELAY_ID,)),
        ):
            self.assertEqual(outcome(getattr(mp.Relay(self.url, token), call), *args)[0], "unauthorized", call)
        for bad in (ID, "r_" + ID.upper(), RELAY_ID + "/", "../" + RELAY_ID, "", None, RELAY_ID + "?x"):
            self.assertEqual(outcome(mp.Relay(self.url, READ_TOKEN).fetch, bad)[0], "invalid_id")
            self.assertEqual(outcome(mp.Relay(self.url, READ_TOKEN).ack, bad)[0], "invalid_id")
        for bad in ("", "mp1.", "mp1.A", self.packet + "\n", self.packet + "=", "mp3." + self.packet[4:], None,
                    "mp1." + "A" * mp.MAX_PACKET, self.packet.replace("mp1.", "MP1.")):
            self.assertEqual(outcome(mp.Relay(self.url, WRITE_TOKEN).post, bad)[0], "invalid_packet")
        self.assertEqual(self.server.seen, [])

    def test_origin_and_token_rules(self):
        for origin, kept in (
            ("https://relay.example", "https://relay.example"), ("https://relay.example/", "https://relay.example"),
            ("https://relay.example:8443", "https://relay.example:8443"), ("HTTPS://Relay.Example", "https://Relay.Example"),
            ("http://127.0.0.1:8787", "http://127.0.0.1:8787"), ("http://127.5.6.7/", "http://127.5.6.7"),
            ("http://[::1]:8787", "http://[::1]:8787"), ("http://[::ffff:127.0.0.1]:80", "http://[::ffff:127.0.0.1]:80"),
            ("https://[2001:db8::1]", "https://[2001:db8::1]"), ("https://192.0.2.1:65535", "https://192.0.2.1:65535"),
        ):
            self.assertEqual(repr(mp.Relay(origin, READ_TOKEN)), "Relay(%s)" % kept)
        for origin in ("http://relay.example", "http://localhost:8787", "http://192.0.2.1", "http://[::2]:80",
                       "http://0x7f.0.0.1", "http://127.1", "http://2130706433", "https://relay.example/path",
                       "https://relay.example/v1/packets", "https://relay.example?x=1", "https://relay.example#f",
                       "https://user@relay.example", "https://user:pw@relay.example", "https://relay.example:",
                       "https://relay.example:0", "https://relay.example:65536", "https://relay.example:99999",
                       "https://relay.example:80a", "ftp://relay.example", "file:///etc/passwd", "relay.example",
                       "//relay.example", "https://", "https:///", "", "https://relay.example/%2e",
                       "https:// relay.example", "https://relay.example\n", "https://relay.example\r\n/x",
                       " https://relay.example", "http://127.0.0.1:8787/x", "https://[::1", "https://[zz]",
                       "https://[127.0.0.1]", "https://rel\u00e4y.example", "https://relay.example\\x", None, 5,
                       b"https://relay.example"):
            with self.subTest(origin=origin):
                self.assertEqual(outcome(mp.Relay, origin, READ_TOKEN)[0], "relay_config")
        for token in ("", "mpr1." + "a" * 63, "mpr1." + "a" * 65, "mpr1." + "A" * 64, "mpr1." + "g" * 64,
                      "mpx1." + "a" * 64, "mpr2." + "a" * 64, "Bearer " + READ_TOKEN, READ_TOKEN + "\r\n",
                      READ_TOKEN + "\n\n", " " + READ_TOKEN, READ_TOKEN.encode(), None):
            with self.subTest(token=str(token)[:12]):
                code, err = outcome(mp.Relay, "https://relay.example", token)
                self.assertEqual(code, "relay_config")
                self.assertNotIn("a" * 16, str(err))
        self.assertNotIn(READ_TOKEN[5:], repr(mp.Relay("https://relay.example", READ_TOKEN)))

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_token_files(self):
        path = self.root / "read.token"
        path.write_text(READ_TOKEN + "\n")
        os.chmod(path, 0o600)
        self.reply(200, b'{"ids":[]}')
        self.assertEqual(mp.Relay.from_token_file(self.url, path).list(), [])
        self.assertEqual(self.server.seen[0]["authorization"], ["Bearer " + READ_TOKEN])
        os.chmod(path, 0o644)
        self.assertEqual(outcome(mp.Relay.from_token_file, self.url, path)[0], "relay_config")
        os.chmod(path, 0o600)
        link = self.root / "link.token"
        os.symlink(path, link)
        self.assertEqual(outcome(mp.Relay.from_token_file, self.url, link)[0], "relay_config")
        self.assertEqual(outcome(mp.Relay.from_token_file, self.url, self.root / "absent")[0], "relay_config")
        path.write_text(READ_TOKEN + "\n" + " " * 100)
        self.assertEqual(outcome(mp.Relay.from_token_file, self.url, path)[0], "relay_config")
        path.write_text("not a token\n")
        self.assertEqual(outcome(mp.Relay.from_token_file, self.url, path)[0], "relay_config")

    def test_loopback_ignores_proxy_settings(self):
        saved = {name: os.environ.get(name) for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")}

        def restore():
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

        self.addCleanup(restore)
        for name in saved:
            os.environ.pop(name, None)
        os.environ["HTTP_PROXY"] = os.environ["http_proxy"] = os.environ["ALL_PROXY"] = "http://127.0.0.1:9"
        self.reply(200, b'{"ids":[]}')
        self.assertEqual(mp.Relay(self.url, READ_TOKEN).list(), [])
        self.assertEqual(self.server.seen[0]["path"], "/v1/packets")

    def test_a_reply_that_stops_part_way_is_unavailable(self):
        # The relay answered and then the transport failed. That is an outage
        # to retry, not a relay that answers wrongly.
        release = threading.Event()
        self.addCleanup(release.set)
        whole = self.packet.encode("ascii")

        def cut(handler):
            handler.send_header("Content-Length", str(len(whole)))
            handler.end_headers()
            handler.wfile.write(whole[:-7])
            handler.wfile.flush()

        def stalled(handler):
            cut(handler)
            release.wait(20)

        def trickle(handler):
            # One byte at a time, each well inside the socket timeout.
            handler.send_header("Content-Length", str(len(whole)))
            handler.end_headers()
            for i in range(len(whole) - 1):
                if release.wait(0.05):
                    break
                handler.wfile.write(whole[i:i + 1])
                handler.wfile.flush()

        def chunked(handler):
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"%x\r\n%s\r\n" % (len(whole) - 7, whole[:-7]))
            handler.wfile.flush()

        reader = mp.Relay(self.url, READ_TOKEN, timeout=0.6)
        for name, script in (("cut", cut), ("stalled", stalled), ("trickle", trickle), ("chunked", chunked)):
            with self.subTest(reply=name):
                self.reply(200, script)
                started = time.monotonic()
                self.assertEqual(outcome(reader.fetch, RELAY_ID)[0], "unavailable")
                self.assertLess(time.monotonic() - started, 3, "the call outlasted twice its timeout by far")
        # The same reply in full is still the packet, however it is framed.
        def framed(handler):
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(whole), whole))

        self.reply(200, framed)
        self.assertEqual(reader.fetch(RELAY_ID), self.packet)
        # One that is too long is the relay's fault.
        self.reply(200, whole + b"A" * mp.MAX_PACKET)
        self.assertEqual(outcome(reader.fetch, RELAY_ID)[0], "invalid_response")

    def test_a_reply_must_state_its_length(self):
        # A reply that ends where the connection closes could have been cut
        # anywhere. It is refused even when it is whole.
        whole = self.packet.encode("ascii")
        reader = mp.Relay(self.url, READ_TOKEN)
        for name, sent in (("whole", whole), ("cut", whole[:-8]), ("empty", b"")):
            with self.subTest(reply=name):
                def unframed(handler, sent=sent):
                    handler.end_headers()
                    handler.wfile.write(sent)

                self.reply(200, unframed)
                self.assertEqual(outcome(reader.fetch, RELAY_ID)[0], "invalid_response")
        self.reply(200, lambda handler: (handler.end_headers(), handler.wfile.write(b'{"ids":[]}')))
        self.assertEqual(outcome(reader.list)[0], "invalid_response")
        # A reply with no body states that by its status.
        self.reply(204)
        reader.ack(RELAY_ID)

    def raw_relay(self, script, buffer=None):
        """Serve script(connection) to each request, after its headers arrive. Returns the origin."""
        listener = socket.socket()
        if buffer:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)  # its connections inherit this
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        self.addCleanup(listener.close)

        def handle(connection):
            with connection:
                seen = b""
                while b"\r\n\r\n" not in seen:
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    seen += chunk
                try:
                    script(connection)
                except OSError:
                    pass  # the client gave up, as it should

        def serve():
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=handle, args=(connection,), daemon=True).start()

        threading.Thread(target=serve, daemon=True).start()
        return "http://127.0.0.1:%d" % listener.getsockname()[1]

    def test_a_reply_cut_inside_its_headers_is_unavailable(self):
        # http.client takes the end of the input for the end of the headers.
        # Without a check, the first two would be invalid_response and the
        # cut 204s a successful ack.
        whole = self.packet.encode("ascii")
        for name, call, sent in (
            ("a header", "fetch", b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Le"),
            ("after a header", "fetch", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n" % len(whole)),
            ("a 204", "ack", b"HTTP/1.1 204 No Content\r\nDate: Sat, 19 Dec 2026 12:00:00 GMT\r\nServer: rel"),
            ("the status line", "ack", b"HTTP/1.1 204 No Cont"),
            ("after the status line", "ack", b"HTTP/1.1 204 No Content\r\n"),
            ("an interim reply", "ack", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nServer: rel"),
        ):
            with self.subTest(cut=name):
                reader = mp.Relay(self.raw_relay(lambda connection, sent=sent: connection.sendall(sent)), READ_TOKEN, timeout=5)
                self.assertEqual(outcome(getattr(reader, call), RELAY_ID)[0], "unavailable")
        # Whole header blocks, with either line ending, are still read.
        for name, call, sent, want in (
            ("fetch", "fetch", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(whole), whole), self.packet),
            ("bare newlines", "fetch", b"HTTP/1.1 200 OK\nContent-Length: %d\n\n%s" % (len(whole), whole), self.packet),
            ("ack", "ack", b"HTTP/1.1 204 No Content\r\n\r\n", None),
            ("ack after an interim reply", "ack", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", None),
        ):
            with self.subTest(whole=name):
                reader = mp.Relay(self.raw_relay(lambda connection, sent=sent: connection.sendall(sent)), READ_TOKEN, timeout=5)
                self.assertEqual(getattr(reader, call)(RELAY_ID), want)

    def test_the_deadline_holds_however_the_reply_trickles(self):
        # http.client restarts its timeout at every read, and it reads chunk
        # sizes, trailers and headers line by line inside one call. Only
        # shutting the connection at the deadline ends these.
        whole = self.packet.encode("ascii")
        stop = threading.Event()
        self.addCleanup(stop.set)

        def trickle(connection, data, pause=0.1):
            for i in range(len(data)):
                if stop.wait(pause):
                    return
                connection.sendall(data[i:i + 1])

        def chunk_size(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            trickle(connection, b"0" * 400)

        def trailers(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n" % (len(whole), whole))
            trickle(connection, b"X-Trailer: " + b"a" * 400)

        def headers(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\n")
            trickle(connection, b"X-Header: " + b"a" * 400)

        def continues(connection):
            while not stop.is_set():
                connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

        def endless_trailers(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n" % (len(whole), whole))
            while not stop.is_set():
                connection.sendall(b"X-Trailer: a\r\n")

        for script in (chunk_size, trailers, headers, continues, endless_trailers):
            with self.subTest(reply=script.__name__):
                reader = mp.Relay(self.raw_relay(script), READ_TOKEN, timeout=0.5)
                started = time.monotonic()
                self.assertEqual(outcome(reader.fetch, RELAY_ID)[0], "unavailable")
                self.assertLess(time.monotonic() - started, 2.5, "the call outlasted its deadline")
        # A whole reply through the same server is still the packet.
        def framed(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(whole), whole))

        self.assertEqual(mp.Relay(self.raw_relay(framed), READ_TOKEN, timeout=5).fetch(RELAY_ID), self.packet)

    def test_an_address_that_does_not_answer_leaves_time_for_the_next(self):
        whole = self.packet.encode("ascii")
        origin = self.raw_relay(lambda connection: connection.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(whole), whole)))
        port = int(origin.rsplit(":", 1)[1])
        silent, tried = ("192.0.2.1", port), []

        class Socket(socket.socket):
            def connect(self, target):
                tried.append((target[0], self.gettimeout()))
                if target == silent:  # never sent: the address stays silent for as long as it is given
                    time.sleep(self.gettimeout())
                    raise socket.timeout("timed out")
                return super().connect(target)

        found = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", target) for target in (silent, ("127.0.0.1", port))]
        with mock.patch.object(socket, "socket", Socket), mock.patch.object(socket, "getaddrinfo", return_value=found):
            started = time.monotonic()
            self.assertEqual(mp.Relay(origin, READ_TOKEN, timeout=2).fetch(RELAY_ID), self.packet)
            taken = time.monotonic() - started
            self.assertEqual([address for address, _ in tried], ["192.0.2.1", "127.0.0.1"])
            self.assertTrue(0.9 < tried[0][1] <= 1.0 and 0.9 <= taken < 2, (tried, taken))
            # With no address that answers, the call still ends on time.
            found[1] = found[0]
            started = time.monotonic()
            self.assertEqual(outcome(mp.Relay(origin, READ_TOKEN, timeout=1).fetch, RELAY_ID)[0], "unavailable")
            self.assertLess(time.monotonic() - started, 1.5)

    def test_time_spent_on_one_step_is_taken_from_the_next(self):
        # A proxy that answers late, or a connection that opens late, leaves
        # only the rest of the time to the handshake or the upload after it.
        release = threading.Event()
        self.addCleanup(release.set)

        def late(connection):
            if not release.wait(0.8):
                connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                release.wait(10)

        class Slow(socket.socket):
            def connect(self, target):
                self.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
                time.sleep(0.6)
                return super().connect(target)

        def timed(call, *args):
            started = time.monotonic()
            self.assertEqual(outcome(call, *args)[0], "unavailable")
            return time.monotonic() - started

        with mock.patch.dict(os.environ):
            for name in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "REQUEST_METHOD"):
                os.environ.pop(name, None)
            os.environ["https_proxy"] = self.raw_relay(late)
            # The proxy opens the tunnel at 0.8 seconds. The handshake through it meets silence.
            taken = timed(mp.Relay("https://relay.test", READ_TOKEN, timeout=1).fetch, RELAY_ID)
            self.assertTrue(0.9 <= taken < 1.5, taken)
        port = self.raw_relay(lambda connection: release.wait(10), buffer=4096).rsplit(":", 1)[1]
        with mock.patch.object(socket, "socket", Slow):
            # The connection opens at 0.6 seconds. Then a handshake meets silence,
            # or nobody reads the upload.
            taken = timed(mp.Relay("https://127.0.0.1:" + port, READ_TOKEN, timeout=1).fetch, RELAY_ID)
            self.assertTrue(0.9 <= taken < 1.4, taken)
            taken = timed(mp.Relay("http://127.0.0.1:" + port, WRITE_TOKEN, timeout=1).post, "mp1." + "A" * (mp.MAX_PACKET - 4))
            self.assertTrue(0.9 <= taken < 1.4, taken)

    def test_unreachable_and_slow_relays(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed = "http://127.0.0.1:%d" % probe.getsockname()[1]
        self.assertEqual(outcome(mp.Relay(closed, READ_TOKEN).list)[0], "unavailable")
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(seen):
            release.wait(5)
            return 200, {}, b'{"ids":[]}'

        self.server.script = slow
        started = time.monotonic()
        self.assertEqual(outcome(mp.Relay(self.url, READ_TOKEN, timeout=0.3).list)[0], "unavailable")
        self.assertLess(time.monotonic() - started, 4)


# --------------------------------------------------------------------------
# Live exchange with the reference CLI
# --------------------------------------------------------------------------

class CliError(Exception):
    def __init__(self, fault):
        super().__init__(fault.get("message"))
        self.code = fault.get("code")
        self.id = fault.get("id")


def cli(home, *args, stdin=b"", packet=False):
    """Run the reference CLI. Returns its JSON, or its packet line, or raises CliError."""
    done = subprocess.run([str(BINARY), *map(str, args)], input=stdin, capture_output=True, timeout=60,
                          env={**os.environ, "MOTEPOST_HOME": str(home)})
    if done.returncode:
        raise CliError(json.loads(done.stderr)["error"])
    line = done.stdout.decode("utf-8").rstrip("\r\n")
    if packet or line.startswith("mp1."):
        return line  # seal prints a packet line, every other command one JSON line
    return json.loads(line)


def cli_code(home, *args, stdin=b""):
    try:
        return "ok", cli(home, *args, stdin=stdin)
    except CliError as err:
        return err.code, err


class LiveCase(TempCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY.is_file():
            raise unittest.SkipTest("reference binary not found at %s: live tests skipped" % BINARY)
        super().setUpClass()

    def setUp(self):
        super().setUp()
        self.go_home = self.root / "go home"
        self.go = cli(self.go_home, "init")["address"]


CODE = "def last(xs):\n    return xs[len(xs) - 1]\n"
VALUES = struct.pack("<6f", 0.25, -0.5, 1.0, 0.0, -0.0, 3.4028234663852886e38)
SPACE = "example/encoder-v1@4f2a9c1#embedding;prefix=search_document"


def content_body():
    return {
        "text": "A fix for last() and its embedding. \u2713",
        "data": {"run": 42, "ok": True},
        "parts": [
            mp.text_part("text/x-python", CODE, {"name": "last.py"}),
            mp.tensor_part("float32", [2, 3], VALUES, space=SPACE, meta={"kind": "embedding", "normalized": False}),
        ],
        "accept": {"types": ["text/*", mp.TENSOR_TYPE], "spaces": [SPACE], "langs": ["en", "ja"]},
    }


@per_backend(LiveCase)
class Live:
    def check_content(self, body):
        self.assertEqual(body, content_body())
        code, tensor = body["parts"]
        self.assertEqual((code["type"], mp.part_bytes(code)), ("text/x-python", CODE.encode("utf-8")))
        self.assertEqual(mp.read_tensor(tensor), ("float32", [2, 3], VALUES))
        self.assertEqual(tensor["meta"]["space"], SPACE)
        self.assertEqual(struct.unpack("<6f", mp.read_tensor(tensor)[2]), struct.unpack("<6f", VALUES))

    def test_python_seals_and_the_cli_opens(self):
        alice = mp.Identity.generate()
        body = {"text": "Probe\n\u4e16\u754c \u00b7 scores 0.25, -0.5", "data": {"ok": True, "values": [0, None, 1.5]}}
        packet, message_id = alice.seal_id(self.go, body, ttl=60)
        message = cli(self.go_home, "open", "--from", alice.address, stdin=packet.encode() + b"\n")
        self.assertEqual(message["id"], message_id)  # the reference reads the ID that seal_id reported
        self.assertEqual((message["body"], message["from"], message["to"], message["v"]), (body, alice.address, self.go, 1))
        self.assertEqual(message["expires"] - message["created"], 60)
        code, err = cli_code(self.go_home, "open", "--from", alice.address, stdin=packet.encode())
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(cli(self.go_home, "read", "--from", alice.address, "--id", message["id"]), message)
        self.assertEqual(cli_code(self.go_home, "open", "--from", self.go, stdin=packet.encode())[0], "invalid_packet")

    def test_the_cli_seals_and_python_opens(self):
        bob = mp.Inbox(self.root / "bob", create=True)
        body = {"text": "Received \u2713", "data": {"n": 1.5, "big": 9007199254740991}, "reply_to": ID}
        packet = cli(self.go_home, "seal", "--to", bob.address, "--ttl", "120", stdin=json.dumps(body).encode(), packet=True)
        message = bob.open(self.go, packet)
        self.assertEqual((message["body"], message["from"], message["to"]), (body, self.go, bob.address))
        self.assertEqual(message["expires"] - message["created"], 120)
        code, err = outcome(bob.open, self.go, packet)
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(bob.read(self.go, err.id), message)
        self.assertEqual(bob._identity.verify(self.go, packet), message)
        signature, raw = unbox(bob._identity, packet)
        self.assertEqual(len(raw) % 256, 0)
        self.assertEqual(outcome(bob.open, bob.address, packet)[0], "invalid_packet")
        # With --format json the reference also reports the signed ID, the one Python reads.
        sealed = cli(self.go_home, "seal", "--to", bob.address, "--format", "json", stdin=b'{"text":"question"}')
        self.assertEqual(list(sealed), ["message_id", "packet"])
        self.assertEqual(bob.open(self.go, sealed["packet"])["id"], sealed["message_id"])

    def test_content_from_python_to_the_cli(self):
        alice = mp.Identity.generate()
        packet = alice.seal(self.go, content_body())
        message = cli(self.go_home, "open", "--from", alice.address, stdin=packet.encode())
        self.check_content(message["body"])

    def test_content_from_the_cli_to_python(self):
        bob = mp.Inbox(self.root / "bob", create=True)
        packet = cli(self.go_home, "seal", "--to", bob.address, stdin=json.dumps(content_body()).encode(), packet=True)
        self.check_content(bob.open(self.go, packet)["body"])
        self.check_content(bob.read(self.go, bob._identity.verify(self.go, packet)["id"])["body"])

    def test_a_home_created_by_python_works_with_the_cli(self):
        home = self.root / "shared by python"
        inbox = mp.Inbox(home, create=True)
        self.assertEqual(cli(home, "init")["address"], inbox.address)
        packet = cli(self.go_home, "seal", "--to", inbox.address, stdin=b'{"text":"to the shared home"}', packet=True)
        message = inbox.open(self.go, packet)
        code, err = cli_code(home, "open", "--from", self.go, stdin=packet.encode())
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(cli(home, "read", "--from", self.go, "--id", message["id"]), message)
        self.assertEqual(cli(home, "prune", "--from", self.go), {"removed": 0})
        # And the CLI seals with the key Python created.
        reply = cli(home, "seal", "--to", self.go, stdin=b'{"text":"from the shared home"}', packet=True)
        self.assertEqual(cli(self.go_home, "open", "--from", inbox.address, stdin=reply.encode())["body"],
                         {"text": "from the shared home"})

    def test_a_home_created_by_the_cli_works_with_python(self):
        inbox = mp.Inbox(self.go_home)
        self.assertEqual(inbox.address, self.go)
        self.assertEqual(mp.Inbox(self.go_home, create=True).address, self.go)
        alice = mp.Identity.generate()
        packet = alice.seal(self.go, {"text": "to the shared home"})
        message = cli(self.go_home, "open", "--from", alice.address, stdin=packet.encode())
        code, err = outcome(inbox.open, alice.address, packet)
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertEqual(inbox.read(alice.address, message["id"]), message)
        self.assertEqual(inbox.prune(alice.address), 0)
        self.assertEqual(inbox.prune(alice.address, now=message["expires"] + 119), 0)
        self.assertEqual(inbox.prune(alice.address, now=message["expires"] + 120), 1)
        self.assertEqual(cli_code(self.go_home, "read", "--from", alice.address, "--id", message["id"])[0], "not_found")
        # Python opens first, then the CLI sees the replay.
        second = alice.seal(self.go, {"text": "second"})
        opened = inbox.open(alice.address, second)
        code, err = cli_code(self.go_home, "open", "--from", alice.address, stdin=second.encode())
        self.assertEqual((code, err.id), ("replay", opened["id"]))
        self.assertEqual(cli(self.go_home, "read", "--from", alice.address, "--id", opened["id"]), opened)

    def test_the_largest_body_in_both_directions(self):
        bob = mp.Inbox(self.root / "bob", create=True)
        body = '{"text":"' + "x" * 262133 + '"}'
        self.assertEqual(len(body), mp.MAX_BODY)
        packet = bob.seal(self.go, body)
        self.assertLessEqual(len(packet), mp.MAX_PACKET)
        self.assertEqual(cli(self.go_home, "open", "--from", bob.address, stdin=packet.encode())["body"], json.loads(body))
        back = cli(self.go_home, "seal", "--to", bob.address, stdin=body.encode(), packet=True)
        self.assertEqual(bob.open(self.go, back)["body"], json.loads(body))
        values = struct.pack("<47500f", *(index * 0.25 - 5000 for index in range(47500)))
        tensor = mp.tensor_part("float32", [5, 9500], values, space="x")
        packet = bob.seal(self.go, {"text": "47,500 values", "parts": [tensor]})
        received = cli(self.go_home, "open", "--from", bob.address, stdin=packet.encode())["body"]["parts"][0]
        self.assertEqual(mp.read_tensor(received), ("float32", [5, 9500], values))

    def test_the_module_command_line_with_the_cli(self):
        home = self.root / "module home"
        environment = {**os.environ, "MOTEPOST_HOME": str(home), "MOTEPOST_PURE": "0", "MOTEPOST_BACKEND": self.backend}

        def module(*args, stdin=b""):
            done = subprocess.run([sys.executable, "-B", str(MODULE), *args], input=stdin, env=environment,
                                  capture_output=True, timeout=120)
            return done.returncode, done.stdout.decode("utf-8").rstrip("\n"), done.stderr.decode("utf-8")

        address = json.loads(module("init")[1])["address"]
        self.assertEqual(cli(home, "init")["address"], address)
        self.assertEqual(json.loads(module("help")[1])["crypto"], self.backend)
        status, packet, _ = module("seal", "--to", self.go, "--ttl", "300", stdin=b'{"text":"from the module"}')
        self.assertEqual(status, 0)
        message = cli(self.go_home, "open", "--from", address, stdin=packet.encode() + b"\n")
        self.assertEqual((message["body"], message["expires"] - message["created"]), ({"text": "from the module"}, 300))
        reply = cli(self.go_home, "seal", "--to", address, stdin='{"text":"to the module \u2713"}'.encode(), packet=True)
        status, out, _ = module("open", "--from", self.go, stdin=reply.encode() + b"\n")
        opened = json.loads(out)
        self.assertEqual((status, opened["body"]), (0, {"text": "to the module \u2713"}))
        status, _, err = module("open", "--from", self.go, stdin=reply.encode())
        fault, reference = json.loads(err)["error"], cli_code(home, "open", "--from", self.go, stdin=reply.encode())[1]
        self.assertEqual((status, fault["code"], fault["id"]), (1, "replay", opened["id"]))
        self.assertEqual((reference.code, reference.id, str(reference)), (fault["code"], fault["id"], fault["message"]))
        self.assertEqual(cli(home, "read", "--from", self.go, "--id", opened["id"]), opened)
        self.assertEqual(json.loads(module("read", "--from", self.go, "--id", opened["id"])[1]), opened)
        # --format json has one shape in both: the signed ID, then the packet.
        status, out, _ = module("seal", "--to", self.go, "--format", "json", stdin=b'{"text":"with an id"}')
        sealed = json.loads(out)
        self.assertEqual((status, list(sealed)), (0, ["message_id", "packet"]))
        self.assertEqual(cli(self.go_home, "open", "--from", address, stdin=sealed["packet"].encode())["id"],
                         sealed["message_id"])
        self.assertEqual(list(cli(home, "seal", "--to", self.go, "--format", "json", stdin=b'{"text":"x"}')), list(sealed))
        # Same code as the reference for the same mistake.
        for args, stdin in ((["read", "--from", self.go, "--id", "zz"], b""), (["read", "--from", self.go, "--id", ID], b""),
                            (["read", "--from", "nobody", "--id", ID], b""), (["open", "--from", "nobody"], reply.encode()),
                            (["open", "--from", self.go], b"mp1.AAAA"), (["seal", "--to", "nobody"], b'{"text":"x"}'),
                            (["seal", "--to", self.go, "--ttl", "0"], b'{"text":"x"}'), (["seal", "--to", self.go], b"{}"),
                            (["seal", "--to", self.go, "--ttl", "x"], b'{"text":"x"}'), (["seal"], b""), (["bogus"], b""),
                            (["seal", "--to", self.go, "--format", "xml"], b'{"text":"x"}'),
                            (["seal", "--to", "nobody", "--format", "xml", "--ttl", "0"], b"{}"),
                            (["open", "--from", self.go, "--format", "json"], b""),
                            (["seal", "--to", self.go], b'{"text":"x"}' + b" " * mp.MAX_BODY),
                            (["open", "--from", self.go], b"mp1." + b"A" * mp.MAX_PACKET)):
            with self.subTest(args=args):
                status, _, err = module(*args, stdin=stdin)
                self.assertEqual((status, json.loads(err)["error"]["code"]), (1, cli_code(home, *args, stdin=stdin)[0]))

    def test_packets_agree_with_the_reference(self):
        """Crafted packets get the same verdict from Python and from the CLI."""
        bob_inbox = mp.Inbox(self.root / "bob", create=True)
        bob, alice, carol = bob_inbox._identity, mp.Identity.generate(), mp.Identity.generate()
        clock = int(time.time())
        cases = []

        def message(**members):
            return envelope(alice.address, bob.address, clock, **members)

        def add(note, raw=None, packet=None, pinned=None, **options):
            if packet is None:
                packet = craft(options.pop("signer", alice), bob.address, raw, **options)
            cases.append((note, pinned or alice.address, packet))

        add("baseline", message())
        add("whitespace around the message", b"\n\t \r" + message() + b" \r\n\t")
        add("form feed after the message", message() + b"\x0c")
        add("100000 trailing spaces", message() + b" " * 100000)
        add("reversed member order", json.dumps(dict(reversed(list(json.loads(message()).items())))).encode())
        for value in ("1.0", "1e0", '"1"', "true", "null", "2", "-1", "0"):
            add("v " + value, message(v=value))
        add("escaped member name", message().replace(b'"v":1', b'"\\u0076":1'))
        add("escaped duplicate member name", message().replace(b'"v":1', b'"\\u0076":1,"v":1'))
        add("escaped address", message(from_='"\\u006d%s"' % alice.address[1:]))
        for value in ("%d.0" % clock, '"%d"' % clock, "0", "-1", "null", "%de0" % clock, "9223372036854775808"):
            add("created " + value, message(created=value))
        add("longest lifetime", message(expires=str(clock + 604800)))
        add("lifetime one second too long", message(expires=str(clock + 604801)))
        add("expires equals created", message(expires=str(clock)))
        add("expires beyond 64 bits", message(expires="18446744073709551616"))
        add("created near the largest 64-bit integer", message(created="9223372036854775800", expires="9223372036854775807"))
        add("created 100 seconds ahead", message(created=str(clock + 100), expires=str(clock + 4000)))
        add("created 150 seconds ahead", message(created=str(clock + 150), expires=str(clock + 4000)))
        add("expired a minute ago", message(created=str(clock - 600), expires=str(clock - 60)))
        add("created 1 expires 2", message(created="1", expires="2"))
        for value in ('"%s"' % ID.upper(), '"%s"' % ID[:31], "null", "5"):
            add("id " + value, message(id=value))
        add("from another address", message(from_='"%s"' % carol.address))
        add("to another address", message(to='"%s"' % carol.address))
        add("to with a trailing space", message(to='"%s "' % bob.address))
        for extra in (b'"offer_id":null', b'"offer_id":""', b'"x":1', b'"Body":{"text":"x"}'):
            add("extra member %s" % extra.decode(), message()[:-1] + b"," + extra + b"}")
        for name in ("v", "id", "from", "to", "created", "expires", "body"):
            add("missing " + name, message(**{name: None}))
            add("missing %s but seven members" % name, message(**{name: None})[:-1] + b',"offer_id":""}')
            whole = message()
            value = json.dumps(json.loads(whole)[name], separators=(",", ":"))
            add("duplicate " + name, whole[:-1] + (',"%s":%s}' % (name, value)).encode())
        for note, body in (
            ("blank text", '{"text":" "}'), ("unknown member", '{"text":"x","x":1}'), ("null", "null"), ("array", "[]"),
            ("unsafe integer", '{"data":9007199254740992}'), ("largest safe integer", '{"data":9007199254740991}'),
            ("unpaired surrogate", '{"data":"\\ud800"}'), ("surrogate pair", '{"data":"\\ud83d\\ude00"}'),
            ("bad tensor", TENSOR % ("AACAPw", '{"dtype":"float32","shape":[3]}')),
            ("tensor with a fractional shape", TENSOR % ("AACAPw", '{"dtype":"float32","shape":[1.0]}')),
            ("32 nested containers", '{"data":' + nest("[", "]", 31) + "}"),
            ("33 nested containers", '{"data":' + nest("[", "]", 32) + "}"),
            ("whitespace around the body", ' {"text":"x"} '),
            ("262144 bytes with inner whitespace", '{"text":"x"' + " " * 262132 + "}"),
            ("262145 bytes with inner whitespace", '{"text":"x"' + " " * 262133 + "}"),
            ("largest text", '{"text":"' + "x" * 262133 + '"}'), ("one byte over", '{"text":"' + "x" * 262134 + '"}'),
            ("unknown accept member", '{"text":"x","accept":{"Types":[5]}}'), ("bad accept", '{"text":"x","accept":{"types":[5]}}'),
        ):
            add("body: " + note, message(body=body))
        add("invalid UTF-8 in the body", message(body='{"text":"X"}').replace(b"X", b"\xff"))
        add("byte order mark", b"\xef\xbb\xbf" + message())
        for note, raw in (("array", b"[]"), ("null", b"null"), ("empty object", b"{}"), ("empty", b""), ("space", b" "),
                          ("garbage", b"garbage"), ("two messages", message() + message()), ("unterminated", message()[:-1])):
            add("top level: " + note, raw)
        add("signed by another key", message(), signer=carol)
        add("signed by the recipient", message(), signer=bob)
        add("signed without the domain", message(), domain=b"")
        add("signed with the domain but no NUL", message(), domain=b"motepost/1/sign")
        raw = message()
        good = mp._pure_ed25519_sign(alice._seed, DOMAIN + raw)
        add("S plus the group order", raw, signature=good[:32] + (int.from_bytes(good[32:], "little") + mp._L).to_bytes(32, "little"))
        add("zero signature", message(), signature=bytes(64))
        add("info with a NUL", message(), info=INFO + b"\x00")
        add("nonempty associated data", message(), aad=b"x")
        # Encapsulated keys: X25519 ignores the top bit and reduces, and refuses small orders.
        for note, enc, dh in (
            ("canonical base point", (9).to_bytes(32, "little"), bob._box_public),
            ("base point plus p", (P25519 + 9).to_bytes(32, "little"), bob._box_public),
            ("base point with the top bit", (9 + (1 << 255)).to_bytes(32, "little"), bob._box_public),
            ("all zero", bytes(32), bytes(32)), ("one", (1).to_bytes(32, "little"), bytes(32)),
            ("p minus one", (P25519 - 1).to_bytes(32, "little"), bytes(32)),
            ("order eight", LOW_ORDER_U[5].to_bytes(32, "little"), bytes(32)),
        ):
            raw = message()
            signed = mp._pure_ed25519_sign(alice._seed, DOMAIN + raw) + raw
            key, nonce = mp._hpke_key(dh, enc, bob._box_public, INFO)
            add("enc: " + note, packet="mp1." + mp._b64u_encode(enc + mp._pure_aead_seal(key, nonce, b"", signed)))
        packet = craft(alice, bob.address, message())
        index = ALPHABET.index(packet[-1])
        for note, changed in (
            ("uppercase prefix", "MP1." + packet[4:]), ("underscore prefix", "mp1_" + packet[4:]), ("v2 prefix", "mp2." + packet[4:]),
            ("padding", packet + "="), ("leading space", " " + packet), ("inner newline", packet[:50] + "\n" + packet[50:]),
            ("standard alphabet", packet.replace("-", "+").replace("_", "/") if set(packet[4:]) & set("-_") else packet + "+"),
            ("truncated", packet[:-4]), ("extended", packet + "AAAA"), ("prefix only", "mp1."), ("empty", ""),
            ("nonzero unused bits", packet[:-1] + ALPHABET[index | 1] if len(packet[4:]) % 4 else packet + "B"),
        ):
            add("framing: " + note, packet=changed)
        # Signing keys of small order make verification meaningless. The reference accepts
        # these addresses, so this implementation does too. See the report in the pull request.
        for note, key in (("identity point", bytes([1]) + bytes(31)), ("identity with the sign bit", bytes([1]) + bytes(30) + b"\x80"),
                          ("identity plus p", (P25519 + 1).to_bytes(32, "little"))):
            weak = "mp1_" + b64(key + alice._box_public)
            forged = mp._ed_encode(mp._ed_base_mul(12345)) + (12345).to_bytes(32, "little")
            add("small-order signing key: " + note, envelope(weak, bob.address, clock), pinned=weak, signature=forged)
        y = 2
        while mp._ed_decode(y.to_bytes(32, "little")) is not None:
            y += 1
        off = "mp1_" + b64(y.to_bytes(32, "little") + alice._box_public)
        add("signing key off the curve", envelope(off, bob.address, clock), pinned=off)

        self.assertEqual(len({packet for _, _, packet in cases}), len(cases))
        mine = [outcome(bob.verify, pinned, packet, now=clock) for _, pinned, packet in cases]
        with ThreadPoolExecutor(8) as pool:
            theirs = list(pool.map(lambda case: cli_code(bob_inbox._home, "open", "--from", case[1], stdin=case[2].encode("utf-8")), cases))
        tally = {}
        for (note, _, _), (code, value), (reference, opened) in zip(cases, mine, theirs):
            with self.subTest(note=note):
                self.assertEqual(code, reference)
                if code == "ok":
                    self.assertEqual(value, opened)
            tally[reference] = tally.get(reference, 0) + 1
        self.assertTrue(all(tally.get(code, 0) >= 2 for code in ("ok", "invalid_packet", "expired", "future")), tally)
        COUNTS[self.backend, "live packets"] = len(cases)


class LiveRules(LiveCase):
    def test_bodies_agree_with_the_reference(self):
        """Every strictness case and every corpus body gets the same verdict from the CLI's seal."""
        cases = [(note, raw, valid) for note, raw, valid in STRICT_BODIES]
        cases += [("corpus: " + case["note"], body_bytes(case), case["valid"]) for case in CORPUS["bodies"]]

        def seal(case):
            return cli_code(self.go_home, "seal", "--to", self.go, stdin=case[1])[0]

        with ThreadPoolExecutor(8) as pool:
            verdicts = list(pool.map(seal, cases))
        for (note, raw, valid), verdict in zip(cases, verdicts):
            with self.subTest(note=note):
                self.assertIn(verdict, ("ok", "invalid_body", "too_large"))
                self.assertIs(verdict == "ok", valid)
                self.assertIs(mp.valid_body(raw), valid)
                self.assertEqual(verdict == "too_large", len(raw) > mp.MAX_BODY)
        COUNTS["live", "bodies"] = len(cases)

    def test_addresses_agree_with_the_reference(self):
        alice = mp.Identity.generate()
        cases = [case["address"] for case in CORPUS["addresses"] if "\n" not in case["address"] and case["address"]]
        for u in LOW_ORDER_U[1:] + [2, 9, (1 << 255) - 1, (1 << 256) - 1]:
            cases.append("mp1_" + b64(alice._sign_public + u.to_bytes(32, "little")))
        for key in (bytes([1]) + bytes(31), (2).to_bytes(32, "little"), b"\xff" * 32):
            cases.append("mp1_" + b64(key + alice._box_public))
        for address in cases:
            with self.subTest(address=address):
                reference = cli_code(self.go_home, "seal", "--to", address, stdin=b'{"text":"x"}')[0]
                self.assertEqual(outcome(alice.seal, address, {"text": "x"})[0], reference)
                # The CLI checks a --from address before anything else it can report.
                pinned = cli_code(self.go_home, "read", "--from", address, "--id", ID)[0]
                self.assertEqual(pinned == "invalid_address", not mp.valid_address(address))


@per_backend(LiveCase)
class LiveRelay:
    def setUp(self):
        super().setUp()
        self.boxes = self.root / "boxes"
        cli(self.root, "mailbox", "--dir", self.boxes / "bob")
        self.tokens = {role: (self.boxes / "bob" / (role + ".token")) for role in ("write", "read", "view")}
        server = subprocess.Popen([str(BINARY), "relay", "--dir", str(self.boxes), "--listen", "127.0.0.1:0"],
                                  stdout=subprocess.PIPE)
        self.addCleanup(server.wait)
        self.addCleanup(server.stdout.close)
        self.addCleanup(server.kill)
        deadline = threading.Timer(10, server.kill)  # bound the wait for the startup line
        deadline.start()
        try:
            self.url = json.loads(server.stdout.readline())["url"]
        finally:
            deadline.cancel()
        self.assertRegex(self.url, r"\Ahttp://127\.0\.0\.1:[0-9]+\Z")

    def relay(self, role):
        return mp.Relay(self.url, self.tokens[role].read_text())

    def test_post_list_fetch_open_ack(self):
        alice = mp.Identity.generate()
        bob = mp.Inbox(self.root / "bob", create=True)
        body = {"text": "Batch ready", "data": {"batch": 17}}
        packet = alice.seal(bob.address, body)
        relay_id = self.relay("write").post(packet)
        self.assertRegex(relay_id, r"\Ar_[0-9a-f]{32}\Z")
        reader = mp.Relay.from_token_file(self.url, self.tokens["read"])
        self.assertEqual(reader.list(), [relay_id])
        fetched = reader.fetch(relay_id)
        self.assertEqual(fetched, packet)
        message = bob.open(alice.address, fetched)
        self.assertEqual(message["body"], body)
        self.assertEqual(reader.list(), [relay_id])  # fetching and opening consume nothing
        code, err = outcome(bob.open, alice.address, reader.fetch(relay_id))
        self.assertEqual((code, err.id), ("replay", message["id"]))
        self.assertIsNone(reader.ack(relay_id))
        self.assertEqual(reader.list(), [])
        self.assertEqual(outcome(reader.fetch, relay_id)[0], "not_found")
        self.assertEqual(outcome(reader.ack, relay_id)[0], "not_found")
        # A second upload of the same packet is a new relay item.
        first = self.relay("write").post(packet)
        second = self.relay("write").post(alice.seal(bob.address, {"text": "next"}))
        self.assertEqual(sorted(reader.list()), sorted([first, second]))
        self.assertEqual(len({relay_id, first, second}), 3)
        reader.ack(first)
        self.assertEqual(reader.list(), [second])

    def test_capabilities(self):
        alice, bob = mp.Identity.generate(), mp.Identity.generate()
        packet = alice.seal(bob.address, {"text": "x"})
        relay_id = self.relay("write").post(packet)
        viewer = self.relay("view")
        self.assertEqual(viewer.list(), [relay_id])
        self.assertEqual(viewer.fetch(relay_id), packet)
        self.assertEqual(outcome(viewer.ack, relay_id)[0], "unauthorized")
        self.assertEqual(self.relay("read").list(), [relay_id])
        for prefix in ("mpr1.", "mpw1.", "mpv1."):
            stranger = mp.Relay(self.url, prefix + secrets.token_hex(32))
            call = (stranger.post, packet) if prefix == "mpw1." else (stranger.list,)
            self.assertEqual(outcome(*call)[0], "unauthorized")
        # The relay reads an upload before it refuses it. If it closed the
        # connection on unread data, the reset could reach this client before
        # the refusal, and the call would end as unavailable.
        large = alice.seal(bob.address, {"text": "x" * 190000})
        for _ in range(270):  # enough tries to meet the reset, where it can still happen, 99 times in 100
            self.assertEqual(outcome(mp.Relay(self.url, "mpw1." + secrets.token_hex(32)).post, large)[0], "unauthorized")
        self.assertEqual(outcome(self.relay("read").fetch, "r_" + "0" * 32)[0], "not_found")
        self.assertEqual(outcome(self.relay("write").post, "mp1.A")[0], "invalid_packet")
        self.assertEqual(self.relay("read").list(), [relay_id])

    def test_exchange_with_the_cli_through_the_relay(self):
        bob = mp.Inbox(self.root / "bob", create=True)
        sent = cli(self.go_home, "send", "--to", bob.address, "--url", self.url, "--token-file", self.tokens["write"],
                   stdin=b'{"text":"from the cli"}')
        reader = self.relay("read")
        self.assertEqual(reader.list(), [sent["id"]])
        message = bob.open(self.go, reader.fetch(sent["id"]))
        self.assertEqual(message["body"], {"text": "from the cli"})
        self.assertEqual(sent, {"id": sent["id"], "message_id": message["id"]})  # send reports both handles
        reader.ack(sent["id"])
        self.assertEqual(cli(self.go_home, "list", "--url", self.url, "--token-file", self.tokens["read"]), {"ids": []})
        # Python posts and the CLI receives.
        relay_id = self.relay("write").post(bob.seal(self.go, {"text": "from python", "reply_to": message["id"]}))
        self.assertEqual(cli(self.go_home, "list", "--url", self.url, "--token-file", self.tokens["read"]), {"ids": [relay_id]})
        received = cli(self.go_home, "receive", "--from", bob.address, "--id", relay_id, "--url", self.url,
                       "--token-file", self.tokens["read"])
        self.assertEqual((received["body"], received["relay_id"]), ({"text": "from python", "reply_to": message["id"]}, relay_id))
        self.assertEqual(cli(self.go_home, "ack", "--id", relay_id, "--url", self.url, "--token-file", self.tokens["read"]),
                         {"acked": relay_id})
        self.assertEqual(reader.list(), [])


def main():
    global BINARY
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", nargs="?", type=Path, default=BINARY, help="reference CLI (default ./bin/motepost)")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-k", dest="patterns", action="append", default=[], help="only run tests matching this pattern")
    options = parser.parse_args()
    BINARY = options.binary.resolve()
    argv = [sys.argv[0]]
    for pattern in options.patterns:
        argv += ["-k", pattern]
    started = time.time()
    program = unittest.main(argv=argv, verbosity=2 if options.verbose else 1, exit=False)
    result = program.result
    for name in BACKENDS:
        if (name, "packets") in COUNTS:
            print("corpus on %s: %d addresses, %d bodies, %d packets, 0 skipped" % (
                name, COUNTS.get((name, "addresses"), 0), COUNTS.get((name, "bodies"), 0), COUNTS[name, "packets"]))
    if "cryptography" not in BACKENDS:
        print("accelerated path not exercised: %s" % (
            "pure backend requested" if FORCED_PURE else "the cryptography package is absent"))
    if BINARY.is_file():
        print("reference CLI %s: %d bodies and %s crafted packets compared live" % (
            BINARY, COUNTS.get(("live", "bodies"), 0),
            " + ".join(str(COUNTS[name, "live packets"]) for name in BACKENDS if (name, "live packets") in COUNTS) or "0"))
    else:
        print("reference CLI not found at %s: live tests skipped" % BINARY)
    print("default backend %s, python %s, %.1fs" % (INITIAL_BACKEND, sys.version.split()[0], time.time() - started))
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
