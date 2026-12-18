# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.1"]
# ///
"""Independent MotePost v2 exchange. Disposable identities, no relay."""

import base64
from hashlib import sha3_384
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519

SUITE = b"motepost/2/xwing-647a/hkdf-sha256/chacha20poly1305/ed25519+mldsa65"
HPKE = hpke.Suite(
    hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305
)
# Test only. The public single-shot API omits the authenticated header.
BINDING = hpke.rust_openssl.hpke
PUBLIC = 32 + 1952
AUTH = PUBLIC + 64 + 3309


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decode(text):
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    assert b64(data) == text
    return data


def encode(data):
    # The fixture's card and offer claims contain only ASCII strings and integers.
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def domain(kind, raw):
    return SUITE + b"/" + kind + b"\0" + raw


def address(public):
    return "mp2_" + b64(sha3_384(domain(b"id", public)).digest())


def offer_id(key):
    return sha3_384(domain(b"offer-id", key)).digest()[:16]


class Signer:
    def __init__(self):
        self.ed = ed25519.Ed25519PrivateKey.generate()
        self.ml = mldsa.MLDSA65PrivateKey.generate()
        self.public = (
            self.ed.public_key().public_bytes_raw()
            + self.ml.public_key().public_bytes_raw()
        )

    def sign(self, kind, raw):
        data = domain(kind, raw)
        return self.public + self.ed.sign(data) + self.ml.sign(data, context=SUITE)


def verify(peer, kind, raw, auth):
    assert len(auth) == AUTH and address(auth[:PUBLIC]) == peer
    data = domain(kind, raw)
    ed = ed25519.Ed25519PublicKey.from_public_bytes(auth[:32])
    ml = mldsa.MLDSA65PublicKey.from_public_bytes(auth[32:PUBLIC])
    ed.verify(auth[PUBLIC : PUBLIC + 64], data)
    ml.verify(auth[PUBLIC + 64 :], data, context=SUITE)


def exchange(binary, home):
    def go(*args, data=b"", error=None):
        result = subprocess.run(
            [binary, "pq", *args],
            input=data,
            capture_output=True,
            timeout=15,
            env={**os.environ, "MOTEPOST_HOME": home},
        )
        if error:
            assert result.returncode > 0 and not result.stdout
            assert json.loads(result.stderr)["error"]["code"] == error, result.stderr
            return
        assert result.returncode == 0, result.stderr
        if args[0] == "seal":
            assert result.stdout.startswith(b"mp2.")
            return decode(result.stdout[4:].decode().strip())
        return json.loads(result.stdout)

    signer = Signer()
    a, b = address(signer.public), go("init")["address"]
    now = int(time.time())
    times = dict(v=2, created=now, expires=now + 300)
    origin = "https://mail.invalid"

    # Verify both directions of the public routing hint without contacting it.
    card = go("card", "--origin", origin)
    proof = decode(card.pop("auth"))
    verify(b, b"card", encode(card), proof)
    assert card["address"] == b and card["origin"] == origin
    card = dict(times, address=a, origin=origin)
    card["auth"] = b64(signer.sign(b"card", encode(card)))
    assert go("check-card", "--from", a, data=encode(card))["verified"]
    go(
        "check-card",
        "--from",
        a,
        data=encode(dict(card, origin="https://other.invalid")),
        error="invalid_card",
    )
    print("OK  Both peers verified contact cards and Go rejected a changed origin")

    # Python issues a signed offer. Go must check both signatures independently.
    ml = mlkem.MLKEM768PrivateKey.generate()
    x = x25519.X25519PrivateKey.generate()
    key = ml.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()
    header = offer_id(key)
    offer = {**times, "from": a, "peer": b, "id": header.hex(), "key": b64(key)}
    auth = signer.sign(b"offer", encode(offer))
    for bad in (
        auth[: PUBLIC + 64],
        auth[:PUBLIC] + bytes(64) + auth[PUBLIC + 64 :],
        auth[: PUBLIC + 64] + bytes(3309),
    ):
        go(
            "inspect",
            "--from",
            a,
            data=encode(dict(offer, auth=b64(bad))),
            error="invalid_offer",
        )
    offer["auth"] = b64(auth)
    assert go("inspect", "--from", a, data=encode(offer))["id"] == offer["id"]
    print("OK  Go rejected missing and invalid offer signatures")

    path = Path(home, "offer.json")
    path.write_text(json.dumps(offer, indent=2), encoding="utf-8")
    body = {"text": "Ready? ✓", "data": {"run": 23}}
    send = ("seal", "--to", a, "--offer", path)
    wire = go(*send, data=encode(body))
    go(*send, data=encode(body), error="spent")
    assert wire[:16] == header
    sk = hpke.MLKEM768X25519PrivateKey(ml, x)
    plain = BINDING._decrypt_with_aad(HPKE, wire[16:], sk, SUITE, b"mp2." + header)
    raw = plain[AUTH:]
    assert len(raw) % 256 == 0
    verify(b, b"message", raw, plain[:AUTH])
    msg = json.loads(raw)
    assert msg["from"] == b and msg["to"] == a and msg["v"] == 2
    assert msg["body"] == body and msg["offer_id"] == header.hex()
    assert msg["created"] < msg["expires"] <= offer["expires"]
    print("OK  Python opened a Go packet and Go refused to reuse the offer")

    # Go issues a fresh offer. Python replies using the public key alone.
    offer = go("offer", "--for", a)
    proof = decode(offer.pop("auth"))
    verify(b, b"offer", encode(offer), proof)
    key = decode(offer["key"])
    header = offer_id(key)
    assert offer["from"] == b and offer["peer"] == a and offer["v"] == 2
    assert offer["id"] == header.hex() and len(key) == 1184 + 32
    pk = hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(key[:1184]),
        x25519.X25519PublicKey.from_public_bytes(key[1184:]),
    )
    reply = {
        **times,
        "from": a,
        "to": b,
        "id": secrets.token_hex(16),
        "offer_id": header.hex(),
        "body": {"text": "Yes.", "reply_to": msg["id"]},
    }
    raw = encode(reply)
    raw += b" " * (-len(raw) % 256)
    payload = signer.sign(b"message", raw) + raw
    wire = header + BINDING._encrypt_with_aad(
        HPKE, payload, pk, SUITE, b"mp2." + header
    )
    damaged = wire[:-1] + bytes([wire[-1] ^ 1])
    go(
        "open",
        "--from",
        a,
        data=b"mp2." + b64(damaged).encode(),
        error="invalid_packet",
    )
    packet = b"mp2." + b64(wire).encode()
    assert go("open", "--from", a, data=packet) == reply
    go("open", "--from", a, data=packet, error="spent")
    print("OK  Go rejected corruption, opened the Python reply and rejected replay")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit(
            "Run without -O. Usage: uv run interop/pq_check.py ./bin/motepost"
        )
    with tempfile.TemporaryDirectory() as home:
        exchange(sys.argv[1], home)
