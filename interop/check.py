# /// script
# requires-python = ">=3.10"
# dependencies = ["pycryptodome==3.23.0"]
# ///
"""Independent v1 conformance check. Uses public test keys only."""

import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from Crypto.Protocol import DH, HPKE
from Crypto.Signature import eddsa


DOMAIN = b"motepost/1/sign\0"
INFO = b"motepost/1/box"
AEAD = HPKE.AEAD.CHACHA20_POLY1305


def encode(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode(text):
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    assert encode(raw) == text
    return raw


def keys(test_identity):
    sign = eddsa.import_private_key(decode(test_identity["ed25519_seed"]))
    box = DH.import_x25519_private_key(decode(test_identity["x25519_test_scalar"]))
    public = b"".join(k.public_key().export_key(format="raw") for k in (sign, box))
    assert test_identity["address"] == "mp1_" + encode(public)
    return sign, box


def seal(message, signing_key, box_public):
    sig = eddsa.new(signing_key, "rfc8032").sign(DOMAIN + message)
    ctx = HPKE.new(receiver_key=box_public, aead_id=AEAD, info=INFO)
    return "mp1." + encode(ctx.enc + ctx.seal(sig + message))


def unseal(packet, signing_public, box_key):
    assert packet.startswith("mp1.")
    raw = decode(packet[4:])
    ctx = HPKE.new(receiver_key=box_key, aead_id=AEAD, info=INFO, enc=raw[:32])
    payload = ctx.unseal(raw[32:])
    sig, message = payload[:64], payload[64:]
    eddsa.new(signing_public, "rfc8032").verify(DOMAIN + message, sig)
    return sig, message


def check(binary):
    vector = json.loads(Path(__file__).with_name("v1.json").read_bytes())
    sender, recipient = vector["sender"], vector["recipient"]
    a, b = sender["address"], recipient["address"]
    sign_a, box_a = keys(sender)
    sign_b, box_b = keys(recipient)
    sig, raw = unseal(vector["packet"], sign_a.public_key(), box_b)
    assert encode(sig) == vector["signature"] and raw == vector["signed_json"].encode()
    env = json.loads(raw)
    assert env["from"] == a and env["to"] == b
    print("OK  Python opened the frozen v1 packet")
    if binary is None:
        return

    with tempfile.TemporaryDirectory() as home:

        def run(*args, data=b"", error=None):
            result = subprocess.run(
                [binary, *args],
                input=data,
                env={**os.environ, "MOTEPOST_HOME": home},
                capture_output=True,
                timeout=10,
            )
            if error:
                assert result.returncode > 0 and not result.stdout
                assert json.loads(result.stderr)["error"]["code"] == error
            else:
                assert result.returncode == 0, result.stderr
            return result.stdout

        # Go plays the recipient, then replies. No real identity is read.
        path = Path(home, "identity.key")
        path.touch(mode=0o600)
        path.write_bytes(
            decode(recipient["ed25519_seed"]) + decode(recipient["x25519_test_scalar"])
        )
        assert json.loads(run("init"))["address"] == b

        now = int(time.time())
        env.update(created=now, expires=now + 300, id=secrets.token_hex(16))
        message = json.dumps(env, ensure_ascii=False, sort_keys=True).encode()
        # A recipient could re-encrypt a valid signature for another address.
        # Reject both this and an impostor before reserving the message ID.
        wrong_to = json.dumps(dict(env, to=a)).encode()
        for raw, key in [(wrong_to, sign_a), (message, sign_b)]:
            packet = seal(raw, key, box_b.public_key())
            run("open", "--from", a, data=packet.encode(), error="invalid_packet")
        print("OK  Go rejected a redirected message and a false signature")

        packet = seal(message, sign_a, box_b.public_key())
        assert json.loads(run("open", "--from", a, data=packet.encode())) == env
        retry = seal(message, sign_a, box_b.public_key())
        assert retry != packet
        run("open", "--from", a, data=retry.encode(), error="replay")
        print("OK  Go opened a fresh Python packet and rejected a re-encrypted replay")

        body = {"text": "received ✓", "reply_to": env["id"]}
        packet = run("seal", "--to", a, data=json.dumps(body).encode()).decode().strip()
        _, raw = unseal(packet, sign_b.public_key(), box_a)
        reply = json.loads(raw)
        assert reply["v"] == 1 and reply["from"] == b and reply["to"] == a
        assert reply["body"] == body and reply["created"] < reply["expires"]
        print("OK  Python opened a fresh Go reply")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) > 2:
        raise SystemExit("Run without -O. Usage: uv run interop/check.py [motepost]")
    check(sys.argv[1] if len(sys.argv) == 2 else None)
