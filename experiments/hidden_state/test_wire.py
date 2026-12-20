"""Offline tests with synthetic tensors and ephemeral in-memory identities."""

import base64
import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

import torch

if __package__:
    from . import wire
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import wire

mp = wire.mp
SPACE = "test/model@revision#after3.all.f32"


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class WireTests(unittest.TestCase):
    def test_checkout_and_backend(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual(Path(mp.__file__), root / "clients" / "motepost_portable.py")
        self.assertEqual(mp.crypto_backend(), "cryptography")
        for backend in ("", "auto", "pure"):
            with patch.dict(os.environ, MOTEPOST_BACKEND=backend), self.assertRaises(RuntimeError):
                wire._load_client()

    def test_exact_bytes_and_writable_round_trip(self):
        x = torch.tensor([[1.25, -2.0], [0.0, 100_000.0]], requires_grad=True).T
        with patch("torch.load", side_effect=AssertionError), patch("pickle.loads", side_effect=AssertionError):
            body = wire.pack(SPACE, x)
            self.assertEqual(body, {
                "text": "Hidden state from the agreed model and layer.",
                "parts": [{
                    "type": "application/vnd.motepost.tensor",
                    "bytes": encoded(struct.pack("<4f", 1.25, 0, -2, 100_000)),
                    "meta": {"kind": "hidden_state", "dtype": "float32", "shape": [2, 2], "space": SPACE},
                }],
            })
            y = wire.unpack(body, SPACE, 2, rows=2)
        self.assertTrue(torch.equal(y, x))
        self.assertEqual((y.device.type, y.dtype), ("cpu", torch.float32))
        self.assertTrue(y.is_contiguous())
        self.assertFalse(y.requires_grad)
        y.zero_()
        self.assertTrue(torch.equal(wire.unpack(body, SPACE, 2), x))

    def test_pinned_sender_tamper_replay_and_expiry(self):
        sender, receiver, other = (mp.Identity.generate() for _ in range(3))
        x = torch.arange(64, dtype=torch.float32).reshape(64, 1)
        body = wire.pack(SPACE, x)
        now = 1_800_000_000
        packet, mid = sender.seal_id(receiver.address, body, ttl=60, now=now)
        changed, _ = other.seal_id(receiver.address, body, ttl=60, now=now)
        i = len(packet) // 2
        tampered = packet[:i] + ("B" if packet[i] == "A" else "A") + packet[i + 1:]
        for dest, pin, msg in ((receiver, other, packet), (receiver, sender, changed),
                               (receiver, sender, tampered), (other, sender, packet)):
            with self.assertRaises(mp.MotePostError) as err:
                dest.open(pin.address, msg, now=now)
            self.assertEqual(err.exception.code, "invalid_packet")
        opened = receiver.open(sender.address, packet, now=now)
        self.assertEqual(opened["id"], mid)
        self.assertTrue(torch.equal(wire.unpack(opened["body"], SPACE, 1), x))
        for elapsed, code in ((1, "replay"), (60, "expired")):
            with self.assertRaises(mp.MotePostError) as err:
                receiver.open(sender.address, packet, now=now + elapsed)
            self.assertEqual(err.exception.code, code)

    def test_signed_but_wrong_profile(self):
        sender, receiver = mp.Identity.generate(), mp.Identity.generate()
        body = wire.pack(SPACE, torch.zeros(1, 2))
        packet, _ = sender.seal_id(receiver.address, body, ttl=60)
        received = receiver.open(sender.address, packet)["body"]
        for space, width, rows in ((SPACE + ".other", 2, 1), (SPACE, 1, 1), (SPACE, 2, 2),
                                   (SPACE, 2.0, 1), (SPACE, 2, True), (None, 2, 1)):
            with self.subTest(space=space, width=width, rows=rows), self.assertRaises(ValueError):
                wire.unpack(received, space, width, rows=rows)

    def test_strict_body(self):
        body = wire.pack(SPACE, torch.zeros(1, 2))
        part = body["parts"][0]
        for bad in (None, {}, {"parts": [part]}, dict(body, text="other"), dict(body, parts=[]),
                    dict(body, parts=[part, part]), dict(body, data={}), dict(body, reply_to="0" * 32)):
            with self.subTest(body=bad), self.assertRaises(ValueError):
                wire.unpack(bad, SPACE, 2)

        def with_meta(**changes):
            return dict(part, meta=dict(part["meta"], **changes))

        for bad in (None, dict(part, type="application/octet-stream"), dict(part, text="other"),
                    dict(part, bytes="!" * 11), dict(part, bytes=""), dict(part, meta=None),
                    with_meta(dtype="float64"), with_meta(kind="embedding"), with_meta(extra=0),
                    with_meta(shape=[1.0, 2]), with_meta(shape=[True, 2]), with_meta(shape=[2]),
                    with_meta(shape=[1, 2, 1]), with_meta(shape=[0, 2]), with_meta(shape=[65, 2])):
            with self.subTest(part=bad), self.assertRaises(ValueError):
                wire.unpack(dict(body, parts=[bad]), SPACE, 2)

    def test_pack_rejects_wrong_type_or_layout(self):
        for x in (None, torch.ones(2), torch.zeros(1, 1, 1), torch.ones(1, 2).double(),
                  torch.zeros(0, 1), torch.zeros(1, 0), torch.zeros(65, 1), torch.eye(2).to_sparse()):
            with self.subTest(x=x), self.assertRaises(ValueError):
                wire.pack(SPACE, x)
        with self.assertRaises(ValueError):
            wire.pack("invalid space", torch.zeros(1, 1))

    def test_values_both_directions(self):
        body = wire.pack(SPACE, torch.zeros(1, 1))
        for value in (float("inf"), -float("inf"), float("nan"), 100_001.0, -100_001.0):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    wire.pack(SPACE, torch.tensor([[value]]))
                body["parts"][0]["bytes"] = encoded(struct.pack("<f", value))
                with self.assertRaises(ValueError):
                    wire.unpack(body, SPACE, 1)

    def test_preflight_before_encode_or_decode(self):
        # The base64 alone would fill MAX_BODY, leaving no room for JSON.
        body = wire.pack(SPACE, torch.zeros(1, 1))
        part = body["parts"][0]
        part["bytes"] = "A" * mp.MAX_BODY
        with patch.object(mp, "read_tensor", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                wire.unpack(body, SPACE, 1)
            part["meta"]["shape"] = [64, 768]
            with self.assertRaises(ValueError):
                wire.unpack(body, SPACE, 768)
        with patch.object(mp, "tensor_part", side_effect=AssertionError), self.assertRaises(ValueError):
            wire.pack(SPACE, torch.zeros(1).expand(64, 768))


if __name__ == "__main__":
    unittest.main()
