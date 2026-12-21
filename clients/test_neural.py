"""Offline CLI integration. Run python3 clients/test_neural.py BINARY [OTHER_BINARY]."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from .motepost import MotePost
    from . import motepost_neural as neural
else:
    from motepost import MotePost
    import motepost_neural as neural

CLI = Path(__file__).resolve().with_name("motepost_neural.py")
FIRST = SECOND = CLI.parents[1] / "bin" / "motepost"
HALF = {"space": "example/encoder@1#mean", "kind": "embedding", "dtype": "float16", "shape": [4]}
SINGLE = dict(HALF, dtype="float32")
SAMPLE = {"text": "Four scores ✓", "profile": HALF, "values": [0.25, -0.5, 1, 0]}


class Rejected(Exception):
    """A structured failure with no output on stdout."""


class Neural(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="motepost neural ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a = MotePost(self.root / "alice", FIRST)
        self.b = MotePost(self.root / "bob", SECOND)
        self.alice, self.bob = self.a.init(), self.b.init()
        self.policy(self.a, self.bob, receive=[SINGLE, HALF])
        self.policy(self.b, self.alice, send=[HALF, SINGLE])

    def policy(self, client, peer, send=(), receive=()):
        path = Path(client.home) / "policy.json"
        path.write_text(json.dumps(dict(peer=peer, send=send, receive=receive)), encoding="utf-8")
        path.chmod(0o600)

    def cli(self, client, command, *flags, data=""):
        args = [sys.executable, "-B", CLI, "--binary", client.binary]
        if command not in ("demo", "describe"):
            args += ["--home", client.home, "--policy", Path(client.home) / "policy.json"]
        if isinstance(data, dict):
            data = json.dumps(data)
        proc = subprocess.run(
            [*args, command, *flags],
            input=data.encode(),
            capture_output=True,
            cwd=self.root,
            env={**os.environ, "MOTEPOST_HOME": str(self.root / "unused")},
            timeout=30,
        )
        if proc.returncode:
            self.assertEqual(proc.stdout, b"")
            code = json.loads(proc.stderr)["error"]["code"]
            self.assertRegex(code, r"^[a-z][a-z0-9_]+$")
            raise Rejected(code)
        if command in ("offer", "reply") and "--json" not in flags:
            self.assertRegex(proc.stdout, rb"^mp1\.[A-Za-z0-9_-]+\r?\n?$")
            return proc.stdout.decode("ascii").strip()
        return json.loads(proc.stdout)

    def negotiate(self):
        packet = self.cli(self.a, "offer", "--ttl", "300")
        offer = self.cli(self.b, "inspect", data=packet)
        self.assertRegex(offer["id"], r"^[0-9a-f]{32}$")
        self.assertEqual((offer["mode"], offer["profile"]), ("tensor", HALF))
        return offer["id"]

    def test_demo(self):
        self.assertIs(self.cli(self.a, "demo")["ok"], True)
        self.assertFalse((self.root / "unused").exists())

    def test_described_policies_and_reply(self):
        info = self.cli(self.a, "describe")
        receiver = dict(info["receiver_policy"], peer=self.bob)
        sender = dict(info["sender_policy"], peer=self.alice)
        self.policy(self.a, **receiver)
        self.policy(self.b, **sender)
        oid = self.negotiate()
        reply = self.cli(self.b, "reply", "--id", oid, data=info["reply_example"])
        got = self.cli(self.a, "receive", data=reply)
        self.assertEqual({k: got[k] for k in info["reply_example"]}, info["reply_example"])

    def test_sender_preference_replay_and_recovery(self):
        oid = self.negotiate()
        self.assertEqual(self.cli(self.b, "inspect", "--id", oid)["profile"], HALF)
        with self.assertRaisesRegex(Rejected, "^unsupported_profile$"):
            self.cli(self.b, "reply", "--id", oid, data=dict(SAMPLE, profile=SINGLE))
        packet = self.cli(self.b, "reply", "--id", oid, data=SAMPLE)
        # A host may already have opened the packet before handing it to the helper.
        message = self.a.open(self.bob, packet)
        self.assertEqual(message["body"]["reply_to"], oid)
        with self.assertRaisesRegex(Rejected, "^replay$"):
            self.cli(self.a, "receive", data=packet)
        got = self.cli(self.a, "receive", "--id", message["id"])
        self.assertEqual(got["id"], message["id"])
        self.assertEqual(got["mode"], "tensor")
        self.assertEqual({key: got[key] for key in SAMPLE}, SAMPLE)
        self.assertNotEqual(got["id"], oid)
        with self.assertRaisesRegex(Rejected, "^unknown_or_used_offer$"):
            self.cli(self.a, "receive", "--id", got["id"])
        self.assertEqual(self.cli(self.a, "recover", "--id", got["id"]), got)
        self.policy(self.a, self.bob, receive=[])
        with self.assertRaisesRegex(Rejected, "^unsupported_profile$"):
            self.cli(self.a, "recover", "--id", got["id"])

    def test_text_in_reverse_direction(self):
        # Same byte count but a different shape. Do not silently reshape.
        self.policy(self.b, self.alice, receive=[dict(HALF, shape=[2, 2])])
        self.policy(self.a, self.bob, send=[HALF])
        offer = self.cli(self.a, "inspect", data=self.cli(self.b, "offer"))
        self.assertEqual((offer["mode"], offer["profile"]), ("text", None))
        with self.assertRaisesRegex(Rejected, "^unsupported_profile$"):
            self.cli(self.a, "reply", "--id", offer["id"], data=SAMPLE)
        text = "No shared layout. 文字だけ"
        packet = self.cli(self.a, "reply", "--id", offer["id"], data={"text": text})
        got = self.cli(self.b, "receive", data=packet)
        self.assertEqual((got["mode"], got["text"]), ("text", text))
        self.assertIsNone(got["profile"])
        self.assertIsNone(got["values"])

    def test_wrong_peer(self):
        packet = self.cli(self.a, "offer")
        stranger = MotePost(self.root / "charlie", SECOND).init()
        self.policy(self.b, stranger, send=[HALF])
        with self.assertRaisesRegex(Rejected, "^invalid_packet$"):
            self.cli(self.b, "inspect", data=packet)
        self.policy(self.b, self.alice, send=[HALF])
        self.assertEqual(self.cli(self.b, "inspect", data=packet)["profile"], HALF)

    def test_revoked_profile(self):
        oid = self.negotiate()
        packet = self.cli(self.b, "reply", "--id", oid, data=SAMPLE)
        self.policy(self.a, self.bob, receive=[SINGLE])
        with self.assertRaisesRegex(Rejected, "^unsupported_profile$"):
            self.cli(self.a, "receive", data=packet)
        # Declining a tensor must leave room for a legitimate text reply.
        text = self.cli(self.b, "reply", "--id", oid, data={"text": "Summary only."})
        self.assertEqual(self.cli(self.a, "receive", data=text)["mode"], "text")

    def test_distinct_replies_race_for_one_offer(self):
        # Distinct signed replies, so packet replay checks alone cannot suffice.
        oid = self.negotiate()
        packets = [
            self.cli(self.b, "reply", "--id", oid, data=dict(SAMPLE, text=t))
            for t in ("first", "second")
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.cli, self.a, "receive", data=p) for p in packets]
        wins = [j.result() for j in jobs if not j.exception()]
        self.assertEqual(len(wins), 1, [j.exception() for j in jobs])
        failure = next(j.exception() for j in jobs if j.exception())
        self.assertIsInstance(failure, Rejected)
        self.assertEqual(str(failure), "unknown_or_used_offer")
        self.assertIn(wins[0]["text"], ("first", "second"))

    def test_binding_and_explicit_recovery(self):
        offer = self.cli(self.a, "offer", "--json")
        inspected = self.cli(self.b, "inspect", data=offer["packet"])
        self.assertEqual(inspected["until"], offer["until"])
        oid = inspected["id"]
        if "--format" in self.a._run("describe")["commands"]["seal"]["flags"]:
            self.assertEqual(offer["id"], oid)
        else:
            self.assertIsNone(offer["id"])
        data = {"type": neural.REPLY, "challenge": offer["challenge"]}
        body = {"text": "Summary only.", "reply_to": oid, "data": data}
        bad = [
            dict(body, data=dict(data, challenge="0" * 32)),
            dict(body, data=dict(data, unexpected=True)),
            dict(body, parts=[neural.pack(dict(HALF, space="other"), SAMPLE["values"])]),
        ]
        if offer["id"] is not None:
            bad.append(dict(body, reply_to="0" * 32))
        for malformed in bad:
            with self.assertRaises(Rejected):
                self.cli(self.a, "receive", data=self.b.seal(self.alice, malformed))
        packet = self.b.seal(self.alice, body)
        got = self.cli(self.a, "receive", data=packet)
        self.assertEqual(got["challenge"], offer["challenge"])
        with self.assertRaisesRegex(Rejected, "^replay$"):
            self.cli(self.a, "receive", data=packet)
        self.assertEqual(self.cli(self.a, "recover", "--id", got["id"]), got)
        other = self.a.open(self.bob, self.b.seal(self.alice, body))
        with self.assertRaisesRegex(Rejected, "^not_winning_reply$"):
            self.cli(self.a, "recover", "--id", other["id"])

    def test_expiry_and_replacement(self):
        receiver = neural.TensorExchange(self.a, {"peer": self.bob, "receive": [HALF], "send": []})
        sender = neural.TensorExchange(self.b, {"peer": self.alice, "receive": [], "send": [HALF]})
        with patch.object(neural, "MAX_PENDING", 1):
            offer = receiver.offer(as_json=True)
            with self.assertRaisesRegex(neural.NegotiationError, "too_many_offers"):
                receiver.offer()
            oid = sender.inspect(offer["packet"])["id"]
            reply = sender.reply(oid, SAMPLE)
            with patch.object(neural.time, "time", return_value=offer["until"]):
                with self.assertRaisesRegex(neural.NegotiationError, "expired_offer"):
                    sender.reply(oid, SAMPLE)
                with self.assertRaisesRegex(neural.NegotiationError, "expired_offer"):
                    receiver.receive(reply)
                self.assertTrue(receiver.offer().startswith("mp1."))

    def test_reject_invalid_offers_and_config(self):
        offer = self.cli(self.a, "offer")
        body = self.b.open(self.alice, offer)["body"]
        for fields in (
            {"profiles": [HALF, HALF]},
            {"type": "other"},
            {"until": True},
            {"profiles": [dict(HALF, decoder="untrusted")]},
            {"challenge": ""},
        ):
            malformed = dict(body, data=dict(body["data"], **fields))
            with self.assertRaises(Rejected):
                self.cli(self.b, "inspect", data=self.a.seal(self.bob, malformed))
        with self.assertRaisesRegex(Rejected, "^duplicate_key$"):
            self.cli(self.b, "reply", "--id", "0" * 32, data='{"text":"a","text":"b"}')
        self.policy(self.a, "mp2_" + self.bob[4:])
        with self.assertRaisesRegex(Rejected, "^invalid_policy$"):
            self.cli(self.a, "offer")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("other_binary", type=Path, nargs="?")
    args = parser.parse_args()
    FIRST, SECOND = args.binary.resolve(), (args.other_binary or args.binary).resolve()
    unittest.main(argv=[__file__], verbosity=2)
