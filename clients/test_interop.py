#!/usr/bin/env python3
"""Python → Node → Python, offline and through a disposable loopback relay."""

import argparse
import json
import struct
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from motepost import MotePost, MotePostError, MotePostPQ, pack_part, unpack_part

HERE = Path(__file__).resolve().parent
BINARY = HERE.parent / "bin" / "motepost"


class Interop(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="motepost interop ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.client = MotePost(self.root / "alice", BINARY)
        self.alice = self.client.init()
        self.home = self.root / "bob"
        self.bob = MotePost(self.home, BINARY).init()

    def test_offline(self):
        self.round_trip()

    def test_pq_offline(self):
        self.pq_round_trip()

    def test_loopback(self):
        boxes = self.root / "boxes"
        for name in ("alice", "bob"):
            subprocess.run(
                [BINARY, "mailbox", "--dir", boxes / name],
                check=True,
                stdout=subprocess.DEVNULL,
                timeout=10,
            )
        with subprocess.Popen(
            [BINARY, "relay", "--dir", boxes, "--listen", "127.0.0.1:0"],
            stdout=subprocess.PIPE,
        ) as server:
            # Bound the wait for the server's startup line.
            deadline = threading.Timer(10, server.kill)
            deadline.start()
            try:
                url = json.loads(server.stdout.readline())["url"]
                deadline.cancel()
                self.round_trip(url)
                self.pq_round_trip(url)
            finally:
                deadline.cancel()
                server.kill()

    def round_trip(self, url=None):
        part = pack_part(
            "application/octet-stream",
            bytes([251, 255, 0, 42]),
            {"shape": [4], "dtype": "u8"},
        )
        vector = pack_part(
            "application/octet-stream",
            struct.pack("<2f", 0.25, -0.5),
            {
                "codec": "example/vector-v1",
                "model": "example-encoder",
                "revision": "test-1",
                "layer": "output",
                "dtype": "float32-le",
                "shape": [2],
            },
        )
        self.assertEqual(vector["bytes"], "AACAPgAAAL8")
        self.assertEqual(self.client.address(), self.alice)
        packet, sent = self.client.seal_id(
            self.bob,
            {
                "text": "Probe\n世界 · scores 0.25, -0.5",
                "data": {"ok": True, "values": [0, None]},
                "parts": [part, vector],
            },
            ttl=60,
        )
        self.assertTrue(packet.startswith("mp1."))
        args = dict(
            home=str(self.home), binary=str(BINARY), alice=self.alice, bob=self.bob
        )
        if url:
            boxes = self.root / "boxes"
            self.client.relay(url, boxes / "bob/write.token").post(packet)
            args.update(
                url=url,
                read=str(boxes / "bob/read.token"),
                write=str(boxes / "alice/write.token"),
            )
        else:
            args.update(packet=packet)
        reply = json.loads(
            subprocess.check_output(
                ["node", HERE / "test_peer.mjs"],
                input=json.dumps(args).encode(),
                timeout=30,
            )
        )
        if url:
            inbox = self.client.relay(url, boxes / "alice/read.token")
            self.assertRegex(reply["handle"], r"^r_[0-9a-f]{32}$")
            self.assertEqual(inbox.list(), [reply["handle"]])
            incoming = inbox.fetch(reply["handle"])
        else:
            incoming = reply["packet"]
        msg = self.client.open(self.bob, incoming)
        self.assertEqual(reply["id"], sent)
        self.assertEqual(msg["id"], reply["sent"])
        self.assertEqual(msg["body"]["reply_to"], reply["id"])
        self.assertEqual(msg["body"]["text"], "Received ✓")
        self.assertEqual(unpack_part(msg["body"]["parts"][0]), bytes([42, 0, 255, 251]))
        with self.assertRaises(MotePostError) as caught:
            self.client.open(self.bob, incoming)
        self.assertEqual(caught.exception.code, "replay")
        self.assertEqual(self.client.read(self.bob, caught.exception.id), msg)
        if url:
            self.assertEqual(inbox.ack(reply["handle"]), reply["handle"])
            self.assertEqual(inbox.list(), [])

    def pq_round_trip(self, url=None):
        client = MotePostPQ(self.root / "alice", BINARY)
        alice = client.init()
        self.assertTrue(alice.startswith("mp2_"))
        self.assertFalse(hasattr(client, "read"))

        def node(**args):
            args.update(home=str(self.home), binary=str(BINARY), alice=alice)
            return json.loads(
                subprocess.check_output(
                    ["node", HERE / "test_pq_peer.mjs"],
                    input=json.dumps(args).encode(),
                    timeout=30,
                )
            )

        issued = node(issue=True)
        bob, offer = issued["bob"], issued["offer"]
        self.assertEqual(client.inspect(bob, offer)["peer"], alice)
        with self.assertRaises(MotePostError):
            client.inspect(self.bob, offer)  # Never fall back to the v1 address.
        path = self.root / "for-alice.json"
        path.write_text(json.dumps(offer), encoding="utf-8")
        body = {"text": "PQ probe ✓"}
        self.assertEqual(client.address(), alice)
        packet, sent = client.seal_id(bob, body, path, ttl=60)
        self.assertTrue(packet.startswith("mp2."))
        with self.assertRaises(MotePostError) as reused:
            client.seal(bob, body, path)
        self.assertEqual(reused.exception.code, "spent")

        reply_path = self.root / "for-bob.json"
        reply_path.write_text(json.dumps(client.offer(bob, 300)), encoding="utf-8")
        if url:
            boxes = self.root / "boxes"
            client.relay(url, boxes / "bob/write.token").post(packet)
            reply = node(
                offerFile=str(reply_path),
                url=url,
                read=str(boxes / "bob/read.token"),
                write=str(boxes / "alice/write.token"),
            )
            inbox = client.relay(url, boxes / "alice/read.token")
            self.assertEqual(inbox.list(), [reply["handle"]])
            incoming = inbox.fetch(reply["handle"])
        else:
            reply = node(offerFile=str(reply_path), packet=packet)
            incoming = reply["packet"]
        msg = client.open(bob, incoming)
        self.assertEqual(reply["id"], sent)
        self.assertEqual(msg["id"], reply["sent"])
        self.assertEqual(msg["body"], {"reply_to": reply["id"], "data": {"ok": True}})
        with self.assertRaises(MotePostError) as reused:
            client.open(bob, incoming)
        self.assertEqual(reused.exception.code, "spent")
        if url:
            self.assertEqual(inbox.ack(reply["handle"]), reply["handle"])
        unused = client.offer(bob)["id"]
        self.assertEqual(client.forget(unused), unused)
        self.assertEqual(client.prune(), 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=BINARY)
    parser.add_argument("--offline", action="store_true")
    options = parser.parse_args()
    BINARY = options.binary.resolve()
    tests = (
        ["Interop.test_offline", "Interop.test_pq_offline"]
        if options.offline
        else ["Interop"]
    )
    unittest.main(argv=[__file__, *tests], verbosity=2)
