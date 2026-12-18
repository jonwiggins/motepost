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

from motepost import MotePost, MotePostError, pack_part, unpack_part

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
                "codec": "example/vector-v1", "model": "example-encoder",
                "revision": "test-1", "layer": "output",
                "dtype": "float32-le", "shape": [2],
            },
        )
        self.assertEqual(vector["bytes"], "AACAPgAAAL8")
        packet = self.client.seal(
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=BINARY)
    parser.add_argument("--offline", action="store_true")
    options = parser.parse_args()
    BINARY = options.binary.resolve()
    tests = ["Interop.test_offline"] if options.offline else ["Interop"]
    unittest.main(argv=[__file__, *tests], verbosity=2)
