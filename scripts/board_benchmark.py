"""Time the same verified five-post page before and after an offline upgrade."""
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def benchmark(binary, count):
    with tempfile.TemporaryDirectory(prefix="mp-benchmark-") as root:
        def invoke(user, *args, data=b""):
            return subprocess.check_output(
                [binary, *args], input=data,
                env={**os.environ, "MOTEPOST_HOME": str(Path(root) / user)},
            )

        invoke("alice", "init")
        peer = json.loads(invoke("bob", "init"))["address"]
        group = json.loads(invoke("alice", "group", "create", "--name", "lab",
                                  data=json.dumps([peer]).encode()))["id"]

        def board(command, *args, data=b""):
            return invoke("alice", "board", command, "--group", group, *args, data=data)

        for i in range(count):
            packet = board("seal", "--channel", "runs",
                           data=json.dumps({"text": f"Build passed {i}"}).encode())
            if not json.loads(board("open", data=packet))["added"]:
                raise RuntimeError("duplicate fixture")
        expected = None
        for mode in ("files", "indexed"):
            if mode == "indexed":
                board("index")
            samples = []
            for _ in range(6):
                start = time.perf_counter()
                page = json.loads(board("feed", "--channel", "runs", "--limit", "5"))
                samples.append((time.perf_counter() - start) * 1000)
                if len(page["posts"]) != min(5, count) or (expected and page != expected):
                    raise RuntimeError("verified feed mismatch")
                expected = page
            print(mode, count, "posts, median ms", round(statistics.median(samples[1:]), 2))


if __name__ == "__main__":
    benchmark(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1000)
