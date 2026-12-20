"""Host-side private control pipe to a second Python interpreter."""

from pathlib import Path
import subprocess
import sys

from networks import EXACT, LARGE, LAST, SMALL, WIDTH, output_space
from wire import mp, pack, unpack


class Channel:
    def __init__(self, cache, adapter=None):
        self.who = mp.Identity.generate()
        self.name = SMALL if adapter is None else LARGE
        self.source = EXACT if adapter is None else LAST
        self.cmd = [sys.executable, "-I", "-B", str(Path(__file__).with_name("receiver.py")),
                    str(cache), self.who.address]
        if adapter is not None:
            self.cmd += ["--adapter", str(adapter)]

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.peer = self._read()
            if not mp.valid_address(self.peer):
                raise ValueError("Bad local receiver pin")
            return self
        except BaseException:
            self._close()
            raise

    def _read(self):
        line = self.proc.stdout.readline(524289)
        if len(line) > 524288 or not line.endswith(b"\n"):
            raise RuntimeError("Receiver ended or returned a malformed frame")
        return line[:-1].decode("ascii")

    def exchange(self, state):
        packet, signed_id = self.who.seal_id(self.peer, pack(self.source, state), ttl=300)
        self.proc.stdin.write(packet.encode("ascii") + b"\n")
        self.proc.stdin.flush()
        reply = self._read()
        body = self.who.open(self.peer, reply)["body"]
        if body.pop("reply_to", None) != signed_id:
            raise ValueError("Unrelated reply")
        data = body.pop("data", None)
        if (type(data) is not dict or set(data) != {"next_token"}
                or type(data["next_token"]) is not int):
            raise ValueError("Expected a token prediction")
        readout = unpack(body, output_space(self.name), WIDTH[self.name], rows=1)
        return readout, data["next_token"], len(packet), len(reply)

    def _close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        finally:
            self.proc.stdout.close()

    def __exit__(self, kind, value, trace):
        self._close()
        if kind is None and self.proc.returncode:
            raise RuntimeError(f"Receiver exited with code {self.proc.returncode}")
