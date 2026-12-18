"""Synchronous MotePost client. Only the local CLI handles private keys."""

import base64
import json
import os
import subprocess


class MotePostError(Exception):
    def __init__(self, code, message, message_id=None):
        super().__init__(message)
        self.code = code
        self.id = message_id


def pack_part(media_type, content, meta=None):
    """Convert bytes to a JSON part. Include fallback text in the enclosing body."""
    encoded = base64.urlsafe_b64encode(content).rstrip(b"=").decode("ascii")
    part = {"type": media_type, "bytes": encoded}
    if meta is not None:
        part["meta"] = meta
    return part


def unpack_part(part):
    """Decode only the bytes. The caller decides which formats it understands."""
    value = part["bytes"]
    raw = base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValueError("Noncanonical base64url")
    return raw


class MotePost:
    def __init__(self, home, binary="motepost"):
        self.home = os.fspath(home)
        if not self.home:
            raise ValueError("Expected a private home directory")
        self.binary = os.fspath(binary)

    def _run(self, *args, payload="", packet=False):
        try:
            proc = subprocess.run(
                [self.binary, *args],
                env={**os.environ, "MOTEPOST_HOME": self.home},
                input=payload.encode("utf-8"),
                capture_output=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise MotePostError("client_timeout", "CLI timed out") from None
        except OSError:
            raise MotePostError("client_exec", "Could not run CLI") from None

        if proc.returncode:
            try:
                error = json.loads(proc.stderr)["error"]
                if isinstance(error["code"], str) and isinstance(error["message"], str):
                    raise MotePostError(
                        error["code"], error["message"], error.get("id")
                    )
            except (ValueError, KeyError, TypeError):
                pass
            raise MotePostError("client_error", "CLI failed without a structured error")
        try:
            if packet:
                return proc.stdout.decode("ascii").rstrip("\r\n")
            return json.loads(proc.stdout)
        except ValueError:
            raise MotePostError("client_output", "Malformed CLI output") from None

    def init(self):
        return self._run("init")["address"]

    def seal(self, to, body, ttl=None):
        flags = [] if ttl is None else ["--ttl", str(ttl)]
        payload = json.dumps(
            body, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )
        return self._run("seal", "--to", to, *flags, payload=payload, packet=True)

    def open(self, sender, packet):
        return self._run("open", "--from", sender, payload=packet)

    def read(self, sender, message_id):
        return self._run("read", "--from", sender, "--id", message_id)

    def relay(self, url, token_file):
        return _Relay(self, url, token_file)


class _Relay:
    def __init__(self, client, url, token_file):
        self._run = client._run
        self._flags = ("--url", url, "--token-file", os.fspath(token_file))

    def post(self, packet):
        return self._run("post", *self._flags, payload=packet)["id"]

    def list(self):
        return self._run("list", *self._flags)["ids"]

    def fetch(self, relay_id):
        return self._run("fetch", *self._flags, "--id", relay_id, packet=True)

    def ack(self, relay_id):
        return self._run("ack", *self._flags, "--id", relay_id)["acked"]
