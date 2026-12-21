"""Optional, offline tensor negotiation over classic v1. See docs/neuralese.md."""

import argparse
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import time

if __package__:
    from .motepost import MotePost, MotePostError
    from .neural_profiles import NegotiationError, choose, pack, profile, profiles, unpack
else:
    from motepost import MotePost, MotePostError
    from neural_profiles import NegotiationError, choose, pack, profile, profiles, unpack

OFFER = "motepost.tensor.offer/1"
REPLY = "motepost.tensor.reply/1"
MAX_TTL = 3600
MAX_PENDING = 128
EXAMPLE = {"space": "example/encoder@1#mean", "kind": "embedding", "dtype": "float16", "shape": [4]}


def _id(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value)


def _fields(obj, *keys):
    return isinstance(obj, dict) and obj.keys() == set(keys)


def _content(body, tag):
    data = body.get("data")
    if (
        not isinstance(body.get("text"), str)
        or not body["text"].strip()
        or not isinstance(data, dict)
        or data.get("type") != tag
        or not _id(data.get("challenge"))
    ):
        raise NegotiationError("invalid_message")
    return data


@contextmanager
def _pending(home):
    """One writer at a time, including across restarts and separate CLI processes."""
    path = Path(home) / "neural.sqlite3"
    try:
        path.touch(mode=0o600, exist_ok=False)
    except FileExistsError:
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode) or (os.name != "nt" and mode & 0o077):
            raise NegotiationError("private_state_required") from None
    with closing(sqlite3.connect(str(path))) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS pending (
            challenge TEXT PRIMARY KEY, local TEXT, peer TEXT, deadline INTEGER,
            offer_id TEXT, advertised TEXT, winner TEXT)""")
        yield db


class TensorExchange:
    """The host supplies a local MotePost client and a trusted policy for one peer."""

    def __init__(self, client, policy):
        if (
            not _fields(policy, "peer", "send", "receive")
            or not isinstance(policy["peer"], str)
            or not re.fullmatch(r"mp1_[a-zA-Z0-9_-]{86}", policy["peer"])
        ):
            raise NegotiationError("invalid_policy")
        self.client = client
        self.peer = policy["peer"]
        self.send = profiles(policy["send"])
        self.accept = profiles(policy["receive"])

    def offer(self, ttl=300, *, as_json=False):
        """Persist the one-use challenge before returning the packet."""
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise NegotiationError("invalid_ttl")
        client = self.client
        if not (Path(client.home) / "identity.key").is_file():
            raise NegotiationError("missing_identity")
        commands = client._run("describe")["commands"]
        # 0.2 init returns the existing address. 0.3 also has a read-only command.
        local = client._run("address")["address"] if "address" in commands else client.init()
        data = {
            "type": OFFER,
            "challenge": secrets.token_hex(16),
            "until": int(time.time()) + ttl,
            "profiles": self.accept,
        }
        body = {"text": "I can receive one matching tensor or a text summary.", "data": data}
        # Only 0.3 can report the signed message ID at seal time.
        if "--format" in commands["seal"]["flags"]:
            sealed = client._run(
                "seal",
                "--to",
                self.peer,
                "--ttl",
                str(ttl),
                "--format",
                "json",
                payload=json.dumps(body),
            )
            packet, offer_id = sealed["packet"], sealed["message_id"]
            if not _id(offer_id):
                raise NegotiationError("client_output")
        else:
            packet, offer_id = client.seal(self.peer, body, ttl), None
        with _pending(client.home) as db:
            now = int(time.time())
            if data["until"] <= now:
                raise NegotiationError("expired_offer")
            db.execute("DELETE FROM pending WHERE deadline <= ?", (now,))
            count = db.execute("SELECT count(*) FROM pending WHERE winner IS NULL")
            if count.fetchone()[0] >= MAX_PENDING:
                raise NegotiationError("too_many_offers")
            db.execute(
                "INSERT INTO pending VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (
                    data["challenge"],
                    local,
                    self.peer,
                    data["until"],
                    offer_id,
                    json.dumps(self.accept),
                ),
            )
        if as_json:
            return {
                "packet": packet,
                "id": offer_id,
                "challenge": data["challenge"],
                "until": data["until"],
            }
        return packet

    def _verified(self, packet, message_id):
        if message_id is None and isinstance(packet, str):
            return self.client.open(self.peer, packet)
        if packet is None and _id(message_id):
            return self.client.read(self.peer, message_id)
        raise NegotiationError("expected_packet_or_id")

    def _selection(self, message):
        body = message["body"]
        data = _content(body, OFFER)
        if (
            not _fields(body, "text", "data")
            or not _fields(data, "type", "challenge", "profiles", "until")
            or type(data["until"]) is not int
            or not message["created"] < data["until"] <= message["expires"]
            or data["until"] - message["created"] > MAX_TTL
        ):
            raise NegotiationError("invalid_offer")
        if data["until"] <= int(time.time()):
            raise NegotiationError("expired_offer")
        return choose(self.send, data["profiles"])

    def inspect(self, packet=None, *, message_id=None):
        message = self._verified(packet, message_id)
        spec = self._selection(message)
        return {
            "id": message["id"],
            "until": message["body"]["data"]["until"],
            "profile": spec,
            "mode": "tensor" if spec else "text",
        }

    def reply(self, message_id, response):
        """Recheck the verified offer against local policy. Text alone always works."""
        message = self._verified(None, message_id)
        selected = self._selection(message)
        data = message["body"]["data"]
        if (
            not isinstance(response, dict)
            or not isinstance(response.get("text"), str)
            or not response["text"].strip()
        ):
            raise NegotiationError("missing_summary")
        body = {
            "text": response["text"],
            "reply_to": message["id"],
            "data": {"type": REPLY, "challenge": data["challenge"]},
        }
        if _fields(response, "text", "profile", "values"):
            if profile(response["profile"]) != selected:
                raise NegotiationError("unsupported_profile")
            body["parts"] = [pack(selected, response["values"])]
        elif not _fields(response, "text"):
            raise NegotiationError("invalid_response")
        ttl = data["until"] - int(time.time())
        if ttl <= 0:
            raise NegotiationError("expired_offer")
        return self.client.seal(self.peer, body, ttl)

    def receive(self, packet=None, *, message_id=None):
        """Only a valid response for this local identity and peer consumes the offer."""
        return self._result(self._verified(packet, message_id), recover=False)

    def recover(self, message_id):
        """Re-read only a previously selected winner, rechecking the current policy."""
        return self._result(self._verified(None, message_id), recover=True)

    def _result(self, message, recover):
        body = message["body"]
        data = _content(body, REPLY)
        if (
            not _fields(data, "type", "challenge")
            or not _id(body.get("reply_to"))
            or body.keys() - {"text", "reply_to", "data", "parts"}
        ):
            raise NegotiationError("invalid_reply")
        key = (data["challenge"], message["to"], self.peer)
        with _pending(self.client.home) as db:
            row = db.execute(
                """SELECT deadline, offer_id, advertised, winner FROM pending
                WHERE challenge = ? AND local = ? AND peer = ?""",
                key,
            ).fetchone()
            if row is None or (not recover and row[3] is not None):
                raise NegotiationError("unknown_or_used_offer")
            deadline, offer_id, advertised, winner = row
            if recover and winner != message["id"]:
                raise NegotiationError("not_winning_reply")
            if deadline <= int(time.time()):
                raise NegotiationError("expired_offer")
            if offer_id is not None and body["reply_to"] != offer_id:
                raise NegotiationError("wrong_offer")
            spec = values = None
            if "parts" in body:
                parts = body["parts"]
                if not isinstance(parts, list) or len(parts) != 1:
                    raise NegotiationError("invalid_reply")
                allowed = [p for p in profiles(json.loads(advertised)) if p in self.accept]
                spec, values = unpack(parts[0], allowed)
            if int(time.time()) >= min(deadline, message["expires"]):
                raise NegotiationError("expired_offer")
            if not recover:
                db.execute(
                    "UPDATE pending SET winner = ? WHERE challenge = ?", (message["id"], key[0])
                )
        return {
            "id": message["id"],
            "challenge": key[0],
            "mode": "tensor" if spec else "text",
            "text": body["text"],
            "profile": spec,
            "values": values,
        }


def demo(binary):
    """Two disposable identities, one exact match, then incompatible spaces."""
    with tempfile.TemporaryDirectory() as root:
        a, b = (MotePost(Path(root) / name, binary) for name in ("a", "b"))
        alice, bob = a.init(), b.init()
        choices = [EXAMPLE, dict(EXAMPLE, dtype="float32")]
        receiver = TensorExchange(a, {"peer": bob, "send": [], "receive": choices[::-1]})
        sender = TensorExchange(b, {"peer": alice, "send": choices, "receive": []})
        match = sender.inspect(receiver.offer())
        values = [0.25, -0.5, 0.75, 1.0]
        packet = sender.reply(
            match["id"],
            {"text": "Four synthetic embedding values.", "profile": EXAMPLE, "values": values},
        )
        result = receiver.receive(packet)
        other = TensorExchange(
            b, {"peer": alice, "send": [dict(EXAMPLE, space="other@1")], "receive": []}
        )
        miss = other.inspect(receiver.offer())
        fallback = receiver.receive(other.reply(miss["id"], {"text": "Different encoders."}))
        if (
            match["profile"] != EXAMPLE
            or result["values"] != values
            or miss["mode"] != "text"
            or fallback["mode"] != "text"
        ):
            raise NegotiationError("demo_failed")
        return {
            "ok": True,
            "network": False,
            "profile": result["profile"],
            "values": result["values"],
            "fallback": fallback["mode"],
        }


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise NegotiationError("duplicate_key")
    return obj


def _input(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise NegotiationError("input_too_large")
    return data.decode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="motepost")
    parser.add_argument("--home", default=os.getenv("MOTEPOST_HOME"))
    parser.add_argument("--policy", help="Trusted local JSON policy for this peer")
    cmds = parser.add_subparsers(dest="command", required=True)
    cmds.add_parser("describe", help="Print the interface without reading any keys")
    cmds.add_parser("demo", help="Run a local exchange using temporary homes")
    offer = cmds.add_parser("offer", help="Advertise receive profiles")
    offer.add_argument("--ttl", type=int, default=300)
    offer.add_argument(
        "--json", action="store_true", help="Include the local challenge and deadline"
    )
    for name in ("inspect", "reply", "receive", "recover"):
        cmds.add_parser(name).add_argument(
            "--id",
            required=name in ("reply", "recover"),
            help="Reverify an inbox message by signed ID",
        )
    args = parser.parse_args()
    if args.command == "describe":
        return {
            "wire": "mp1",
            "offer": OFFER,
            "reply": REPLY,
            "receiver_policy": {"peer": "PINNED_SENDER_MP1", "send": [], "receive": [EXAMPLE]},
            "sender_policy": {"peer": "PINNED_RECEIVER_MP1", "send": [EXAMPLE], "receive": []},
            "reply_example": {
                "text": "Four synthetic embedding values.",
                "profile": EXAMPLE,
                "values": [0.25, -0.5, 0.75, 1.0],
            },
            "usage": "--home DIR --policy FILE COMMAND",
            "commands": {
                "offer": "[--ttl SECONDS] -> packet. With --json -> packet, id, challenge, until",
                "inspect": "packet on stdin or --id HEX -> id, until, mode, profile",
                "reply": "--id HEX and {text} or {text,profile,values} on stdin -> packet",
                "receive": "packet on stdin or --id HEX -> id, challenge, mode, text, profile, values",
                "recover": "--id HEX -> previously accepted result for this reply ID",
            },
            "guide": "docs/neuralese.md",
        }
    if args.command == "demo":
        return demo(args.binary)
    if not args.home or not args.policy:
        raise NegotiationError("home_and_policy_required")
    with open(args.policy, "rb") as stream:
        policy = json.loads(_input(stream, 32768), object_pairs_hook=_unique)
    exchange = TensorExchange(MotePost(args.home, args.binary), policy)
    if args.command == "offer":
        return exchange.offer(args.ttl, as_json=args.json)
    if args.command == "recover":
        return exchange.recover(args.id)
    if args.command == "reply":
        response = json.loads(_input(sys.stdin.buffer, 4 * 1024 * 1024), object_pairs_hook=_unique)
        return exchange.reply(args.id, response)
    packet = None if args.id is not None else _input(sys.stdin.buffer, 524288 + 2)
    action = exchange.inspect if args.command == "inspect" else exchange.receive
    return action(packet, message_id=args.id)


if __name__ == "__main__":
    try:
        output = main()
        print(output if isinstance(output, str) else json.dumps(output, allow_nan=False))
    except (
        MotePostError,
        NegotiationError,
        OSError,
        sqlite3.Error,
        ValueError,
        RecursionError,
    ) as exc:
        error = {"code": getattr(exc, "code", "invalid_input")}
        if isinstance(exc, (OSError, sqlite3.Error)):
            error["code"] = "local_io_error"
        if isinstance(exc, MotePostError) and exc.id:
            error["id"] = exc.id
        print(json.dumps({"error": error}), file=sys.stderr)
        sys.exit(1)
