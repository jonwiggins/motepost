"""References sent as vectors in sealed packets, and how well a receiver resolves them.

  python3 references.py --space hash
  python3 references.py --space endpoint --cache vectors.json
  python3 references.py --space endpoint --receiver minilm --cache vectors.json

The sender holds one revision of this repository and the receiver another. The sender never
sends a name: each packet carries a probe row and one row per function. The receiver opens
the packet, checks that it holds the space, finds the nearest function in its own revision
and answers in a sealed reply. Needs the full git history of this repository.
"""
import argparse
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import vecref
from encoders import ENCODERS, PROBE, Cached, cosine
from wire import mp, read_rows, rows_part

REPO = HERE.parents[1]
MINE = "3a05b2dc54700555644dd8392a1dcc74d8275517"       # the sender's revision: the parent of the 0.3 work
THEIRS, RELEASED = "v0.3.0-alpha.1", "v0.2.0-alpha.1"
GO = ["packet.go", "inbox.go", "body.go", "internal/relay/server.go", "internal/relay/client.go",
      "cmd/motepost/content.go", "cmd/motepost/bridge.go", "pq_store.go"]
PY = ["clients/motepost_portable.py", "clients/motepost_wait.py"]
BATCH = 100
# A Go function, the Python functions that do the same job, and one sentence that says what it does.
PAIRS = [
    ("Identity.SealID", {"Identity.seal_id"}, "Sign a message body for one recipient and encrypt it, returning the packet together with the new message identifier."),
    ("Identity.Verify", {"Identity.verify", "Identity._verify"}, "Decrypt a packet, check the sender's signature and that it is addressed to this identity, and reject it if it has expired or is dated in the future."),
    ("Inbox.Accept", {"Inbox.open"}, "Verify an incoming packet and store it under its identifier so that the same message cannot be accepted twice."),
    ("Inbox.Read", {"Inbox.read"}, "Load a stored message by its identifier and verify it again before returning it."),
    ("Inbox.Prune", {"Inbox.prune"}, "Delete stored messages from one sender that expired some minutes ago and count how many were removed."),
    ("parseAddress", {"_parse_address", "_address_keys"}, "Split a public address string into its signing key and its encryption key and refuse malformed ones."),
    ("ValidID", {"valid_id"}, "Check that a message identifier is exactly 32 lowercase hexadecimal characters."),
    ("ValidAddress", {"valid_address"}, "Report whether a string is a well-formed public address."),
    ("weak", {"_weak"}, "Detect a low-order or otherwise weak public encryption key."),
    ("publish", {"_publish"}, "Write a file under a temporary name and link it into place so that an existing file is never overwritten."),
    ("syncDir", {"_sync_dir"}, "Flush a directory to disk so that a newly created entry survives a crash."),
    ("private", {"_private"}, "Check that a file or directory is owned by this user and not accessible to anyone else."),
    ("stale", {"_stale"}, "Decide from a file's modification time whether it is older than the longest possible message lifetime."),
    ("Client.Post", {"Relay.post"}, "Upload one sealed packet to the mailbox server and return the handle the server assigned."),
    ("Client.List", {"Relay.list"}, "Ask the mailbox server for the handles of queued packets."),
    ("Client.Fetch", {"Relay.fetch"}, "Download one queued packet from the mailbox server by its handle."),
    ("Client.Ack", {"Relay.ack"}, "Tell the mailbox server to delete one queued packet."),
    ("Client.request", {"Relay._request"}, "Send one HTTP request with a bearer token and map the status code to an error category."),
    ("Part.tensor", {"_check_tensor"}, "Validate a dense array attachment: its element type, its shape, and that the byte count matches."),
    ("NewTensor", {"tensor_part"}, "Build an attachment that carries a numeric array with its element type and shape."),
    ("Part.Tensor", {"read_tensor"}, "Return the array's element type, shape and raw bytes from an attachment."),
    ("parseBody", {"_check_body", "_parse_body"}, "Check the structure of a message body: its text, data, attachments and reply reference."),
    ("validBody", {"valid_body"}, "Report whether bytes are an acceptable message body."),
    ("decode", {"_b64u_decode"}, "Decode unpadded base64url text strictly."),
]


def git(*args):
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=True).stdout.decode()


def at(revision, paths):
    """The functions of some files as they stand at a revision."""
    out = []
    for path in paths:
        try:
            text = git("show", "%s:%s" % (revision, path))
        except subprocess.CalledProcessError:
            continue
        out += [{"file": path, "name": name, "body": body} for name, body in vecref.functions(path, text)]
    return out


class Peer:
    def __init__(self, encoder):
        self.who, self.encoder = mp.Identity.generate(), encoder


class Bridge:
    """Two encoders joined by anchor texts that both sides hold. The sender mails its anchor rows once."""

    def __init__(self, sender, receiver, anchors, kind):
        import numpy as np
        self.np, self.kind, self.space = np, kind, sender.encoder.space
        theirs = []
        for i in range(0, len(anchors), BATCH):
            body = {"text": "Anchor rows in my space, in the agreed order.", "parts": [rows_part(sender.encoder.embed(anchors[i:i + BATCH]), self.space, kind="anchors")]}
            opened = receiver.who.open(sender.who.address, sender.who.seal(receiver.who.address, body))
            theirs += read_rows(opened["body"]["parts"][0], self.space)
        self.theirs, self.mine = np.asarray(theirs), np.asarray(receiver.encoder.embed(anchors))
        if kind == "fitted":
            a = self.theirs
            self.map = np.linalg.solve(a.T @ a + 0.1 * np.eye(a.shape[1]), a.T @ self.mine)

    def translate(self, rows, candidates):
        np = self.np
        rows, candidates = np.asarray(rows), np.asarray(candidates)
        if self.kind == "fitted":
            return (rows @ self.map).tolist(), candidates.tolist()

        def relative(x, anchors):
            # Coordinates are cosines to the anchors, centred and scaled with each side's own anchor statistics.
            own = anchors @ anchors.T
            return ((x @ anchors.T) - own.mean(0)) / own.std(0)
        return relative(rows, self.theirs).tolist(), relative(candidates, self.mine).tolist()


def ask(sender, receiver, texts, candidates, bridge=None, top=3):
    """Send the texts as rows, let the receiver resolve them, and return its sealed answer as the sender reads it."""
    matches, packet_bytes = [], 0
    mine = None
    for i in range(0, len(texts), BATCH - 1):
        rows = sender.encoder.embed([PROBE] + texts[i:i + BATCH - 1])
        body = {"text": "Row 0 is the space probe. Resolve each other row against what you hold.",
                "parts": [rows_part(rows, sender.encoder.space)]}
        packet, signed = sender.who.seal_id(receiver.who.address, body)
        packet_bytes += len(packet)
        # ---- the receiver ----
        message = receiver.who.open(sender.who.address, packet)
        part = message["body"]["parts"][0]
        if mine is None:
            mine = receiver.encoder.embed([c["body"] for c in candidates])
        if bridge is None:
            got = read_rows(part, receiver.encoder.space)
            if cosine(got[0], receiver.encoder.embed([PROBE])[0]) < 0.9999:
                raise ValueError("the sender's space is not the one this receiver computes")
            queries, held = got[1:], mine
        else:
            queries, held = bridge.translate(read_rows(part, bridge.space)[1:], mine)
        found = []
        for q in queries:
            scored = sorted(((cosine(q, v), n) for n, v in enumerate(held)), reverse=True)[:top]
            found.append([{"score": round(s, 4), "file": candidates[n]["file"], "name": candidates[n]["name"]} for s, n in scored])
        reply = receiver.who.seal(sender.who.address, {"text": "Nearest functions in my checkout, one list per row.",
                                                       "reply_to": message["id"], "data": {"matches": found}})
        # ---- the sender ----
        answer = sender.who.open(receiver.who.address, reply)["body"]
        if answer["reply_to"] != signed:
            raise ValueError("an answer to some other message")
        matches += answer["data"]["matches"]
    return matches, packet_bytes


def tally(matches, truth, key="name"):
    return {"n": len(truth), "top1": sum(1 for m, t in zip(matches, truth) if m[0][key] in t),
            "top3": sum(1 for m, t in zip(matches, truth) if any(x[key] in t for x in m))}


def revisions(sender, receiver, mine_rev, their_rev, paths, bridge):
    """The sender refers to every function of its revision. The receiver holds another revision."""
    mine, theirs = at(mine_rev, paths), at(their_rev, paths)
    for c in mine + theirs:
        c["key"] = c["file"] + ":" + c["name"]
    held = {c["key"]: c["body"] for c in theirs}
    kept = [c for c in mine if c["key"] in held]
    gone = [c for c in mine if c["key"] not in held]
    matches, size = ask(sender, receiver, [c["body"] for c in kept + gone], theirs, bridge)
    for m in matches:
        for x in m:
            x["key"] = x["file"] + ":" + x["name"]
    found, lost = matches[:len(kept)], matches[len(kept):]
    edited = [k for k, c in enumerate(kept) if held[c["key"]] != c["body"]]
    result = tally(found, [{c["key"]} for c in kept], "key")
    result.update(candidates=len(theirs), packet_bytes=size, edited=len(edited),
                  edited_top1=sum(1 for k in edited if found[k][0]["key"] == kept[k]["key"]))
    if edited:
        result["edited_lowest_score"] = min(found[k][0]["score"] for k in edited)
    result["first_misses"] = [{"sent": kept[k]["key"], "resolved": found[k][0]["key"], "score": found[k][0]["score"]}
                              for k in range(len(kept)) if found[k][0]["key"] != kept[k]["key"]][:8]
    if lost:
        # Functions the receiver does not hold under that name. A high score means the body lives on elsewhere.
        result["absent"] = {"n": len(lost), "best_lookalike_lowest": min(m[0]["score"] for m in lost),
                            "best_lookalike_highest": max(m[0]["score"] for m in lost),
                            "moved": [{"sent": c["key"], "resolved": m[0]["key"], "score": m[0]["score"]}
                                      for c, m in zip(gone, lost) if m[0]["score"] >= 0.95]}
    return result


def sources(revision):
    return [p for p in git("ls-tree", "-r", "--name-only", revision).split("\n") if p.endswith((".go", ".py"))]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--space", choices=sorted(ENCODERS), default="hash", help="the sender's encoder")
    parser.add_argument("--receiver", choices=sorted(ENCODERS), help="a different encoder at the receiver, joined by anchors")
    parser.add_argument("--sender-revision", default=MINE)
    parser.add_argument("--cache", help="a JSON file that keeps vectors between runs")
    parser.add_argument("--whole", action="store_true", help="also refer to every function of every Go and Python file")
    args = parser.parse_args()
    mine_rev = git("rev-parse", args.sender_revision + "^{commit}").strip()
    sender = Peer(Cached(ENCODERS[args.space](), args.cache))
    receiver = Peer(Cached(ENCODERS[args.receiver](), args.cache) if args.receiver else sender.encoder)
    go = {c["name"]: c["body"] for c in at(mine_rev, GO)}
    python = at(THEIRS, PY)
    truth = [names for _, names, _ in PAIRS]
    result = {"format": "motepost.vector-references/1", "sender_revision": mine_rev, "sender_space": sender.encoder.space,
              "receiver_space": receiver.encoder.space, "runs": {}}
    bridges = [None]
    if args.receiver:
        prose, tests = [], []
        for path in git("ls-tree", "-r", "--name-only", RELEASED).split():
            if path.endswith(".md"):
                prose += [p.strip() for p in re.split(r"\n\s*\n", git("show", "%s:%s" % (RELEASED, path)))
                          if 80 <= len(p.strip()) <= 1200 and not p.strip().startswith(("```", "|", "#"))]
            elif path.endswith("_test.go"):
                tests += [body[:1500] for _, body in vecref.functions(path, git("show", "%s:%s" % (RELEASED, path))) if len(body) > 200]
        anchors = list(dict.fromkeys(prose + tests))
        result["anchors"] = len(anchors)
        bridges = [Bridge(sender, receiver, anchors, kind) for kind in ("fitted", "relative")]
    for bridge in bridges:
        runs = {
            "go_to_0.3": revisions(sender, receiver, mine_rev, THEIRS, GO, bridge),
            "python_to_0.3": revisions(sender, receiver, mine_rev, THEIRS, PY, bridge),
            "go_to_0.2": revisions(sender, receiver, mine_rev, RELEASED, GO, bridge),
            "go_function_to_python_counterpart": tally(ask(sender, receiver, [go[name] for name, _, _ in PAIRS], python, bridge)[0], truth),
            "english_sentence_to_python_function": tally(ask(sender, receiver, [text for _, _, text in PAIRS], python, bridge)[0], truth),
        }
        if args.whole:
            runs["whole_checkout_to_0.3"] = revisions(sender, receiver, mine_rev, THEIRS, sources(mine_rev), bridge)
        result["runs"][bridge.kind if bridge else "same_space"] = runs
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
