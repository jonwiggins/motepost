"""Point at code with vectors instead of names. Standard library only. No network, no writes.

  python3 vecref.py resolve < message.json     message.json is the output of `motepost open` or `motepost read`
  python3 vecref.py refer FILE:NAME ...         prints a message body with one row per function

Run it from the root of a checkout. A row is a 512-number fingerprint of one function's text:
signed hashing of its subword tokens and of each pair of neighbours. The same text gives the
same floats on every machine, so the space needs no model.
"""
import base64, hashlib, json, math, os, re, struct, sys

SPACE = "motepost/hash-v1#dim=512;features=subword1+2"
TENSOR = "application/vnd.motepost.tensor"
DIM = 512
WORD = re.compile(r"[A-Za-z]+|[0-9]+|[^\sA-Za-z0-9_]")
CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
GO = re.compile(r"^func (?:\((?:\w+ )?\*?(\w+)\) )?(\w+)\(", re.M)
PY = re.compile(r"^( *)(def|class) (\w+)")


def vector(text):
    words = []
    for token in WORD.findall(text):
        words += [piece.lower() for piece in CAMEL.findall(token)] if token[0].isalpha() else [token]
    counts = {}
    for feature in words + [a + "\x00" + b for a, b in zip(words, words[1:])]:
        counts[feature] = counts.get(feature, 0) + 1
    out = [0.0] * DIM
    for feature, n in counts.items():
        digest = hashlib.sha256(feature.encode()).digest()
        out[int.from_bytes(digest[:4], "big") % DIM] += (1.0 if digest[4] & 1 else -1.0) * (1.0 + math.log(n))
    norm = math.sqrt(sum(x * x for x in out)) or 1.0
    return [x / norm for x in out]


def functions(path, text):
    """(name, body) for each Go function or method and each Python def of four lines or more."""
    found = []
    if path.endswith(".go"):
        for m in GO.finditer(text):
            if text[m.start():text.find("\n", m.start())].rstrip().endswith("}"):
                continue  # the whole function is on one line
            end = text.find("\n}\n", m.start())
            if end != -1:
                found.append(((m.group(1) + "." if m.group(1) else "") + m.group(2), text[m.start():end + 2]))
    else:
        lines, owners = text.split("\n"), []
        for i, line in enumerate(lines):
            m = PY.match(line)
            if not m:
                continue
            indent = len(m.group(1))
            while owners and owners[-1][0] >= indent:
                owners.pop()
            if m.group(2) == "class":
                owners.append((indent, m.group(3)))
                continue
            end = len(lines)
            for j in range(i + 1, len(lines)):
                if lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) <= indent and not lines[j].lstrip().startswith(("#", ")")):
                    end = j
                    break
            found.append(((owners[-1][1] + "." if owners else "") + m.group(3), "\n".join(lines[i:end]).rstrip()))
    return [(name, body[:6000]) for name, body in found if body.count("\n") >= 3]


def checkout(root="."):
    out = []
    for folder, names, files in os.walk(root):
        names[:] = sorted(n for n in names if not n.startswith(".") and n not in ("node_modules", "dist", "bin"))
        for name in sorted(files):
            if name.endswith((".go", ".py")):
                full = os.path.join(folder, name)
                path = os.path.relpath(full, root).replace(os.sep, "/")
                with open(full, encoding="utf-8", errors="replace") as f:
                    out += [(path, fn, body) for fn, body in functions(path, f.read())]
    return out


def pack(rows):
    flat = [x for row in rows for x in row]
    raw = struct.pack("<%de" % len(flat), *flat)
    return {"type": TENSOR, "bytes": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(),
            "meta": {"dtype": "float16", "shape": [len(rows), DIM], "space": SPACE, "kind": "embedding", "normalized": True}}


def unpack(body):
    part = next(p for p in body["parts"] if p["type"] == TENSOR and p["meta"].get("space") == SPACE)
    rows, width = part["meta"]["shape"]
    if part["meta"]["dtype"] != "float16" or width != DIM or not 1 <= rows <= 256:
        raise ValueError("unexpected tensor layout")
    raw = base64.urlsafe_b64decode(part["bytes"] + "=" * (-len(part["bytes"]) % 4))
    if len(raw) != rows * width * 2:
        raise ValueError("unexpected tensor size")
    flat = struct.unpack("<%de" % (rows * width), raw)
    return [flat[r * width:(r + 1) * width] for r in range(rows)]


def resolve(rows, candidates):
    """For each row, the best candidate, its cosine and the runner-up's. Candidates: (path, name, text)."""
    mine = [(path, name, vector(text)) for path, name, text in candidates]
    answer = []
    for r, row in enumerate(rows):
        norm = math.sqrt(sum(x * x for x in row)) or 1.0
        scored = sorted(((sum(a * b for a, b in zip(row, v)) / norm, path, name) for path, name, v in mine), reverse=True)[:2]
        answer.append({"row": r, "best": "%s:%s" % scored[0][1:], "score": round(scored[0][0], 3),
                       "runner_up": round(scored[1][0], 3) if len(scored) > 1 else None})
    return answer


def refer(wanted, candidates):
    have = {"%s:%s" % (path, name): text for path, name, text in candidates}
    missing = [key for key in wanted if key not in have]
    if missing:
        raise KeyError("no such function here: " + ", ".join(missing))
    return {"text": "%d code references as vectors. Resolve them with vecref.py in your own checkout." % len(wanted),
            "parts": [pack([vector(have[key]) for key in wanted])]}


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "resolve":
        message = json.load(sys.stdin)
        mine = checkout()
        print(json.dumps({"space": SPACE, "candidates": len(mine), "rows": resolve(unpack(message.get("body", message)), mine)}, indent=1))
    elif len(sys.argv) >= 3 and sys.argv[1] == "refer":
        print(json.dumps(refer(sys.argv[2:], checkout())))
    else:
        sys.exit(__doc__)
