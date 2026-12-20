"""Three ways to turn text into a vector, each with the name of its space."""
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request

import vecref

# Row 0 of every message is this sentence in the sender's space. A receiver embeds it too
# and uses the other rows only if the two agree. A space name alone proves nothing.
PROBE = "motepost space probe: the quick brown fox jumps over the lazy dog 0123456789"


def cosine(a, b):
    return sum(x * y for x, y in zip(a, b)) / ((math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))) or 1.0)


class Hashed:
    """No model. Signed hashing of subword tokens, the same floats on every machine."""
    space = vecref.SPACE

    def embed(self, texts):
        return [vecref.vector(text) for text in texts]


class Endpoint:
    """An OpenAI-compatible /v1/embeddings server on this machine, such as LM Studio or llama.cpp."""

    def __init__(self):
        self.url = os.environ.get("VECTOR_EMBED_URL", "http://localhost:1234/v1/embeddings")
        self.model = os.environ.get("VECTOR_EMBED_MODEL", "text-embedding-nomic-embed-text-v1.5")
        self.space = os.environ.get("VECTOR_EMBED_SPACE", "nomic-ai/nomic-embed-text-v1.5#embedding;prefix=none;runtime=lmstudio")
        if not self.url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]")):
            raise ValueError("this experiment sends text only to an embedding server on this machine")

    def embed(self, texts, batch=16):
        out = []
        for i in range(0, len(texts), batch):
            body = json.dumps({"model": self.model, "input": texts[i:i + batch]}).encode()
            request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
            for attempt in range(6):
                try:
                    with urllib.request.urlopen(request, timeout=300) as reply:
                        data = json.load(reply)["data"]
                    break
                except urllib.error.HTTPError as fault:
                    # A server that swaps models answers 400 while it reloads.
                    if attempt == 5:
                        raise RuntimeError("embedding server answered %d" % fault.code) from None
                    time.sleep(5 * (attempt + 1))
            out += [row["embedding"] for row in sorted(data, key=lambda row: row["index"])]
        return out


class MiniLM:
    """sentence-transformers/all-MiniLM-L6-v2 from the local cache. It reads the first 256 tokens."""
    space = "sentence-transformers/all-MiniLM-L6-v2#embedding;normalized"

    def __init__(self):
        os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", TOKENIZERS_PARALLELISM="false")
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2", device="cpu")

    def embed(self, texts):
        return [[float(x) for x in row] for row in self.model.encode(texts, normalize_embeddings=True, batch_size=32)]


ENCODERS = {"hash": Hashed, "endpoint": Endpoint, "minilm": MiniLM}


class Cached:
    """Keep vectors in a JSON file, so a second run asks the encoder nothing."""

    def __init__(self, encoder, path):
        self.encoder, self.space, self.path = encoder, encoder.space, path
        self.seen = json.load(open(path)) if path and os.path.exists(path) else {}

    def embed(self, texts):
        todo = [t for t in dict.fromkeys(texts) if self.space + "\x00" + t not in self.seen]
        if todo:
            for text, row in zip(todo, self.encoder.embed(todo)):
                self.seen[self.space + "\x00" + text] = row
            if self.path:
                with open(self.path, "w") as f:
                    json.dump(self.seen, f)
        return [self.seen[self.space + "\x00" + t] for t in texts]
