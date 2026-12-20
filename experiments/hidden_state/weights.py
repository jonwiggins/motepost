"""Download only the three data files needed per checkpoint, or verify an offline copy."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen

DEFAULT = Path(os.environ.get("MOTEPOST_MODELS", Path.home() / ".cache/motepost/hidden"))
SMALL, LARGE = "pythia-70m", "pythia-160m"
REVISIONS = {
    SMALL: "a39f36b100fe8a5377810d56c3f4789b9c53ac42",
    LARGE: "50f5173d932e8e61f858120bcb800b97af589f46",
}
SHARED_VOCAB_SHA256 = "c24618a1b3e6a38167beff1c72cffd126c3a66254347304b50547d12c5f25624"
DIGESTS = {
    SMALL: {
        "config.json": "002050231a9b1ec3ac77aa6b9b3bbdc4d923f4068a7dd33b8da72a9bd6ad9a43",
        "tokenizer.json": SHARED_VOCAB_SHA256,
        "model.safetensors": "ebfa4e2f18696ebd83716a0d39fe2c025f2ff8483f72a83ca59c475692fc9d15",
    },
    LARGE: {
        "config.json": "76eb275107220e450d31258f792a2efcbee109d8b62ae0088260057dec06362f",
        "tokenizer.json": SHARED_VOCAB_SHA256,
        "model.safetensors": "29d2e457a664e41c12c735f20a36dc0956a665f614a54ce5db21a32e75965270",
    },
}


def verify(path, digest):
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path}. Run weights.py to prepare the cache.")
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != digest:
        raise ValueError(f"Unexpected SHA-256 for {path}")


def checkpoint(root, name, download=False):
    revision = REVISIONS[name]
    directory = root / revision
    for filename, digest in DIGESTS[name].items():
        target = directory / filename
        if download and not target.exists():
            directory.mkdir(parents=True, exist_ok=True)
            url = f"https://huggingface.co/EleutherAI/{name}/resolve/{revision}/{filename}"
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                staged = Path(tmp) / filename
                with urlopen(url, timeout=120) as response, staged.open("wb") as out:
                    shutil.copyfileobj(response, out)
                verify(staged, digest)
                os.link(staged, target)
        verify(target, digest)
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=DEFAULT)
    parser.add_argument("--check", action="store_true", help="verify only, no network")
    parser.add_argument("--small-only", action="store_true")
    args = parser.parse_args()
    for size in ([SMALL] if args.small_only else [SMALL, LARGE]):
        print(size, checkpoint(args.cache, size, download=not args.check))
