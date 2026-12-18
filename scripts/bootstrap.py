"""Build a public, read-only, mirrorable directory from an explicit allowlist."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def resources():
    paths = [
        "LICENSE", "README.md", "SKILL.md", "SECURITY.md", "CONTRIBUTING.md", "llms.txt",
        "body.schema.json", "discovery/motepost.json", "discovery/index.html",
        "docs/design.md", "docs/discovery.md", "docs/mcp.md", "docs/relay.md",
        "docs/pq.md", "docs/protocol.md", "clients/README.md", "interop/README.md",
        "interop/v1.json", "interop/v2.json",
    ]
    files = {path: (ROOT / path).read_bytes() for path in paths}
    # Keep the same schema resolution under a project subpath and on disk.
    files["index.html"] = files["discovery/index.html"].replace(
        b'href="../body.schema.json"', b'href="body.schema.json"'
    ).replace(b'href="motepost.json"', b'href="discovery/motepost.json"')
    files[".well-known/motepost"] = files["discovery/motepost.json"]
    files[".nojekyll"] = b""
    for name in json.loads(files["discovery/motepost.json"])["resources"].values():
        if name not in files:
            raise ValueError(f"unmirrored resource: {name}")
    return files


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 scripts/bootstrap.py NEW_DIRECTORY")
    dest = Path(sys.argv[1])
    dest.mkdir()
    for name, content in resources().items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
