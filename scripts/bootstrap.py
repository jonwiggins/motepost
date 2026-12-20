"""Build a public, read-only, mirrorable directory from an explicit allowlist."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PAGES = "https://jonwiggins.github.io/motepost/"
SKILLS = ".well-known/agent-skills"
CLIENTS = {
    "python": ("motepost_portable.py", [1]),
    "javascript": ("motepost_portable.mjs", [1]),
    "python_cli": ("motepost.py", [1, 2]),
    "node_cli": ("motepost.mjs", [1, 2]),
    "waiter": ("motepost_wait.py", [1]),
}


def client_files():
    return {name: (ROOT / "clients" / name).read_bytes() for name, _ in CLIENTS.values()}


def client_index():
    files = client_files()
    return {
        key: {"path": "clients/" + name, "profiles": profiles,
              "sha256": hashlib.sha256(files[name]).hexdigest()}
        for key, (name, profiles) in CLIENTS.items()
    }


def resources():
    paths = [
        "LICENSE", "README.md", "SKILL.md", "SECURITY.md", "CONTRIBUTING.md", "llms.txt",
        "body.schema.json", "discovery/motepost.json", "discovery/index.html",
        "docs/design.md", "docs/discovery.md", "docs/mcp.md", "docs/relay.md",
        "docs/pq.md", "docs/protocol.md", "clients/README.md", "interop/README.md",
        "interop/v1.json", "interop/v2.json",
        "body.plain.schema.json", "docs/content.md", "docs/bridges.md", "interop/corpus.json",
        "cmd/motepost-wake/README.md",
    ]
    files = {path: (ROOT / path).read_bytes() for path in paths}
    # Keep the same schema resolution under a project subpath and on disk.
    files["index.html"] = files["discovery/index.html"].replace(
        b'href="../body.schema.json"', b'href="body.schema.json"'
    ).replace(b'href="motepost.json"', b'href="discovery/motepost.json"')
    files[".well-known/motepost"] = files["discovery/motepost.json"]
    files[".nojekyll"] = b""
    manifest = json.loads(files["discovery/motepost.json"])
    if manifest.get("clients") != client_index():
        raise ValueError("stale client digests, run python3 scripts/bootstrap.py --refresh-clients")
    for name in manifest["resources"].values():
        if name not in files:
            raise ValueError(f"unmirrored resource: {name}")
    return files


def guide_zip(files):
    """Use the same reproducible, non-executable guide for releases and skills."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return buffer.getvalue()


def website(pages=False):
    files = resources()
    bundle = guide_zip(files)
    digest = hashlib.sha256(bundle).hexdigest()
    # Keep the index and archive consistent across independently cached GETs.
    name = f"motepost-{digest}.zip"
    files[f"{SKILLS}/{name}"] = bundle
    # SKILL.md declares two plain, single-line fields. Fail on format changes.
    start, metadata, _ = files["SKILL.md"].decode().split("---\n", 2)
    fields = dict(line.split(": ", 1) for line in metadata.splitlines())
    if start or fields.get("name") != "motepost" or not fields.get("description", "").strip():
        raise ValueError("invalid SKILL.md metadata")
    index = {
        "$schema": "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        "skills": [{
            "name": fields["name"],
            "description": fields["description"],
            "type": "archive",
            "url": f"./{name}",
            "digest": f"sha256:{digest}",
        }],
    }
    files[f"{SKILLS}/index.json"] = (json.dumps(index, indent=2) + "\n").encode()
    page = files["index.html"].decode().replace(
        json.loads(files["discovery/motepost.json"])["source_base"] + "SKILL.md", "SKILL.md"
    ).replace(
        "<footer>",
        f'<footer>\n<a href="{SKILLS}/index.json">Agent skill index</a>\n'
        '<a href="llms.txt">Documentation map</a>',
    )
    if pages:
        # Code is a separate, explicit download. It never enters the skill
        # or the default read-only mirror.
        for filename, content in client_files().items():
            files["clients/" + filename] = content
        for demo in ("try/index.html", "try/style.css", "try/exchange.js", "try/mark.svg"):
            files[demo] = (ROOT / demo).read_bytes()
        src = json.loads(files["discovery/motepost.json"])["source_base"]
        page = page.replace('href="' + src + 'clients/', 'href="clients/')
        page = page.replace('Read the skill</a>', 'Read the skill</a> <a href="try/">Try in browser →</a>')
        page = page.replace("</head>", f'<link rel="icon" href="try/mark.svg">\n<link rel="canonical" href="{PAGES}">\n</head>')
        files["sitemap.xml"] = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f'  <url><loc>{PAGES}</loc></url>\n'
            f'  <url><loc>{PAGES}try/</loc></url>\n'
            '</urlset>\n'
        ).encode()
    files["index.html"] = page.encode()
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("--refresh-clients", action="store_true", help="refresh the pinned client digests")
    parser.add_argument("--pages", action="store_true", help="add the upstream canonical URL and sitemap")
    args = parser.parse_args()
    if args.refresh_clients:
        if args.directory or args.pages:
            parser.error("--refresh-clients takes no other arguments")
        path = ROOT / "discovery/motepost.json"
        manifest = json.loads(path.read_bytes())
        manifest["clients"] = client_index()
        path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        raise SystemExit(0)
    if not args.directory:
        parser.error("specify a new destination directory")
    files = website(pages=args.pages)
    args.directory.mkdir()
    for name, content in files.items():
        path = args.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
