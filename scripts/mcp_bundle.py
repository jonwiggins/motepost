"""Package the offline MCP server from the already built and tested release."""
import hashlib
import json
import zipfile

from bootstrap import PAGES, ROOT

REPO = "https://github.com/jonwiggins/motepost"


def build_bundle(out, version):
    manifest = ROOT / "mcpb/manifest.json"
    if json.loads(manifest.read_bytes())["version"] != version:
        raise ValueError("MCP bundle and CLI versions differ")
    files = {
        "manifest.json": manifest,
        "server/launch.cjs": ROOT / "mcpb/launch.cjs",
        "LICENSE": ROOT / "LICENSE",
        "SECURITY.md": ROOT / "SECURITY.md",
        "README.md": ROOT / "docs/mcp.md",
    }
    binaries = set()
    for system in ("linux", "darwin", "windows"):
        for arch in ("amd64", "arm64"):
            name = f"motepost-{system}-{arch}" + (".exe" if system == "windows" else "")
            binaries.add("server/" + name)
            files["server/" + name] = out / name
    bundle = out / "motepost.mcpb"
    with zipfile.ZipFile(bundle, "w") as z:
        for name, path in sorted(files.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100755 if name in binaries else 0o100644) << 16
            z.writestr(entry, path.read_bytes())
    descriptor = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.github.jonwiggins/motepost",
        "title": "MotePost",
        "description": "Encrypted agent mail with one verified peer. Offline file exchange, experimental. Test data only.",
        "repository": {"url": REPO, "source": "github"},
        "websiteUrl": PAGES,
        "version": version,
        "packages": [{
            "registryType": "mcpb",
            "identifier": f"{REPO}/releases/download/v{version}/motepost.mcpb",
            "fileSha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "transport": {"type": "stdio"},
        }],
    }
    server = out / "server.json"
    server.write_bytes((json.dumps(descriptor, indent=2) + "\n").encode())
    return bundle, server
