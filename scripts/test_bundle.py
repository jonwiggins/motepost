"""Verify a local release bundle in a disposable home. Requires Node 22+."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def call(args, home, peer=None, data=b""):
    env = dict(os.environ, MOTEPOST_HOME=str(home))
    if peer:
        env["MOTEPOST_PEER"] = peer
    return subprocess.run(args, input=data, env=env, capture_output=True, timeout=20)


def check():
    archive = DIST / "motepost.mcpb"
    server = json.loads((DIST / "server.json").read_bytes())
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == server["packages"][0]["fileSha256"]
    platform, arch = subprocess.check_output(
        ["node", "-p", "process.platform + ' ' + process.arch"], text=True
    ).split()
    system = "windows" if platform == "win32" else platform
    target = f"motepost-{system}-" + {"x64": "amd64", "arm64": "arm64"}[arch]
    if platform == "win32":
        target += ".exe"
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(archive) as bundle:
        root = Path(tmp)
        manifest = json.loads(bundle.read("manifest.json"))
        assert manifest["version"] == server["version"]
        assert manifest["user_config"]["peer"]["required"] and manifest["user_config"]["home"]["required"]
        for entry in bundle.infolist():
            if entry.filename.startswith("server/motepost-"):
                assert bundle.read(entry) == (DIST / Path(entry.filename).name).read_bytes()
                assert entry.external_attr >> 16 == 0o100755
        binary = Path(bundle.extract("server/" + target, root))
        binary.chmod(0o700)
        node = ["node", bundle.extract("server/launch.cjs", root)]
        home, other = root / "first agent", root / "second agent"
        assert call(node, home, "invalid").returncode != 0 and not home.exists()
        frames = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {},
             "clientInfo": {"name": "smoke", "version": "1"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
        ]
        data = "".join(json.dumps({"jsonrpc": "2.0", **f}) + "\n" for f in frames).encode()
        for args, tools in [([], {"open", "seal", "read"}), (["pq"], {"offer", "open"})]:
            cli = [binary, *args, "init"]
            peer = json.loads(call(cli, other).stdout)["address"]
            assert call(node, home, peer, data).returncode != 0
            call(cli, home).check_returncode()
            p = call(node, home, peer, data)
            p.check_returncode()
            replies = [json.loads(line) for line in p.stdout.splitlines()]
            assert {t["name"] for t in replies[1]["result"]["tools"]} == tools
            print("OK: packaged offline tools", sorted(tools))


if __name__ == "__main__":
    check()
