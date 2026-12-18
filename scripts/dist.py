"""Build reproducible, standalone executables and an offline discovery manifest."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

from bootstrap import resources

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "linux": ["amd64", "arm64", "arm", "riscv64"],
    "darwin": ["amd64", "arm64"],
    "windows": ["amd64", "arm64"],
}


def build(out, system, arch):
    name = "motepost-" + system + "-" + ("armv7" if arch == "arm" else arch)
    target = out / (name + (".exe" if system == "windows" else ""))
    env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0", GOARM="7",
               GOAMD64="v1", GOARM64="v8.0", GOFLAGS="", GOEXPERIMENT="")
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false",
                    "-ldflags=-s -w -buildid=", "-o", target, "./cmd/motepost"],
                   cwd=ROOT, env=env, check=True)
    return target


def main():
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    toolchain = subprocess.check_output(["go", "env", "GOVERSION"], cwd=ROOT, text=True).strip()
    if toolchain != "go1.27.5":
        raise SystemExit("Use go1.27.5 for this release")
    with tempfile.TemporaryDirectory() as tmp:
        system, arch = subprocess.check_output(["go", "env", "GOHOSTOS", "GOHOSTARCH"],
                                               cwd=ROOT, text=True).split()
        host = build(Path(tmp), system, arch)
        subprocess.run([host, "demo"], check=True)
        subprocess.run([host, "pq", "demo"], check=True)
        contract = json.loads(subprocess.check_output([host, "describe"]))
    assets = {}
    for system, arches in TARGETS.items():
        for arch in arches:
            target = build(out, system, arch)
            assets[target.name] = hashlib.sha256(target.read_bytes()).hexdigest()
            print(target.name, target.stat().st_size, flush=True)
    # A deterministic offline guide. No executable, relay state or private credentials.
    bundle = out / "motepost-guide.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        for name, data in sorted(resources().items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    assets[bundle.name] = hashlib.sha256(bundle.read_bytes()).hexdigest()
    manifest = out / "motepost.json"
    contract.update(toolchain=toolchain, sha256=assets,
                    source="https://github.com/jonwiggins/motepost",
                    tag="v" + contract["version"])
    manifest.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n")
    checksums = {**assets, manifest.name: hashlib.sha256(manifest.read_bytes()).hexdigest()}
    (out / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n"
                                           for name, digest in sorted(checksums.items())))


if __name__ == "__main__":
    main()
