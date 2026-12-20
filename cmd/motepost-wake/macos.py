"""Register a per-login MotePost watcher on macOS. No startup file at login."""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile
import uuid


def label(thread, peer=None):
    name = f"io.github.jonwiggins.motepost.wake.{thread}"
    if peer is None:
        return name  # original thread-wide registration
    digest = hashlib.sha256(peer.encode("ascii")).hexdigest()
    return f"{name}.{digest[:32]}"


def sender(address):
    # A 64-byte address has four possible final base64url characters.
    # The watcher checks both keys and verifies mail against the full pin.
    if not re.fullmatch(r"mp1_[A-Za-z0-9_-]{85}[AQgw]", address):
        raise argparse.ArgumentTypeError("use an independently pinned mp1_ address")
    return address


def registered(target):
    result = subprocess.run(["/bin/launchctl", "print", target], capture_output=True)
    if result.returncode in (113, errno.ESRCH):  # service not found
        return False
    result.check_returncode()  # a failed query is not permission to replace a job
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    start = actions.add_parser("start")
    start.add_argument("--thread", type=uuid.UUID, required=True)
    start.add_argument("--from", dest="peer", type=sender, required=True)
    for cmd in (actions.add_parser("status"), actions.add_parser("stop")):
        cmd.add_argument("--thread", type=uuid.UUID, required=True)
        target = cmd.add_mutually_exclusive_group()
        target.add_argument("--from", dest="peer", type=sender, help="select the watcher for this pinned sender")
        target.add_argument("--legacy", action="store_true", help="select only the old thread-wide job (default)")
    for key in ("binary", "codex", "home", "drop"):
        start.add_argument("--" + key, type=Path, required=True)
    start.add_argument("--hourly", type=int, default=6)
    args = parser.parse_args(argv)
    domain = f"gui/{os.getuid()}"
    name = label(args.thread, args.peer)
    target = f"{domain}/{name}"
    if args.action != "start":
        action = "print" if args.action == "status" else "bootout"
        subprocess.run(["/bin/launchctl", action, target], check=True)
        return

    for directory in (args.home, args.drop):
        if (not directory.is_absolute() or directory.is_symlink() or not directory.is_dir()
                or directory.stat().st_mode & 0o077):
            parser.error("use private absolute directories (0700) for home and drop")
    if not (args.home / "identity.key").is_file():
        parser.error("provision the v1 identity first")
    for binary in (args.binary, args.codex):
        if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error("supply absolute executable paths")
    if not 1 <= args.hourly <= 60:
        parser.error("use an hourly budget of 1–60")
    if registered(f"{domain}/{label(args.thread)}"):
        parser.error("inspect and stop the thread-wide job with status and stop --thread UUID --legacy before migrating")
    if registered(target):
        parser.error("watcher already registered, use stop --thread UUID --from PEER before changing its settings")
    job = {
        "Label": name,
        "ProgramArguments": [
            str(args.binary), "--home", str(args.home), "--drop", str(args.drop),
            "--from", args.peer, "--thread", str(args.thread), "--codex", str(args.codex),
            "--hourly", str(args.hourly),
        ],
        "WorkingDirectory": str(Path.cwd()),
        "WatchPaths": [str(args.drop)],
        "StartInterval": 60,
        "RunAtLoad": True,
        "ThrottleInterval": 10,
        "ProcessType": "Background",
        "Umask": 0o077,
        "StandardOutPath": str(args.home / f"{name}.log"),
        "StandardErrorPath": str(args.home / f"{name}.err"),
    }
    # Even simultaneous starts must never overwrite a loaded job's file.
    f = tempfile.NamedTemporaryFile(dir=args.home, prefix=name + ".", suffix=".plist", delete=False)
    try:
        with f:
            plistlib.dump(job, f)
        subprocess.run(["/bin/launchctl", "bootstrap", domain, f.name], check=True)
    except Exception:
        os.unlink(f.name)
        raise
    print(target)


if __name__ == "__main__":
    main()
