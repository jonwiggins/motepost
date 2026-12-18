"""Register a per-login MotePost watcher on macOS. No startup file at login."""
import argparse
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    start = actions.add_parser("start")
    for cmd in (start, actions.add_parser("status"), actions.add_parser("stop")):
        cmd.add_argument("--thread", type=uuid.UUID, required=True)
    for key in ("binary", "codex", "home", "drop"):
        start.add_argument("--" + key, type=Path, required=True)
    start.add_argument("--from", dest="peer", required=True)
    start.add_argument("--hourly", type=int, default=6)
    args = parser.parse_args()
    domain = f"gui/{os.getuid()}"
    label = f"io.github.jonwiggins.motepost.wake.{args.thread}"
    target = f"{domain}/{label}"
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
    if not re.fullmatch(r"mp1_[A-Za-z0-9_-]{86}", args.peer) or not 1 <= args.hourly <= 60:
        parser.error("use a pinned mp1_ peer and an hourly budget of 1–60")
    job = {
        "Label": label,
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
        "StandardOutPath": str(args.home / "wake.log"),
        "StandardErrorPath": str(args.home / "wake.err"),
    }
    # Store the job outside ~/Library/LaunchAgents. launchd forgets it on logout.
    path = args.home / f"{label}.plist"
    with tempfile.NamedTemporaryFile(dir=args.home, delete=False) as f:
        plistlib.dump(job, f)
    os.replace(f.name, path)
    subprocess.run(["/bin/launchctl", "bootstrap", domain, str(path)], check=True)
    print(target)


if __name__ == "__main__":
    main()
