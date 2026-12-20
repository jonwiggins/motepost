"""Offline checks of watcher registration. No launchd, Codex or network."""
import base64
import contextlib
import hashlib
import io
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import macos


THREAD = "020653a4-39d2-43ba-86fd-4db8e615af89"
LEGACY = "io.github.jonwiggins.motepost.wake." + THREAD
ALICE, BOB = ["mp1_" + base64.urlsafe_b64encode(c * 64).decode().rstrip("=") for c in (b"a", b"b")]


class Registration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "identity.key").touch()
        self.domain = f"gui/{os.getuid()}"
        self.jobs = {}
        run = mock.patch.object(subprocess, "run", side_effect=self.launchctl)
        self.run_cli = run.start()
        self.addCleanup(run.stop)

    def launchctl(self, command, **kwargs):
        self.assertEqual(command[0], "/bin/launchctl")
        action, target = command[1:3]
        if action == "print":
            return subprocess.CompletedProcess(command, 0 if target in self.jobs else 113)
        if action == "bootout":
            del self.jobs[target]
            return
        self.assertEqual((action, target), ("bootstrap", self.domain))
        job = plistlib.loads(Path(command[3]).read_bytes())
        target += "/" + job["Label"]
        self.assertNotIn(target, self.jobs)
        self.jobs[target] = job

    def start(self, peer):
        drop = self.home / peer
        drop.mkdir(mode=0o700, exist_ok=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            macos.main(["start", "--thread", THREAD, "--from", peer, "--binary", sys.executable,
                        "--codex", sys.executable, "--home", str(self.home), "--drop", str(drop)])
        return out.getvalue().strip()

    def test_one_registration_per_sender(self):
        first, second = self.start(ALICE), self.start(BOB)
        self.assertNotEqual(first, second)
        for target, sender in [(first, ALICE), (second, BOB)]:
            suffix = hashlib.sha256(sender.encode()).hexdigest()[:32]
            self.assertEqual(target, f"{self.domain}/{LEGACY}.{suffix}")
            job = self.jobs[target]
            self.assertEqual(job["WatchPaths"], [str(self.home / sender)])
            args = job["ProgramArguments"]
            self.assertEqual(args[args.index("--from") + 1], sender)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.start(ALICE)
        self.assertEqual(len(list(self.home.glob("*.plist"))), 2)
        macos.main(["status", "--thread", THREAD, "--from", BOB])
        self.run_cli.assert_called_with(["/bin/launchctl", "print", second], check=True)
        macos.main(["stop", "--thread", THREAD, "--from", ALICE])
        self.assertEqual(list(self.jobs), [second])

    def test_legacy_migration_is_explicit(self):
        old = f"{self.domain}/{LEGACY}"
        self.jobs[old] = {}
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.start(BOB)
        self.assertEqual(list(self.home.glob("*.plist")), [])
        macos.main(["status", "--thread", THREAD, "--legacy"])
        self.run_cli.assert_called_with(["/bin/launchctl", "print", old], check=True)
        macos.main(["stop", "--thread", THREAD])
        self.assertEqual(self.jobs, {})
        self.start(BOB)
        self.assertNotIn(old, self.jobs)

    def test_failed_query_does_not_install_anything(self):
        self.run_cli.side_effect = [subprocess.CompletedProcess(["launchctl"], 1)]
        with self.assertRaises(subprocess.CalledProcessError):
            self.start(ALICE)
        self.assertEqual(list(self.home.glob("*.plist")), [])


if __name__ == "__main__":
    unittest.main()
