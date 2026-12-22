"""Offline checks for the Claude Code and Codex plugin packages."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import plugins  # noqa: E402


def load(path):
    return json.loads((ROOT / path).read_bytes())


def png_size(path):
    data = (ROOT / path).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", path
    return struct.unpack(">II", data[16:24])


class Plugins(unittest.TestCase):
    def test_versions_follow_the_release(self):
        tag = load("discovery/motepost.json")["tag"]
        for path in [".claude-plugin/plugin.json", ".codex-plugin/plugin.json", "mcpb/manifest.json"]:
            self.assertEqual(load(path)["version"], tag[1:], path)

    def test_codex_skill_copy_is_current(self):
        self.assertEqual(plugins.COPY.read_text(encoding="utf-8"), plugins.render())
        subprocess.run([sys.executable, "-I", str(ROOT / "scripts/plugins.py"), "--check"], check=True)
        for target in plugins.LINK.findall(plugins.render()):
            path = (plugins.COPY.parent / target.split("#")[0]).resolve()
            self.assertTrue(path.is_file(), target)
            self.assertTrue(path.is_relative_to(ROOT), target)

    def test_claude_server_takes_everything_from_the_host(self):
        manifest = load(".claude-plugin/plugin.json")
        self.assertEqual(set(manifest["userConfig"]), {"binary", "home", "peer"})
        for option in manifest["userConfig"].values():
            self.assertTrue(option["required"])
            self.assertNotIn("sensitive", option)
            self.assertNotIn("default", option)
        self.assertEqual(manifest["mcpServers"], {"motepost": {
            "command": "${user_config.binary}",
            "args": ["mcp", "--peer", "${user_config.peer}"],
            "env": {"MOTEPOST_HOME": "${user_config.home}"},
        }})
        self.assertEqual(manifest["network"], {"hosts": []})
        for key in ["hooks", "monitors", "lspServers", "commands", "agents"]:
            self.assertNotIn(key, manifest)
        self.assertFalse((ROOT / ".mcp.json").exists())
        self.assertFalse((ROOT / "hooks").exists())
        self.assertFalse((ROOT / "skills").exists(), "a skills/ folder would replace the root SKILL.md")

    def test_codex_package_is_skills_only(self):
        manifest = load(".codex-plugin/plugin.json")
        for key in ["hooks", "mcpServers", "apps"]:
            self.assertNotIn(key, manifest)
        self.assertTrue(manifest["requires_local_executor"])
        self.assertEqual(manifest["skills"], "./codex/skills/")
        face = manifest["interface"]
        self.assertLessEqual(len(face["displayName"]), 30)
        self.assertLessEqual(len(face["shortDescription"]), 30)
        self.assertLessEqual(len(face["longDescription"]), 4000)
        for prompt in face["defaultPrompt"]:
            self.assertLessEqual(len(prompt), 128)
        for path in {face["logo"], face["composerIcon"], load(".claude-plugin/plugin.json")["icon"]}:
            width, height = png_size(path)
            self.assertEqual(width, height)
            self.assertGreaterEqual(width, 512)

    def test_marketplaces_list_this_plugin(self):
        claude = load(".claude-plugin/marketplace.json")
        self.assertEqual(claude["plugins"], [{"name": "motepost", "source": "./"}])
        codex = load(".agents/plugins/marketplace.json")
        entry, = codex["plugins"]
        self.assertEqual(entry["name"], load(".codex-plugin/plugin.json")["name"])
        self.assertEqual(entry["source"], {"source": "local", "path": "./"})


if __name__ == "__main__":
    unittest.main()
