"""Offline checks for the standalone page, manifest, skill and mirror layout."""

import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urljoin
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "discovery"
INDEX = json.loads((HERE / "motepost.json").read_bytes())
REPO = "https://github.com/jonwiggins/motepost"


class Page(HTMLParser):
    def __init__(self, path=HERE / "index.html"):
        super().__init__()
        self.ids = []
        self.links = []
        self.active = []
        self.canonical = []
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "href" in attrs:
            self.links.append(attrs["href"])
        if tag == "link" and attrs.get("rel") == "canonical":
            self.canonical.append(attrs["href"])
        if tag in {"script", "iframe", "form", "base"} or any(
            key.startswith("on") or key == "src" for key in attrs
        ):
            self.active.append(tag)


class Discovery(unittest.TestCase):
    def test_routes(self):
        page = Page()
        routes = INDEX["routes"]
        self.assertEqual(INDEX["format"], "motepost.discovery/1")
        self.assertEqual(set(routes), {"get", "mcp", "shell", "files", "none", "portable", "functions"})
        self.assertCountEqual(routes, page.ids)
        self.assertCountEqual(routes, [s[1:] for s in page.links if s.startswith("#")])
        self.assertFalse(page.active)
        for name, route in routes.items():
            self.assertIn(route["guide"], INDEX["resources"])
            self.assertTrue(route["first"])
            self.assertEqual(bool(route["requires"]), name != "none")

    def test_mirror(self):
        base = "https://mirror.invalid/project/"
        for path in [".well-known/motepost", "discovery/motepost.json"]:
            self.assertEqual(
                urljoin(base + path, INDEX["schema"]), base + "body.schema.json"
            )
        self.assertEqual((HERE / INDEX["schema"]).resolve(), ROOT / "body.schema.json")
        self.assertTrue(json.loads((HERE / INDEX["schema"]).read_bytes())["examples"])
        for resource in INDEX["resources"].values():
            self.assertTrue((ROOT / resource).is_file(), resource)

    def test_skill_distribution(self):
        builder = [sys.executable, ROOT / "scripts/bootstrap.py"]
        base = "https://jonwiggins.github.io/motepost/"
        index_path = ".well-known/agent-skills/index.json"
        with tempfile.TemporaryDirectory() as tmp:
            mirror, site = Path(tmp) / "mirror", Path(tmp) / "site"
            subprocess.run([*builder, mirror], check=True)
            subprocess.run([*builder, "--pages", site], check=True)
            self.assertFalse((mirror / "sitemap.xml").exists())
            self.assertFalse(Page(mirror / "index.html").canonical)
            page = Page(site / "index.html")
            self.assertEqual(page.canonical, [base])
            self.assertFalse(page.active)
            self.assertIn(index_path, page.links)
            self.assertIn("llms.txt", page.links)
            sitemap = ET.parse(site / "sitemap.xml")
            self.assertEqual([loc.text for loc in sitemap.findall(".//{*}loc")], [base, base + "try/"])
            self.assertIn("try/", page.links)
            self.assertFalse((mirror / "try").exists())
            self.assertIn("connect-src 'none'", (site / "try/index.html").read_text())
            for name, item in INDEX["clients"].items():
                path = item["path"]
                self.assertFalse((mirror / path).exists())
                self.assertEqual(hashlib.sha256((site / path).read_bytes()).hexdigest(), item["sha256"])
                if name in ("python", "javascript"):
                    self.assertEqual(item["profiles"], [1])
                    self.assertIn(path, page.links)

            index = site / index_path
            self.assertEqual(index.read_bytes(), (mirror / index_path).read_bytes())
            data = json.loads(index.read_bytes())
            self.assertEqual(data["$schema"], "https://schemas.agentskills.io/discovery/0.2.0/schema.json")
            skill, = data["skills"]
            self.assertEqual(skill["type"], "archive")
            self.assertEqual(skill["name"], "motepost")
            self.assertRegex(skill["url"], r"^\./motepost-[0-9a-f]{64}\.zip$")
            bundle = (index.parent / skill["url"]).read_bytes()
            self.assertEqual(bundle, ((mirror / index_path).parent / skill["url"]).read_bytes())
            digest = hashlib.sha256(bundle).hexdigest()
            self.assertEqual(skill["digest"], "sha256:" + digest)
            self.assertIn(digest, skill["url"])
            with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
                guide = archive.read("SKILL.md").decode()
                self.assertIn(f'description: {skill["description"]}\n', guide)
                for path in [*INDEX["resources"].values(), "discovery/motepost.json"]:
                    self.assertEqual(archive.read(path), (ROOT / path).read_bytes())
                for entry in archive.infolist():
                    self.assertEqual(entry.external_attr >> 16, 0o100644)
                    self.assertNotIn("..", Path(entry.filename).parts)
                    self.assertFalse(Path(entry.filename).is_absolute())
                    self.assertIn(Path(entry.filename).suffix, {"", ".md", ".json", ".html", ".txt"})

    def test_links(self):
        tag = INDEX["tag"]
        self.assertEqual(json.loads((ROOT / "mcpb/manifest.json").read_bytes())["version"], tag[1:])
        cli = (ROOT / "cmd/motepost/main.go").read_text(encoding="utf-8")
        self.assertIn(f'const version = "{tag[1:]}"', cli)
        src = f"https://raw.githubusercontent.com/jonwiggins/motepost/{tag}/"
        self.assertEqual(INDEX["source_base"], src)
        release = f"{REPO}/releases/download/{tag}/"
        expected = {
            "contract": release + "motepost.json",
            "checksums": release + "SHA256SUMS",
            "mcp_bundle": release + "motepost.mcpb",
        }
        self.assertEqual(INDEX["release"], expected)
        external = {*expected.values(), f"{REPO}/releases/tag/{tag}"}
        docs = ROOT / "docs"
        guide = (docs / "discovery.md").read_text(encoding="utf-8")
        page = Page()
        self.assertIn("motepost.json", page.links)
        self.assertIn(INDEX["schema"], page.links)
        for folder, links in [
            (HERE, page.links),
            (docs, re.findall(r"\]\(([^)]+)\)", guide)),
        ]:
            for url in links:
                if url.startswith("#") or url in external:
                    continue
                path = ROOT / url[len(src) :] if url.startswith(src) else folder / url
                self.assertTrue(path.is_file(), url)


if __name__ == "__main__":
    unittest.main()
