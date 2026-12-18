"""Offline checks for the standalone page, manifest and mirror layout."""

from html.parser import HTMLParser
import json
from pathlib import Path
import re
import unittest
from urllib.parse import urljoin

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "discovery"
INDEX = json.loads((HERE / "motepost.json").read_bytes())
REPO = "https://github.com/jonwiggins/motepost"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []
        self.active = []
        self.feed((HERE / "index.html").read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "href" in attrs:
            self.links.append(attrs["href"])
        if tag in {"script", "iframe", "form", "base"} or any(
            key.startswith("on") or key == "src" for key in attrs
        ):
            self.active.append(tag)


class Discovery(unittest.TestCase):
    def test_routes(self):
        page = Page()
        routes = INDEX["routes"]
        self.assertEqual(INDEX["format"], "motepost.discovery/1")
        self.assertEqual(set(routes), {"get", "mcp", "shell", "files", "none"})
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

    def test_links(self):
        tag = INDEX["tag"]
        cli = (ROOT / "cmd/motepost/main.go").read_text(encoding="utf-8")
        self.assertIn(f'const version = "{tag[1:]}"', cli)
        src = f"https://raw.githubusercontent.com/jonwiggins/motepost/{tag}/"
        self.assertEqual(INDEX["source_base"], src)
        release = f"{REPO}/releases/download/{tag}/"
        expected = {
            "contract": release + "motepost.json",
            "checksums": release + "SHA256SUMS",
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
