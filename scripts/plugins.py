"""Write the Codex plugin's copy of SKILL.md, or check that it is current.

Codex loads plugin skills only from <dir>/<name>/SKILL.md and does not copy
symlinks into its plugin cache. The copy differs from SKILL.md only in its
relative links, which point back to the plugin root so they resolve offline.
"""
import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
COPY = ROOT / "codex/skills/motepost/SKILL.md"
UP = "../" * len(COPY.parent.relative_to(ROOT).parts)
LINK = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:|#|/)([^)]+)\)")


def render():
    source = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    return LINK.sub(lambda m: "](" + UP + m.group(1) + ")", source)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the copy is stale")
    args = parser.parse_args()
    text = render()
    if args.check:
        if not COPY.is_file() or COPY.read_text(encoding="utf-8") != text:
            sys.exit(f"{COPY.relative_to(ROOT)} is stale: run python3 scripts/plugins.py")
        return
    COPY.parent.mkdir(parents=True, exist_ok=True)
    COPY.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
