"""In-app documentation: Markdown pages shipped with the package and served to the UI.

Pages live in `docs/` as `NN-slug.md`; the number sets the reading order, its first digit the group in the Help
menu, and the first `# ` heading is the title. A fact lives on one page; other pages link to it. tests/test_docs.py checks that the pages keep up with the rules
in the code (tiers, policy gaps, enrichment sources, retention).
"""
from __future__ import annotations

import re
from pathlib import Path

DOCS = Path(__file__).parent / "docs"
GROUPS = {"1": "Get started", "2": "Do the work", "3": "How the tool decides", "4": "Set up and data"}
_NAME = re.compile(r"^\d+-([a-z0-9-]+)\.md$")


def _files() -> dict[str, Path]:
    found = {}
    for f in sorted(DOCS.glob("*.md")):
        m = _NAME.match(f.name)
        if m:
            found[m.group(1)] = f
    return found


def _title(text: str, slug: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return slug


def pages() -> list[dict]:
    out = []
    for slug, f in _files().items():
        text = f.read_text(encoding="utf-8")
        paragraphs = [p.strip() for p in text.split("\n\n")[1:] if p.strip() and not p.startswith("#")]
        summary = " ".join(paragraphs[0].split()) if paragraphs else ""
        out.append({"slug": slug, "group": GROUPS[f.name[0]], "title": _title(text, slug), "summary": summary})
    return out


def page(slug: str) -> dict | None:
    f = _files().get(slug)
    if f is None:
        return None
    text = f.read_text(encoding="utf-8")
    return {"slug": slug, "title": _title(text, slug), "markdown": text}
