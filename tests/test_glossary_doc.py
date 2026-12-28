"""The Glossary guide is served on the Docs page, lints clean, lists its terms A to Z and links only to places that exist."""
from __future__ import annotations

import json
import posixpath
import re
import unittest
from pathlib import Path

from forgecommand import user_docs

ROOT = Path(__file__).resolve().parents[1]
GLOSSARY = "docs/guides/glossary.md"
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?\s*\)")
REQUIRED_TERMS = ("Controller", "Worker", "Agent", "Fleet", "Active Fleet", "Qualification")


def _lines(path: str) -> list[str]:
    """The lines of a file outside fenced code."""
    out: list[str] = []
    fenced = False
    for line in (ROOT / path).read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced:
            out.append(line)
    return out


def _headings(path: str, level: int) -> list[str]:
    mark = "#" * level + " "
    return [line[len(mark):].strip() for line in _lines(path) if line.startswith(mark)]


def _ids(path: str) -> set[str]:
    found = set()
    for line in _lines(path):
        match = re.match(r"^#{1,6}[ \t]+(.*?)[ \t]*$", line)
        if match:
            found.add(user_docs.heading_slug(match.group(1)))
    return found


class GlossaryDocTests(unittest.TestCase):
    def test_listed_and_not_allowed_to_lint_dirty(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        self.assertIn(GLOSSARY, listed)
        self.assertNotIn(GLOSSARY, user_docs.LINT_ALLOWANCE)

    def test_in_the_shipped_index(self) -> None:
        index = json.loads((ROOT / "src/forgecommand/docs_shipped/index.json").read_text(encoding="utf-8"))
        self.assertIn(GLOSSARY, [entry["path"] for entry in index["documents"]])

    def test_lints_clean(self) -> None:
        _, findings = user_docs.lint_manifest(ROOT)
        self.assertEqual(findings[GLOSSARY], [])

    def test_terms_are_in_alphabetical_order(self) -> None:
        terms = _headings(GLOSSARY, 2)
        self.assertEqual(terms, sorted(terms, key=str.casefold))

    def test_core_terms_are_present(self) -> None:
        terms = {term.casefold() for term in _headings(GLOSSARY, 2)}
        for needed in REQUIRED_TERMS:
            self.assertIn(needed.casefold(), terms)

    def test_every_link_resolves(self) -> None:
        text = "\n".join(_lines(GLOSSARY))
        links = LINK.findall(text)
        self.assertTrue(links)
        for target in links:
            path, _, anchor = target.partition("#")
            self.assertFalse(path.startswith(("http:", "https:")), target)
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(GLOSSARY), path)) if path else GLOSSARY
            listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
            self.assertIn(resolved, listed, target)
            if anchor:
                self.assertIn(anchor, _ids(resolved), target)


if __name__ == "__main__":
    unittest.main()
