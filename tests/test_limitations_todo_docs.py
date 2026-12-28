"""The limitations page ships with the user documents; the repository to-do list does not."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped"
LIMITS = "docs/LIMITATIONS.md"


def listed() -> list[str]:
    text = (ROOT / "docs" / "USER-DOCS.txt").read_text(encoding="utf-8")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


class LimitationsTests(unittest.TestCase):
    def test_limitations_listed_and_shipped(self) -> None:
        self.assertTrue((ROOT / LIMITS).is_file())
        self.assertIn(LIMITS, listed())
        shipped = [p for p in SHIPPED.rglob("*") if p.name == "LIMITATIONS.md"]
        self.assertTrue(shipped)
        index = (SHIPPED / "index.json").read_text(encoding="utf-8")
        self.assertIn("LIMITATIONS", index)
        json.loads(index)


class TodoTests(unittest.TestCase):
    def test_todo_not_shipped(self) -> None:
        self.assertTrue((ROOT / "TODO.md").is_file())
        self.assertFalse([p for p in listed() if p.endswith("TODO.md")])
        self.assertFalse([p for p in SHIPPED.rglob("*") if p.name == "TODO.md"])
        index = (SHIPPED / "index.json").read_text(encoding="utf-8")
        self.assertNotIn("TODO.md", index)

    def test_entries_complete(self) -> None:
        text = (ROOT / "TODO.md").read_text(encoding="utf-8")
        parts = re.split(r"^### ", text, flags=re.M)[1:]
        self.assertGreaterEqual(len(parts), 11)
        for part in parts:
            title, _, body = part.partition("\n")
            lines = [ln for ln in body.splitlines() if ln.strip()]
            prose = [ln for ln in lines if not ln.startswith(("Depends on:", "Size:"))]
            self.assertTrue(prose, title)
            self.assertTrue(any(ln.startswith("Depends on:") and len(ln) > 12 for ln in lines), title)
            self.assertTrue(any(re.fullmatch(r"Size: [SML]", ln.strip()) for ln in lines), title)


if __name__ == "__main__":
    unittest.main()
