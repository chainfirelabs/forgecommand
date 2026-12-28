"""The old heading ids kept as aliases (docs/USER-DOC-ALIASES.json) still lead to the right section.

Each alias names a served document and a new id that is a heading id of it; no old id equals a live heading id of the same document; the Docs API carries the aliases; and the shipped copy of the
record equals the source.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import docs_api, user_docs
from forgecommand.database import Database
from tests.test_docs_anchor_links import own_slugs, served_paths

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "USER-DOC-ALIASES.json"
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped" / "USER-DOC-ALIASES.json"


def aliases() -> dict[str, dict[str, str]]:
    return json.loads(SOURCE.read_text(encoding="utf-8"))


def heading_ids(path: str, levels: tuple[int, ...] = (2, 3)) -> set[str]:
    return {slug for level, slug in own_slugs((ROOT / path).read_text(encoding="utf-8")) if level in levels}


class AliasRecordTests(unittest.TestCase):
    def test_every_alias_names_a_served_document_and_a_new_heading_id_of_it(self) -> None:
        served = set(served_paths(ROOT))
        record = aliases()
        self.assertTrue(record)
        for path, mapping in record.items():
            self.assertIn(path, served, path)
            ids = heading_ids(path)
            for old, new in mapping.items():
                self.assertIn(new, ids, f"{path}: {old} -> {new}")

    def test_no_old_id_shadows_a_live_heading_id_of_the_same_document(self) -> None:
        for path, mapping in aliases().items():
            live = heading_ids(path, (1, 2, 3, 4, 5, 6))
            self.assertEqual(set(), set(mapping) & live, path)

    def test_named_old_ids_map_to_the_expected_new_ids(self) -> None:
        record = aliases()
        self.assertEqual("emergency-sign-in", record["docs/guides/sign-in.md"]["emergency"])
        self.assertEqual("install-with-one-command", record["docs/guides/install.md"]["install"])
        self.assertEqual("give-a-skill-or-tool-to-a-task", record["docs/guides/skills.md"]["assign"])

    def test_the_shipped_copy_equals_the_source_and_the_bundle_check_passes(self) -> None:
        self.assertEqual(SOURCE.read_bytes(), SHIPPED.read_bytes())
        done = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "bundle_user_docs.py"), "--check"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)


class AliasesInTheApiTests(unittest.TestCase):
    def setUp(self) -> None:
        docs_api.clear_cache()
        self.addCleanup(docs_api.clear_cache)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Database(Path(temp.name) / "state" / "c.db")
        self.db.migrate()

    def test_a_loaded_document_carries_its_aliases(self) -> None:
        with patch.dict("os.environ", {}, clear=False) as env:
            env.pop(user_docs.SOURCE_ENV, None)
            for path, old, expected in (("docs/guides/sign-in.md", "emergency", "emergency-sign-in"), ("docs/guides/install.md", "install", "install-with-one-command"),
                                        ("docs/guides/skills.md", "assign", "give-a-skill-or-tool-to-a-task")):
                doc = docs_api.document(self.db, user_docs.document_id(path))
                self.assertIsNotNone(doc, path)
                self.assertEqual(aliases()[path], doc["aliases"], path)
                self.assertEqual(expected, json.loads(json.dumps(doc))["aliases"][old])


if __name__ == "__main__":
    unittest.main()
