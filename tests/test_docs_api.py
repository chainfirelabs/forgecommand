"""FC-40.1b2: the read-only user documents API (index and one document's blocks)."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import docs_api, docs_sync, routes, user_docs
from forgecommand.database import Database

SHIPPED = Path(user_docs.__file__).resolve().parent / user_docs.SHIPPED_DIR
GOOD = "# Title\n\nA short summary.\n\n## Section\n\nSome text.\n"


BIG = (10**12, 10**13)
EMPTY_SHIPPED = {"index": {"documents": []}, "texts": {}}


def shipped_set(*documents: tuple[str, str, str]) -> dict:
    return {"index": {"documents": [{"id": i, "path": p, "sha256": hashlib.sha256(t.encode()).hexdigest()} for i, p, t in documents]}, "texts": {p: t.encode() for _i, p, t in documents}}


def listed() -> list[str]:
    return [p for p in user_docs.read_manifest((SHIPPED / "USER-DOCS.txt").read_text(encoding="utf-8")) if p not in user_docs.LINT_ALLOWANCE]


class DocsApiTests(unittest.TestCase):
    def setUp(self) -> None:
        docs_api.clear_cache()
        self.addCleanup(docs_api.clear_cache)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "state" / "c.db")
        self.db.migrate()
        self.folder = self.root / "state" / "docs"
        self.folder.mkdir()

    def write(self, rel: str, text: str) -> None:
        (self.folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.folder / rel).write_text(text, encoding="utf-8")

    def sync(self, shipped: dict | None = None, *, actor: str = "alice", admin: bool = False) -> dict:
        return docs_sync.sync(self.db, self.folder, actor=actor, is_admin=admin, shipped=EMPTY_SHIPPED if shipped is None else shipped, free_space=BIG)

    def raw(self, sql: str, args: tuple = ()) -> None:
        with self.db.transaction() as conn:
            conn.execute(sql, args)

    def test_index_order_and_fields(self) -> None:
        with patch.dict("os.environ", {}, clear=False) as env:
            env.pop(user_docs.SOURCE_ENV, None)
            result = docs_api.index(self.db)
        self.assertEqual(result["source"], "shipped")
        self.assertIsNone(result["note"])
        self.assertEqual([d["path"] for d in result["documents"]], listed())
        first = result["documents"][0]
        self.assertEqual(set(first), {"id", "path", "title", "origin", "author", "lint", "findings", "version"})
        self.assertEqual(first["id"], user_docs.document_id(first["path"]))
        self.assertEqual((first["origin"], first["author"], first["version"]), ("shipped", None, None))
        for item in result["documents"]:
            self.assertEqual(item["lint"], "clean" if item["findings"] == 0 else "findings")

    def test_allowance_documents_are_not_listed_or_served(self) -> None:
        paths = {d["path"] for d in docs_api.index(self.db)["documents"]}
        self.assertEqual(paths & user_docs.LINT_ALLOWANCE, set())
        for path in user_docs.LINT_ALLOWANCE:
            self.assertIsNone(docs_api.document(self.db, user_docs.document_id(path)))

    def test_one_document_equals_lint_manifest(self) -> None:
        paths = listed()
        parsed, _ = user_docs.lint_manifest(SHIPPED, paths)
        self.assertEqual(docs_api.document(self.db, user_docs.document_id(paths[0])), parsed[paths[0]])

    def test_bad_ids_are_not_found(self) -> None:
        for bad in ("nope", "..", "../etc/passwd", "UPPER", "a/b", "docs/guides/sign-in.md", "", "-x"):
            self.assertIsNone(docs_api.document(self.db, bad), bad)

    def test_routes_are_signed_in_reads(self) -> None:
        names = {r.pattern: r for r in routes.ROUTES if r.method == "GET"}
        for pattern in ("/api/v1/docs", "^/api/v1/docs/.+$"):
            self.assertIn(pattern, names)
            self.assertEqual(names[pattern].floor, "read")
            self.assertEqual(names[pattern].shapes, routes.SIGNED_IN)

    def test_source_choice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs" / "guides").mkdir(parents=True)
            (root / "docs" / "USER-DOCS.txt").write_text("docs/guides/one.md\n", encoding="utf-8")
            (root / "docs" / "guides" / "one.md").write_text(GOOD, encoding="utf-8")
            checkout = ("checkout", root, None)
            with patch.object(user_docs, "docs_source", return_value=checkout):
                result = docs_api.index(self.db)
            self.assertEqual(result["source"], "checkout")
            self.assertEqual([d["id"] for d in result["documents"]], ["one"])
            self.assertEqual(result["documents"][0]["title"], "Title")
            self.assertEqual(result["documents"][0]["lint"], "clean")
            with patch.object(user_docs, "docs_source", return_value=checkout):
                self.assertEqual(docs_api.document(self.db, "one")["title"], "Title")

    def test_env_choice_and_missing_manifest_fall_back(self) -> None:
        self.assertEqual(user_docs.docs_source({})[0], "shipped")
        self.assertIn(user_docs.docs_source({user_docs.SOURCE_ENV: "checkout"})[0], ("checkout", "shipped"))
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "src" / "forgecommand" / "user_docs.py"
            fake.parent.mkdir(parents=True)
            with patch.object(user_docs, "__file__", str(fake)):
                source, root, note = user_docs.docs_source({user_docs.SOURCE_ENV: "checkout"})
            self.assertEqual(source, "shipped")
            self.assertIn("no docs/USER-DOCS.txt", note)
            shipped = ("shipped", SHIPPED, note)
            with patch.object(user_docs, "docs_source", return_value=shipped):
                result = docs_api.index(self.db)
            self.assertEqual((result["source"], result["note"]), ("shipped", note))

    def test_cache_hit_and_reparse_on_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "guides").mkdir(parents=True)
            (root / "docs" / "USER-DOCS.txt").write_text("docs/guides/one.md\n", encoding="utf-8")
            page = root / "docs" / "guides" / "one.md"
            page.write_text(GOOD, encoding="utf-8")
            with patch.object(user_docs, "docs_source", return_value=("checkout", root, None)):
                first = docs_api.document(self.db, "one")
                self.assertIs(docs_api.document(self.db, "one"), first)
                page.write_text(GOOD.replace("# Title", "# Changed"), encoding="utf-8")
                second = docs_api.document(self.db, "one")
            self.assertIsNot(second, first)
            self.assertEqual(second["title"], "Changed")

    def test_cache_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "guides").mkdir(parents=True)
            (root / "docs" / "USER-DOCS.txt").write_text("docs/guides/one.md\n", encoding="utf-8")
            page = root / "docs" / "guides" / "one.md"
            with patch.object(user_docs, "docs_source", return_value=("checkout", root, None)):
                for n in range(docs_api.MAX_CACHED + 25):
                    page.write_text(GOOD + f"\nVersion {n}.\n", encoding="utf-8")
                    docs_api.document(self.db, "one")
                    self.assertLessEqual(docs_api.cached_count(), docs_api.MAX_CACHED)
        self.assertEqual(docs_api.cached_count(), docs_api.MAX_CACHED)

    # ---- FC-40.1c5: documents loaded by docs sync
    def test_a_synced_document_is_listed_after_the_shipped_set_and_served(self) -> None:
        self.write("zeta.md", GOOD.replace("# Title", "# Zeta"))
        self.write("alpha.md", GOOD.replace("# Title", "# Alpha"))
        self.assertEqual(self.sync()["loaded"], 2)
        result = docs_api.index(self.db)
        shipped = [d["path"] for d in result["documents"][:-2]]
        self.assertEqual(shipped, listed())
        alpha, zeta = result["documents"][-2:]
        self.assertEqual((alpha["id"], alpha["title"], alpha["origin"], alpha["author"], alpha["version"], alpha["lint"], alpha["findings"]), ("local-alpha", "Alpha", "synced", "alice", 1, "clean", 0))
        self.assertEqual((zeta["id"], zeta["path"] > alpha["path"]), ("local-zeta", True))
        self.assertEqual(docs_api.document(self.db, "local-alpha")["title"], "Alpha")

    def test_a_stored_document_opens_by_its_listed_id_and_the_cached_parse_is_unchanged(self) -> None:      # FC-40.1g
        self.write("alpha.md", GOOD.replace("# Title", "# Alpha"))
        self.assertEqual(self.sync()["loaded"], 1)
        listed_id = docs_api.index(self.db)["documents"][-1]["id"]
        self.assertEqual("local-alpha", listed_id)
        body = docs_api.document(self.db, listed_id)
        self.assertEqual(listed_id, body["id"])
        cached = next(i["document"] for i in docs_api._served(self.db)[1] if i["id"] == listed_id)
        self.assertNotEqual(listed_id, cached["id"])
        self.assertIsNot(body, cached)
        self.assertEqual("Alpha", body["title"])
        self.assertEqual(body["sections"], cached["sections"])

    def test_shipped_documents_return_their_own_id(self) -> None:      # FC-40.1g
        for entry in docs_api.index(self.db)["documents"]:
            self.assertEqual(entry["id"], docs_api.document(self.db, entry["id"])["id"])

    def test_a_withdrawn_document_is_not_listed_and_is_not_found(self) -> None:
        self.write("gone.md", GOOD)
        self.sync()
        self.assertEqual(docs_api.document(self.db, "local-gone")["title"], "Title")
        (self.folder / "gone.md").unlink()
        self.assertEqual(self.sync()["withdrawn"], 1)
        self.assertNotIn("local-gone", [d["id"] for d in docs_api.index(self.db)["documents"]])
        self.assertIsNone(docs_api.document(self.db, "local-gone"))

    def test_a_later_refused_version_leaves_the_earlier_text_served(self) -> None:
        self.write("keep.md", GOOD)
        self.sync()
        self.write("keep.md", GOOD + "\nPassword: huntertwo\n")
        self.assertEqual(self.sync()["refused"], 1)
        item = next(d for d in docs_api.index(self.db)["documents"] if d["id"] == "local-keep")
        self.assertEqual(item["version"], 1)
        self.assertNotIn("huntertwo", repr(docs_api.document(self.db, "local-keep")))

    def test_a_null_body_on_the_current_version_is_not_listed(self) -> None:
        self.write("pruned.md", GOOD)
        self.sync()
        self.raw("UPDATE user_document_versions SET body=NULL, body_pruned_at='2026-11-10T00:00:00+00:00' WHERE document_id='local-pruned'")
        self.assertNotIn("local-pruned", [d["id"] for d in docs_api.index(self.db)["documents"]])
        self.assertIsNone(docs_api.document(self.db, "local-pruned"))

    def test_an_administrators_version_at_a_shipped_path_is_served_until_the_shipped_text_changes(self) -> None:
        first = shipped_set(("sign-in", "docs/guides/sign-in.md", GOOD))
        with patch.object(user_docs, "docs_source", return_value=("checkout", self.root / "ck", None)):
            ck = self.root / "ck"
            (ck / "docs" / "guides").mkdir(parents=True)
            (ck / "docs" / "USER-DOCS.txt").write_text("docs/guides/sign-in.md\n", encoding="utf-8")
            page = ck / "docs" / "guides" / "sign-in.md"
            page.write_text(GOOD, encoding="utf-8")
            self.sync(first)
            self.write("guides/sign-in.md", GOOD.replace("# Title", "# Edited"))
            self.assertEqual(self.sync(first, actor="root", admin=True)["loaded"], 1)
            item = docs_api.index(self.db)["documents"][0]
            self.assertEqual((item["id"], item["origin"], item["author"], item["title"], item["version"]), ("sign-in", "shipped", "root", "Edited", 2))
            self.assertEqual(docs_api.document(self.db, "sign-in")["title"], "Edited")
            page.write_text(GOOD.replace("# Title", "# Upgraded"), encoding="utf-8")      # a new shipped text wins before any sync runs
            item = docs_api.index(self.db)["documents"][0]
            self.assertEqual((item["title"], item["author"], item["version"]), ("Upgraded", None, None))
            self.assertEqual(docs_api.document(self.db, "sign-in")["title"], "Upgraded")

    def test_hostile_markdown_in_a_synced_document_comes_back_as_literal_text(self) -> None:
        self.write("hostile.md", GOOD + "\n```\n<script>alert(1)</script>\n<img src=x onerror=y>\n```\n")
        self.assertEqual(self.sync()["loaded"], 1)
        text = repr(docs_api.document(self.db, "local-hostile"))
        self.assertIn("<script>alert(1)</script>", text)
        self.assertNotIn("html", repr(sorted({b.get("type") for s in docs_api.document(self.db, "local-hostile")["sections"] for b in s["blocks"]})).lower())

    def test_the_same_text_at_two_paths_resolves_its_relative_links_from_its_own_path(self) -> None:
        body = GOOD + "\nSee [the target](target.md).\n"
        for folder in ("a", "b"):
            self.write(f"{folder}/one.md", body)
            self.write(f"{folder}/target.md", GOOD.replace("# Title", f"# Target {folder}"))
        self.assertEqual(self.sync()["loaded"], 4)
        found = {}
        for folder in ("a", "b"):
            runs = [r for s in docs_api.document(self.db, f"local-{folder}-one")["sections"] for b in s["blocks"] for r in b.get("runs", []) if r.get("t") == "doc"]
            found[folder] = [r["doc"] for r in runs]
        self.assertEqual(found, {"a": ["local-a-target"], "b": ["local-b-target"]})

    def test_a_database_error_propagates(self) -> None:
        broken = Database(self.root / "missing" / "none.db")
        with self.assertRaises(Exception):  # noqa: B017 - any error: there is no shipped-only fallback
            docs_api.index(broken)

    def test_stored_documents_share_the_cache_bound(self) -> None:
        with patch.object(docs_api, "MAX_CACHED", 6):
            for n in range(20):
                self.write("one.md", GOOD + f"\nVersion {n}.\n")
                self.sync()
                docs_api.index(self.db)
                self.assertLessEqual(docs_api.cached_count(), 6)
            self.assertEqual(docs_api.cached_count(), 6)
        for bad in ("a/b", "../x", "one.md"):
            self.assertIsNone(docs_api.document(self.db, bad), bad)


if __name__ == "__main__":
    unittest.main()
