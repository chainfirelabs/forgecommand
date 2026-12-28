"""FC-40.1a: the user-document reader and lint.

* The 10 guides in ``docs/guides/*.md`` parse to exactly the entries of the shipped copy in ``src/forgecommand/docs_shipped/`` (id, title, summary, sections, blocks; the same bytes, the index's hash), and lint clean.
* Each lint rule has one failing and one passing input; hostile input stays text and carries a finding, and no block ever holds markup.
* The manifest is read and linted; the listed guides are clean.  The longer documents' findings are recorded in the scratch results of the slice, not asserted here.
"""
from __future__ import annotations

import fnmatch
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import docs_api, operator_state as ops, user_docs
from forgecommand.database import Database

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped"
PATH = "docs/guides/example.md"
KNOWN = {PATH: "example", "docs/guides/other.md": "other"}
BASE = "# Title\n\nSummary.\n\n## Part\n\n"


def lint(text: str, path: str = PATH) -> tuple[dict | None, list[dict]]:
    return user_docs.lint_bytes(path, text.encode("utf-8"), KNOWN)


def rules(text: str) -> set[str]:
    return {f["rule"] for f in lint(text)[1]}


class GuideRoundTripTests(unittest.TestCase):
    def test_every_guide_equals_its_shipped_entry(self) -> None:
        every = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        listed, known = every[:10], {p: user_docs.document_id(p) for p in every}     # a guide may link to any listed document (sign-in.md links to the identity-provider guide)
        index = {d["path"]: d for d in json.loads((SHIPPED / "index.json").read_text(encoding="utf-8"))["documents"]}
        self.assertEqual(len(listed), 10)
        for path in listed:
            shipped = (SHIPPED / path).read_bytes()
            self.assertEqual(shipped, (ROOT / path).read_bytes(), path)
            self.assertEqual(hashlib.sha256(shipped).hexdigest(), index[path]["sha256"], path)
            document, findings = user_docs.lint_bytes(path, (ROOT / path).read_bytes(), known)
            shipped_document, shipped_findings = user_docs.lint_bytes(path, shipped, known)
            self.assertEqual(findings, [], path)
            self.assertEqual(shipped_findings, [], path)
            assert document is not None and shipped_document is not None
            self.assertEqual(document["id"], index[path]["id"])
            self.assertEqual(document["title"], index[path]["title"])
            self.assertEqual(shipped_document["summary"], document["summary"])
            self.assertEqual(shipped_document["sections"], document["sections"], path)

    def test_manifest_lists_the_guides_first_then_nine_longer_documents(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        self.assertEqual(listed[:13], [f"docs/guides/{g}.md" for g in ("sign-in", "ask-for-work", "answer-a-decision", "project-controls", "cancel-with-a-reason", "reject-with-direction", "review-page", "admin-page", "read-status", "agent-map", "docs-page", "approve-a-script", "password-authenticator")])
        self.assertEqual(listed[18], "docs/guides/fleet-qualification.md")
        self.assertEqual(len(listed), 36)
        self.assertEqual(listed[-1], "CHANGELOG.md")
        self.assertEqual(listed[19], "docs/guides/cloud-access.md")
        self.assertEqual(listed[20], "docs/guides/administer-from-the-cli.md")
        self.assertEqual(listed[21], "docs/guides/machines.md")
        self.assertEqual(listed[22], "docs/guides/environments.md")
        self.assertEqual(listed[23], "docs/guides/plan-templates.md")
        self.assertEqual(listed[24], "docs/guides/adapters.md")
        self.assertEqual(listed[25], "docs/guides/identity-provider.md")
        self.assertEqual(listed[26], "docs/guides/security-assessments.md")
        self.assertEqual(listed[27], "docs/guides/skills.md")
        self.assertEqual(listed[28], "docs/guides/update-dependencies-offline.md")
        self.assertEqual(listed[29], "docs/guides/agent-tool.md")
        self.assertEqual(listed[30], "docs/guides/model-server-changes.md")
        self.assertEqual(listed[31], "docs/guides/glossary.md")
        self.assertEqual(listed[33], "docs/capabilities-deployment.md")
        self.assertEqual(len(listed[34:]), 2)
        self.assertTrue(all(not p.startswith("docs/guides/") for p in listed[32:]))
        for path in listed:
            self.assertTrue((ROOT / path).is_file(), path)

    def test_lint_manifest_reports_the_guides_clean(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        _docs, findings = user_docs.lint_manifest(ROOT)
        self.assertEqual(list(findings), listed)
        for path in listed[:12]:
            self.assertEqual(findings[path], [], path)

    def test_every_listed_file_lints_clean_unless_in_the_temporary_allowance(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        _docs, findings = user_docs.lint_manifest(ROOT)
        self.assertLessEqual(user_docs.LINT_ALLOWANCE, set(listed))
        for path in listed:
            if path in user_docs.LINT_ALLOWANCE:
                self.assertTrue(findings[path], f"{path} lints clean now: remove it from LINT_ALLOWANCE")
            else:
                self.assertEqual(findings[path], [], path)

    def test_lint_manifest_names_a_missing_file(self) -> None:
        _docs, findings = user_docs.lint_manifest(ROOT, ["docs/guides/no-such-guide.md"])
        self.assertEqual([f["rule"] for f in findings["docs/guides/no-such-guide.md"]], [user_docs.RULE_MISSING])


class ReaderTests(unittest.TestCase):
    def test_blocks_and_runs(self) -> None:
        text = (BASE + "Use `code`, **bold** and *italic* and [see](other.md#x).\n\n### Sub\n\n- one\n- two\n\n1. a\n2. b\n\n> **Note:** careful\n\n"
                "```bash\nls -l\n```\n\n| A | B |\n|---|---|\n| 1 | 2 |\n")
        document, findings = lint(text)
        self.assertEqual(findings, [])
        assert document is not None
        blocks = document["sections"][0]["blocks"]
        self.assertEqual([b["type"] for b in blocks], ["p", "heading", "list", "steps", "note", "code", "table"])
        self.assertEqual(blocks[0]["text"], "Use code, bold and italic and see.")
        self.assertEqual([r["t"] for r in blocks[0]["runs"]], ["text", "code", "text", "bold", "text", "italic", "text", "doc", "text"])
        self.assertEqual(blocks[0]["runs"][7], {"t": "doc", "text": "see", "doc": "other", "anchor": "x"})
        self.assertEqual(blocks[5], {"type": "code", "language": "bash", "text": "ls -l"})
        self.assertEqual(blocks[6], {"type": "table", "header": ["A", "B"], "rows": [["1", "2"]]})

    def test_escapes_round_trip(self) -> None:
        document, findings = lint(BASE + "Cost \\* 2 \\[x\\] `a_b` snake_case \\\\ \\<b> \\&amp;\n")
        self.assertEqual(findings, [])
        assert document is not None
        self.assertEqual(document["sections"][0]["blocks"][0]["text"], "Cost * 2 [x] a_b snake_case \\ <b> &amp;")

    def test_heading_id_defaults_to_the_slug(self) -> None:
        document, _ = lint("# T\n\nS.\n\n## Ways to sign in\n\nText.\n")
        assert document is not None
        self.assertEqual(document["sections"][0]["id"], "ways-to-sign-in")


class RuleTests(unittest.TestCase):
    def check_rule(self, rule: str, bad: str, good: str) -> None:
        self.assertIn(rule, rules(bad), rule)
        self.assertNotIn(rule, rules(good), rule)

    def test_encoding_and_size(self) -> None:
        self.assertEqual([f["rule"] for f in user_docs.lint_bytes(PATH, b"\xff\xfe", KNOWN)[1]], ["encoding"])
        self.assertEqual([f["rule"] for f in user_docs.lint_bytes(PATH, b"x" * (user_docs.MAX_BYTES + 1), KNOWN)[1]], ["size"])
        self.assertEqual(user_docs.lint_bytes(PATH, (BASE + "Fine.\n").encode(), KNOWN)[1], [])

    def test_title(self) -> None:
        self.check_rule("title", "Text\n\n## A\n\nx\n", BASE + "x\n")
        self.check_rule("title", BASE + "x\n\n# Again\n", BASE + "x\n")

    def test_summary(self) -> None:
        self.check_rule("summary", "# T\n\n## A\n\nx\n", BASE + "x\n")

    def test_heading(self) -> None:
        self.check_rule("heading", "# T\n\nS.\n\n### Skipped\n\nx\n", BASE + "### Ok\n\nx\n")
        self.check_rule("heading", BASE + "### A\n\n#### Deep\n\nx\n", BASE + "### A\n\nx\n")

    def test_duplicate_id(self) -> None:
        # a repeat is suffixed, so a clash is left only when a heading's own text reads as the suffixed id
        self.check_rule("duplicate-id", BASE + "x\n\n## Part\n\ny\n\n## Part 1\n\nz\n", BASE + "x\n\n## Part\n\ny\n\n## Other\n\nz\n")

    def test_the_braces_id_is_refused_at_any_level(self) -> None:
        for heading in ("## Part {#part}", "### Sub {#sub}"):
            with self.subTest(heading=heading):
                text = BASE + "x\n\n" + heading + "\n\ny\n" if heading.startswith("###") else "# T\n\nS.\n\n" + heading + "\n\ny\n"
                _document, findings = lint(text)
                self.assertEqual([(f["rule"], f["message"]) for f in findings],
                                 [("heading", "Remove the {#id} from this heading. The link id now comes from the heading text.")])

    def test_ids_follow_the_github_rule(self) -> None:
        text = "# Part\n\nS.\n\n## Part\n\nx\n\n## Part\n\ny\n\n### What's new? (v2.0) in `code`\n\nz\n\n## A_b  c-d\n\nw\n"
        document, findings = lint(text)
        self.assertEqual(findings[:1][0]["rule"], "heading")       # the underscore stays in the slug and is not a usable id
        assert document is not None
        self.assertEqual([s["id"] for s in document["sections"]], ["part-1", "part-2", "a_b--c-d"])
        self.assertEqual(document["sections"][1]["blocks"][1]["id"], "whats-new-v20-in-code")

    def test_a_96_character_id_is_accepted_and_a_97_is_not(self) -> None:
        self.assertEqual(lint(f"# T\n\nS.\n\n## {'a' * 96}\n\nx\n")[1], [])
        self.assertIn("heading", rules(f"# T\n\nS.\n\n## {'a' * 97}\n\nx\n"))

    def test_a_heading_with_no_letters_makes_no_id(self) -> None:
        _document, findings = lint("# T\n\nS.\n\n## ???\n\nx\n")
        self.assertEqual([(f["rule"], f["message"]) for f in findings],
                         [("heading", "This heading makes no usable link id. Use letters, digits and spaces in it.")])

    def test_an_alias_is_carried_into_the_document(self) -> None:
        document, findings = user_docs.lint_bytes(PATH, (BASE + "x\n\n### Sub\n\ny\n").encode(), KNOWN, None, {"old-part": "part", "old-sub": "sub"})
        self.assertEqual(findings, [])
        assert document is not None
        self.assertEqual(document["aliases"], {"old-part": "part", "old-sub": "sub"})
        self.assertEqual(lint(BASE + "x\n")[0]["aliases"], {})

    def test_an_alias_to_a_missing_heading_is_a_finding(self) -> None:
        _document, findings = user_docs.lint_bytes(PATH, (BASE + "x\n").encode(), KNOWN, None, {"old": "gone"})
        self.assertEqual([f["rule"] for f in findings], ["missing"])

    def test_lint_manifest_reads_the_alias_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "guides").mkdir(parents=True)
            (root / "docs" / "guides" / "example.md").write_text(BASE + "x\n", encoding="utf-8")
            (root / user_docs.ALIASES_PATH).write_text(json.dumps({PATH: {"old": "part"}}), encoding="utf-8")
            documents, findings = user_docs.lint_manifest(root, [PATH])
            self.assertEqual(findings[PATH], [])
            self.assertEqual(documents[PATH]["aliases"], {"old": "part"})
            self.assertEqual(user_docs.read_aliases(root), {PATH: {"old": "part"}})

    def test_structure(self) -> None:
        self.check_rule("structure", "# T\n\nS.\n\nExtra.\n\n## A\n\nx\n", BASE + "x\n")

    def test_html_and_entities(self) -> None:
        self.check_rule("html", BASE + "<b>x</b>\n", BASE + "a < b and \\<b>\n")
        self.check_rule("html", BASE + "a &lt; b\n", BASE + "a \\&lt; b\n")

    def test_image_and_footnote(self) -> None:
        self.check_rule("image", BASE + "![alt](pic.png)\n", BASE + "no image\n")
        self.check_rule("footnote", BASE + "Word[^1]\n", BASE + "Word\n")

    def test_fence(self) -> None:
        self.check_rule("fence", BASE + "```\nunclosed\n", BASE + "```\nclosed\n```\n")

    def test_inline(self) -> None:
        self.check_rule("inline", BASE + "an **open bold\n", BASE + "a **closed** bold\n")
        self.check_rule("inline", BASE + "a `tick\n", BASE + "a `tick`\n")
        self.check_rule("inline", BASE + "a [bracket\n", BASE + "a \\[bracket\n")

    def test_list(self) -> None:
        self.check_rule("list", BASE + "- one\n    too deep\n", BASE + "- one\n- two\n")

    def test_table(self) -> None:
        self.check_rule("table", BASE + "| A | B |\n| 1 | 2 |\n", BASE + "| A | B |\n|---|---|\n| 1 | 2 |\n")
        self.check_rule("table", BASE + "| A | B |\n|---|---|\n| 1 |\n", BASE + "| A |\n|---|\n| 1 |\n")

    def test_quote(self) -> None:
        self.check_rule("quote", BASE + "> Just a quote\n", BASE + "> **Note:** a note\n")

    def test_links(self) -> None:
        self.check_rule("link-file", BASE + "[x](missing.md)\n", BASE + "[x](other.md)\n")
        self.check_rule("link-file", BASE + "[x](../../outside.md)\n", BASE + "[x](#part)\n")
        self.check_rule("link-scheme", BASE + "[x](javascript:alert)\n", BASE + "[x](https://example.test/a)\n")

    def test_secret(self) -> None:
        self.check_rule("secret", BASE + "key: -----BEGIN PRIVATE KEY-----\n", BASE + "Password\\: your name and your password.\n")

    def test_short_secrets_are_findings(self) -> None:
        self.assertIn("secret", rules(BASE + "Password: huntertwo\n"))
        self.assertIn("secret", rules(BASE + "Password: your name and your password.\n"))
        self.assertIn("secret", rules(BASE + 'password: "two words" and more\n'))
        # a long prose word elsewhere does not matter: only the value is judged
        self.assertIn("secret", rules(BASE + "A configuration description: password=abc\n"))
        self.assertNotIn("secret", rules(BASE + "A long prose wordxxxxxxxxxxxxxxxxxxxxxxxxx: no key here\n"))

    def test_placeholder_values_pass(self) -> None:
        for value in ("****", "......", "example", "redacted", "your-password", "your-token-here", "<password>", "<your password>"):
            self.assertNotIn("secret", rules(BASE + f"Password: {value}\n"), value)
            self.assertNotIn("secret", rules(BASE + f"token={value} and more words\n"), value)
        self.assertIn("secret", rules(BASE + "Password: examples\n"))
        self.assertIn("secret", rules(BASE + "Password: **x\n"))

    def test_external_link_is_a_link_run(self) -> None:
        document, findings = lint(BASE + "See [the site](https://example.test/a).\n")
        self.assertEqual(findings, [])
        assert document is not None
        block = document["sections"][0]["blocks"][0]
        self.assertEqual(block["text"], "See the site.")
        self.assertEqual(block["runs"][1], {"t": "link", "text": "the site", "href": "https://example.test/a", "external": True})


def load_bundler():
    spec = importlib.util.spec_from_file_location("bundle_user_docs", ROOT / "scripts" / "bundle_user_docs.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NotTestedReasonTests(unittest.TestCase):
    """RC-DOCS-READER-2 item 3: a not-tested block carries the reason phrase beside its slug; a plain block carries neither."""

    def test_every_slug_gives_its_phrase_and_a_plain_block_has_none(self) -> None:
        for slug, phrase in user_docs.NOT_TESTED_REASONS.items():
            with self.subTest(slug=slug):
                document, findings = user_docs.lint_bytes(PATH, (BASE + f"```bash not-tested={slug}\nls\n```\n").encode("utf-8"), KNOWN)
                self.assertEqual([], findings)
                block = document["sections"][0]["blocks"][0]
                self.assertEqual((slug, phrase), (block["not_tested"], block["not_tested_reason"]))
                self.assertLessEqual(len(phrase), 120)
        document, _findings = user_docs.lint_bytes(PATH, (BASE + "```bash\nls\n```\n").encode("utf-8"), KNOWN)
        self.assertNotIn("not_tested_reason", document["sections"][0]["blocks"][0])


class ShippedListTests(unittest.TestCase):
    def test_the_changelog_is_shipped_and_the_current_work_file_is_not(self) -> None:
        listed = [line.strip() for line in (ROOT / "docs" / "USER-DOCS.txt").read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        self.assertIn("CHANGELOG.md", listed)
        self.assertNotIn("ROADMAP.md", listed)
        shipped = ROOT / "src" / "forgecommand" / "docs_shipped"
        self.assertTrue((shipped / "CHANGELOG.md").is_file())
        self.assertFalse((shipped / "ROADMAP.md").exists())


class DocsSourceTests(unittest.TestCase):
    def test_unset_is_the_shipped_copy(self) -> None:
        name, root, note = user_docs.docs_source({})
        self.assertEqual((name, root.name, note), ("shipped", "docs_shipped", None))
        self.assertEqual(user_docs.docs_source({"FORGECOMMAND_DOCS_SOURCE": "shipped"})[0], "shipped")

    def test_checkout_when_set_and_found(self) -> None:
        name, root, note = user_docs.docs_source({"FORGECOMMAND_DOCS_SOURCE": "checkout"})
        self.assertEqual((name, root, note), ("checkout", ROOT, None))

    def test_checkout_set_but_missing_falls_back_with_a_note(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch) / "src" / "forgecommand"
            copy.mkdir(parents=True)
            original = user_docs.__file__
            user_docs.__file__ = str(copy / "user_docs.py")
            try:
                name, root, note = user_docs.docs_source({"FORGECOMMAND_DOCS_SOURCE": "checkout"})
            finally:
                user_docs.__file__ = original
        self.assertEqual((name, root.name), ("shipped", "docs_shipped"))
        assert note is not None
        self.assertIn("USER-DOCS.txt", note)


class ShippedCopyTests(unittest.TestCase):
    shipped = ROOT / "src" / "forgecommand" / user_docs.SHIPPED_DIR

    def test_the_copy_is_fresh(self) -> None:
        self.assertEqual(load_bundler().problems(), [], "run: python3 scripts/bundle_user_docs.py")

    def test_check_names_missing_different_and_extra_files(self) -> None:
        bundler = load_bundler()
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch) / "copy"
            bundler.write(ROOT, out)
            self.assertEqual(bundler.problems(ROOT, out), [])
            (out / "docs" / "guides" / "sign-in.md").write_bytes(b"changed")
            (out / "docs" / "guides" / "install.md").unlink()
            (out / "stale.md").write_bytes(b"x")
            found = bundler.problems(ROOT, out)
            self.assertEqual(len(found), 3)
            self.assertTrue(any("docs/guides/install.md is missing" in f for f in found))
            self.assertTrue(any("docs/guides/sign-in.md differs" in f for f in found))
            self.assertTrue(any("stale.md is extra" in f for f in found))
            bundler.write(ROOT, out)
            self.assertEqual(bundler.problems(ROOT, out), [])
            self.assertFalse((out / "stale.md").exists())

    def test_every_manifest_file_is_in_the_copy_and_the_index_has_unique_ids(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        for path in listed:
            self.assertEqual((self.shipped / path).read_bytes(), (ROOT / path).read_bytes(), path)
        self.assertEqual((self.shipped / "USER-DOCS.txt").read_bytes(), (ROOT / user_docs.MANIFEST_PATH).read_bytes())
        index = json.loads((self.shipped / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["lint_version"], user_docs.LINT_VERSION)
        self.assertEqual([d["path"] for d in index["documents"]], listed)
        ids = [d["id"] for d in index["documents"]]
        self.assertEqual(len(set(ids)), len(ids))
        self.assertEqual(("agent-map" in ids, "ref-agent-map" in ids), (True, False))
        for entry in index["documents"]:
            self.assertEqual(entry["findings"] == 0, entry["path"] not in user_docs.LINT_ALLOWANCE, entry["path"])

    def test_every_file_in_the_copy_is_package_data(self) -> None:
        patterns = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["package-data"]["forgecommand"]
        base = ROOT / "src" / "forgecommand"
        files = [p.relative_to(base).as_posix() for p in self.shipped.rglob("*") if p.is_file()]
        self.assertTrue(files)
        for name in files:
            # setuptools globs do not cross a directory: the pattern and the path must have the same depth
            self.assertTrue(any(fnmatch.fnmatchcase(name, pattern) and pattern.count("/") == name.count("/") for pattern in patterns), name)


class PageGuideLinkTests(unittest.TestCase):
    """A page links to one section of a guide. The Docs page has to serve that document, so this asks what its two routes ask."""

    def test_each_linked_section_is_served_by_the_docs_page(self) -> None:
        docs_api.clear_cache()
        self.addCleanup(docs_api.clear_cache)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db = Database(Path(temp.name) / "state" / "c.db")
        db.migrate()
        with patch.dict("os.environ", {}):
            os.environ.pop(user_docs.SOURCE_ENV, None)
            served = {d["id"] for d in docs_api.index(db)["documents"]}
            for link in (ops.NO_SERVER_GUIDE_LINK, ops.RESTORE_GUIDE_LINK):
                with self.subTest(link=link):
                    page, _, target = link.partition("#")
                    doc_id, _, anchor = target.partition("/")
                    self.assertEqual("/docs", page)
                    self.assertIn(doc_id, served, "the Docs page does not list the document the pages link to")
                    document = docs_api.document(db, doc_id)
                    assert document is not None
                    found = {section["id"] for section in document["sections"]}
                    found |= {block["id"] for section in document["sections"] for block in section["blocks"] if block["type"] == "heading"}
                    self.assertIn(anchor, found, f"{doc_id} has no heading with the id the pages link to")


class ServedLinkTests(unittest.TestCase):
    """Every link to a document, in a served guide or in a page, has to land on a document and an anchor the Docs page serves."""

    def setUp(self) -> None:
        docs_api.clear_cache()
        self.addCleanup(docs_api.clear_cache)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db = Database(Path(temp.name) / "state" / "c.db")
        db.migrate()
        with patch.dict("os.environ", {}):
            os.environ.pop(user_docs.SOURCE_ENV, None)
            self.items = docs_api.index(db)["documents"]
            self.anchors: dict[str, set[str]] = {}
            for item in self.items:
                document = docs_api.document(db, item["id"])
                if document is None:
                    continue
                found = {section["id"] for section in document["sections"]}
                found |= {block["id"] for section in document["sections"] for block in section["blocks"] if block["type"] == "heading"}
                self.anchors[item["id"]] = found
        self.id_of = {item["path"]: item["id"] for item in self.items}

    def _problem(self, doc_id: str, anchor: str) -> str | None:
        if doc_id not in self.anchors:
            return f"the Docs page does not serve a document with the id {doc_id}"
        if anchor and anchor not in self.anchors[doc_id]:
            return f"{doc_id} has no heading or section with the id {anchor}"
        return None

    def test_relative_markdown_links_in_served_documents_resolve(self) -> None:
        link = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
        failures: list[str] = []
        for item in self.items:
            if item["path"] in user_docs.LINT_ALLOWANCE:
                continue
            fenced = False
            for number, line in enumerate((ROOT / item["path"]).read_text(encoding="utf-8").splitlines(), 1):
                if line.startswith("```"):
                    fenced = not fenced
                if fenced:
                    continue
                for match in link.finditer(line):
                    target = match.group(1)
                    file_part, _, anchor = target.partition("#")
                    if "://" in file_part or not file_part.endswith(".md"):
                        continue
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(item["path"]), file_part))
                    if not resolved.startswith("docs/"):
                        continue
                    doc_id = self.id_of.get(resolved, "")
                    problem = self._problem(doc_id, anchor) if doc_id else f"{resolved} is not a document the Docs page lists"
                    if problem:
                        failures.append(f"{item['path']}:{number}: link {target}: {problem}")
        self.assertEqual(failures, [], "\n".join(failures))

    def test_changelog_is_served(self) -> None:
        entries = [item for item in self.items if item["path"] == "CHANGELOG.md"]
        self.assertEqual(len(entries), 1, "the Docs page lists CHANGELOG.md once")
        self.assertEqual(entries[0]["findings"], 0)
        self.assertNotIn("CHANGELOG.md", user_docs.LINT_ALLOWANCE)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db = Database(Path(temp.name) / "state" / "c.db")
        db.migrate()
        with patch.dict("os.environ", {}):
            os.environ.pop(user_docs.SOURCE_ENV, None)
            document = docs_api.document(db, entries[0]["id"])
        self.assertIsNotNone(document, "the Docs page can open the changelog")
        self.assertEqual(document["title"], "Changelog")
        self.assertIn("100", {section["id"] for section in document["sections"]})

    def test_docs_links_in_the_pages_resolve(self) -> None:
        link = re.compile(r"/docs#([a-z0-9-]+)(?:/([a-z0-9-]+))?")
        base = ROOT / "src" / "forgecommand"
        files = sorted(p for p in base.rglob("*") if p.suffix in (".js", ".html", ".py") and "docs_shipped" not in p.parts)
        failures: list[str] = []
        checked = 0
        for path in files:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for match in link.finditer(line):
                    checked += 1
                    problem = self._problem(match.group(1), match.group(2) or "")
                    if problem:
                        failures.append(f"{path.relative_to(ROOT).as_posix()}:{number}: link {match.group(0)}: {problem}")
        self.assertGreater(checked, 0)
        self.assertEqual(failures, [], "\n".join(failures))


class HostileInputTests(unittest.TestCase):
    def test_markup_stays_text_and_is_a_finding(self) -> None:
        text = BASE + "<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n[click](javascript:alert(1))\n\nTwo &lt;b&gt; entities\n"
        document, findings = lint(text)
        assert document is not None
        found = {f["rule"] for f in findings}
        self.assertTrue({"html", "link-scheme"} <= found)
        blocks = document["sections"][0]["blocks"]
        self.assertEqual(blocks[0]["text"], "<script>alert(1)</script>")
        self.assertEqual(blocks[1]["text"], "<img src=x onerror=alert(1)>")
        self.assertEqual(blocks[2]["text"], "click")
        self.assertEqual(blocks[3]["text"], "Two &lt;b&gt; entities")
        for block in blocks:
            self.assertEqual({r["t"] for r in block.get("runs", [])} - {"text"}, set())
            self.assertEqual(set(block), {"type", "text"})


class ApprovedScriptsWordingTests(unittest.TestCase):
    def test_restoring_a_script_names_the_page_and_the_command(self) -> None:
        text = (ROOT / "docs" / "operations" / "README.md").read_text(encoding="utf-8")
        start = text.index("## Approved skill scripts")
        section = text[start:text.index("\n## ", start + 5)]
        self.assertNotIn("`forgecommand skill approve-command`, at the workstation)", section)
        self.assertIn("Do either on the Skills and Tools page", section)
        self.assertIn("or at the workstation with `forgecommand skill approve-command`", section)


if __name__ == "__main__":
    unittest.main()
