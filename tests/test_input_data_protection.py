"""Untrusted input and data protection (review findings INP-04, INP-07, INP-08, DATA-02, DATA-05, DATA-06, DATA-07 and request-text characters).

Each test names the user-visible promise it holds: an HTML or SVG attachment is refused wherever its markup starts; a suggested Git command
pastes back to the same path and an API answer does not carry the controller's checkout path; the repository's schemas/ folder agrees with
the schemas the product validates with; known secret forms are redacted; a backup's manifest says exactly what its database copy holds;
the key-exposure steps are written down; the controller's private folders are private whatever the umask.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import tempfile
import tomllib
import unittest
from pathlib import Path

from forgecommand import attention, documents, operator_commands, security
from forgecommand.database import Database
from forgecommand.documents import DocumentRefused
from forgecommand.intents import IntentInvalid
from forgecommand.intents import _clean_text

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SCHEMAS = ROOT / "src" / "forgecommand" / "schemas"
TOP_LEVEL_ONLY = {"policy.schema.json", "repository-registry.schema.json", "retry-policy.schema.json", "task-brief.schema.json", "task-packet.schema.json"}


class AttachmentMarkupTests(unittest.TestCase):
    """INP-04: the refusal looks at the whole text, not only the first 1,024 characters."""

    def test_padded_html_is_refused(self) -> None:
        with self.assertRaises(DocumentRefused):
            documents.sniff((" " * 1100 + "<html><script>alert(1)</script></html>").encode(), "page.html", "text/plain")

    def test_comment_first_svg_is_refused(self) -> None:
        with self.assertRaises(DocumentRefused):
            documents.sniff(b"<!-- c --><svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>", "pic.svg", None)

    def test_comments_and_whitespace_before_markup_are_skipped(self) -> None:
        with self.assertRaises(DocumentRefused):
            documents.sniff(("<!-- a -->\n" * 200 + "  <script>alert(1)</script>\n").encode(), "notes.txt", None)

    def test_late_html_doctype_in_plain_words_is_accepted(self) -> None:
        # Browsers sniff the start of a file, so markup after ordinary words does not turn a note into a page.
        self.assertEqual("text/plain", documents.sniff(("plain words\n" * 400 + "<!DOCTYPE html><p>x</p>\n").encode(), "notes.txt", None))

    def test_markdown_with_an_html_example_in_a_code_block_is_accepted(self) -> None:
        note = b"# How to write a page\n\n```html\n<!doctype html>\n<html><body>hi</body></html>\n```\n"
        self.assertEqual("text/markdown", documents.sniff(note, "page-howto.md", None))

    def test_comment_then_doctype_is_refused(self) -> None:
        with self.assertRaises(DocumentRefused):
            documents.sniff(b"<!-- x -->\n<!doctype html>\n<p>x</p>\n", "notes.txt", None)

    def test_bom_and_padding_before_svg_is_refused(self) -> None:
        with self.assertRaises(DocumentRefused):
            documents.sniff(("﻿" + " \n\t" * 500 + "<svg xmlns='http://www.w3.org/2000/svg'/>").encode(), "notes.txt", None)

    def test_active_extension_is_refused_even_without_markup(self) -> None:
        for name in ("page.html", "page.htm", "page.xhtml", "pic.svg", "app.hta", "evil.desktop"):
            with self.subTest(name=name), self.assertRaises(DocumentRefused):
                documents.sniff(b"just words", name, None)

    def test_markdown_that_mentions_tags_in_code_is_still_accepted(self) -> None:
        self.assertEqual("text/markdown", documents.sniff(b"# Guide\n\nUse the `<div>` element and `a < b`.\n", "guide.md", None))


class _FakeGit:
    def review_diff_bytes(self, *_: str) -> bytes:
        return b"diff --git a/x b/x\n"


class SuggestedGitCommandTests(unittest.TestCase):
    """INP-07: quoted paths, and no host checkout path in an API answer."""

    SUMMARY = {"diff": {"checkout": "/srv/My Projects/app", "base_sha": "a" * 40, "candidate_sha": "b" * 40}}

    def test_pointer_parses_back_to_the_checkout(self) -> None:
        _, pointer = attention.full_diff(_FakeGit(), self.SUMMARY)
        words = shlex.split(pointer)
        self.assertEqual(["git", "-C", "/srv/My Projects/app", "diff", "a" * 40 + ".." + "b" * 40], words)

    def test_api_pointer_has_no_host_path(self) -> None:
        with operator_commands.suggestion_actor_placeholder():
            _, pointer = attention.full_diff(_FakeGit(), self.SUMMARY)
        self.assertNotIn("/srv/My Projects/app", pointer)
        self.assertEqual(["git", "diff", "a" * 40 + ".." + "b" * 40], shlex.split(pointer))

    def test_git_in_checkout_helper(self) -> None:
        self.assertEqual("git -C '/srv/My Projects/app'", operator_commands.git_in_checkout("/srv/My Projects/app"))
        with operator_commands.suggestion_actor_placeholder():
            self.assertEqual("git", operator_commands.git_in_checkout("/srv/My Projects/app"))

    def test_publication_commands_are_not_built_unquoted(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "request_flow.py").read_text(encoding="utf-8")
        self.assertNotIn("git -C {checkout}", source)


class SchemaFolderTests(unittest.TestCase):
    """INP-08: the top-level schemas/ folder agrees with the packaged schemas the product validates with."""

    def test_every_top_level_schema_matches_the_packaged_copy(self) -> None:
        drift = []
        for path in sorted((ROOT / "schemas").iterdir()):
            packaged = PACKAGE_SCHEMAS / path.name
            body = json.loads(path.read_text(encoding="utf-8"))
            if set(body) == {"$ref"}:
                if (path.parent / body["$ref"]).resolve() != packaged.resolve():
                    drift.append(f"{path.name}: points elsewhere")
                continue
            if not packaged.is_file():
                # A contract kept only here (the beta-era bundle, policy and packet schemas) keeps its versioned $id unchanged: the rebrand
                # classification (scripts/legacy_brand_classification.json, preserve-schema-ids) records those ids as DO_NOT_CHANGE.
                if path.name not in TOP_LEVEL_ONLY:
                    drift.append(f"{path.name}: not in the package")
            elif path.read_bytes() != packaged.read_bytes():
                drift.append(f"{path.name}: differs from the package")
        self.assertEqual([], drift)

    def test_every_schema_the_bridges_read_ships_in_a_wheel(self) -> None:
        # A wheel install has no top-level schemas/ folder: the bridges fall back to the package copy, so every schema they name must be
        # a file the pyproject package-data globs put in the wheel.
        globs = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["package-data"]["forgecommand"]
        package = ROOT / "src" / "forgecommand"
        shipped = {path.relative_to(package).as_posix() for path in package.rglob("*") if path.is_file()}
        wheel = {name for name in shipped if any(fnmatch.fnmatchcase(name, pattern) for pattern in globs)}
        source = (package / "beta_bridges.py").read_text(encoding="utf-8")
        read = set(re.findall(r'"([a-z-]+\.schema\.json)"', source))
        self.assertTrue({"deployment-profile.schema.json", "planning-bundle.schema.json", "review-bundle.schema.json"} <= read)
        self.assertEqual([], sorted(name for name in read if f"schemas/{name}" not in wheel))

    def test_the_top_level_only_list_is_current(self) -> None:
        self.assertEqual(TOP_LEVEL_ONLY, {path.name for path in (ROOT / "schemas").iterdir() if not (PACKAGE_SCHEMAS / path.name).exists()})


class RedactionGapTests(unittest.TestCase):
    """DATA-02 gaps: a bare AWS secret key beside its key id, and a password given as ``-p VALUE``."""

    SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    def test_aws_secret_beside_key_id_is_redacted(self) -> None:
        for text in (f"AKIAIOSFODNN7EXAMPLE {self.SECRET}", f"AKIAIOSFODNN7EXAMPLE,{self.SECRET}\n", f"{self.SECRET}\nAKIAIOSFODNN7EXAMPLE"):
            with self.subTest(text=text):
                out = security.redact_text(text)
                self.assertNotIn(self.SECRET, out)
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
                self.assertTrue(security.looks_secret(text))

    def test_commit_hash_beside_key_id_is_kept(self) -> None:
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertIn(sha, security.redact_text(f"AKIAIOSFODNN7EXAMPLE {sha}"))

    def test_bare_forty_character_value_alone_is_kept(self) -> None:
        self.assertIn(self.SECRET, security.redact_text(f"value {self.SECRET}"))

    def test_password_flag_p(self) -> None:
        self.assertNotIn("hunter2", security.redact_text("sshpass -p hunter2 ssh deploy@host"))
        self.assertNotIn("hunter2", security.redact_text("sshpass -phunter2 ssh deploy@host"))
        self.assertNotIn("hunter2", security.redact_text("mysql -u root -phunter2 shop"))

    def test_p_flag_that_is_not_a_password_is_kept(self) -> None:
        for text in ("ssh -p 22 host", "mkdir -p build/out", "docker run -p 8080:80 web", "scp -P 2222 a b", "python3 -m pip install -p x"):
            with self.subTest(text=text):
                self.assertEqual(text, security.redact_text(text))


class RequestTextCharacterTests(unittest.TestCase):
    """Request text refuses DEL, C1 controls and bidirectional overrides as it already refuses C0 controls."""

    def test_refused_characters(self) -> None:
        for ch in ("\x7f", "\x85", "\x9b", "‮", "⁦", "‏", "؜"):
            with self.subTest(ch=hex(ord(ch))), self.assertRaises(IntentInvalid):
                _clean_text({"text": f"fix the build {ch} now"}, "text", required=True)

    def test_ordinary_text_is_kept(self) -> None:
        text = "Fix the build.\n\tThen tidy the café menu — thanks \U0001F44D‍"
        self.assertEqual(text, _clean_text({"text": text}, "text", required=True))


class BackupWordsTests(unittest.TestCase):
    """DATA-05: no word says a backup holds no secrets; the manifest names what the database copy holds."""

    def test_source_words(self) -> None:
        backups_source = (ROOT / "src" / "forgecommand" / "backups.py").read_text(encoding="utf-8")
        self.assertNotIn("Secrets are never included", backups_source)
        self.assertNotIn('"secrets_included": False', backups_source)
        self.assertNotIn("(never secrets)", (ROOT / "src" / "forgecommand" / "cli.py").read_text(encoding="utf-8"))
        guide = (ROOT / "docs" / "guides" / "administer-from-the-cli.md").read_text(encoding="utf-8")
        self.assertNotIn("Secrets\nare never included", guide)
        self.assertIn("how to protect it", guide)

    def test_manifest_names_what_the_database_holds(self) -> None:
        from forgecommand import backups
        facts = backups.database_contents_facts()
        self.assertFalse(facts["plaintext_secrets_included"])
        self.assertTrue(facts["credential_hashes_included"])
        self.assertTrue(facts["sealed_keys_included"])
        self.assertTrue(facts["work_text_included"])

    def test_failed_check_output_is_redacted_before_it_is_stored(self) -> None:
        from forgecommand import verification_flow
        stored = verification_flow.stored_check_output("FAILED: curl --password hunter2hunter2 https://x\n" * 3)
        self.assertNotIn("hunter2hunter2", stored)


class KeyExposureStepsTests(unittest.TestCase):
    """DATA-06: the steps after a key is exposed are written down in the guides."""

    def test_guides_name_the_steps(self) -> None:
        text = (ROOT / "docs" / "operations" / "certificates.md").read_text(encoding="utf-8")
        self.assertIn("If the machine authority key was exposed", text)
        lifecycle = (ROOT / "docs" / "guides" / "administer-from-the-cli.md").read_text(encoding="utf-8")
        self.assertIn("If the credential key was exposed", lifecycle)


class PrivateFolderTests(unittest.TestCase):
    """DATA-07: the runtime and state folders are 0700 whatever the umask, and the shipped units set UMask=0077."""

    def test_database_creates_private_parents(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            old = os.umask(0o022)
            try:
                Database(Path(temp) / "root" / ".runtime" / "state" / "controller.sqlite3")
            finally:
                os.umask(old)
            for folder in (Path(temp) / "root" / ".runtime", Path(temp) / "root" / ".runtime" / "state"):
                self.assertEqual(0o700, folder.stat().st_mode & 0o777, folder)

    def test_shipped_units_set_umask(self) -> None:
        self.assertIn("\nUMask=0077\n", (ROOT / "systemd" / "forgecommand.service").read_text(encoding="utf-8"))
        self.assertIn("\nUMask=0077\n", (ROOT / "deploy" / "compose" / "backup-schedule.sh").read_text(encoding="utf-8"))
        # The units the controller writes itself (the workstation unit, the scheduled backup, the worker's user unit).  The workstation
        # template file is only attested by its digest, not rendered, so the rendered text is what is checked.
        for name in ("backup_schedule.py", "worker/user_unit.py"):
            with self.subTest(source=name):
                self.assertIn("UMask=0077", (ROOT / "src" / "forgecommand" / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
