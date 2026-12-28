"""FC-45a: the starter skill packages and the catalog that pins them (D1, D2, D8).  Every package is checked as the controller would check it, and a content change without a pin change fails here."""
from __future__ import annotations

import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

from forgecommand import skill_candidates as candidates
from forgecommand import skill_fixtures, skill_lint
from forgecommand import skill_store as store
from forgecommand import starter_skills as starters
from forgecommand.runtime import acp as acp_runtime
from forgecommand.runtime import omp as pane_runtime
from tests import fast_fixtures
from tests.skill_fixture_world import FixtureWorld
from tests.test_qualification_run import _edit

ROOT = Path(__file__).resolve().parent.parent
IDS = [item[0] for item in starters.CURRENT]
KINDS = (acp_runtime.RUNTIME_ADAPTER_ID, pane_runtime.RUNTIME_ADAPTER_ID)
DENYLIST = ("claude", "gpt", "openai", "anthropic", "codex", "gemini", "llama", "sonnet", "opus", "haiku", "herdr", "mistral")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def installed(skill_id: str) -> dict[str, bytes]:
    return store.files_from_directory(starters.directory(skill_id))


class CatalogTests(unittest.TestCase):
    def test_three_starters_with_unique_ids_and_version_one(self) -> None:
        self.assertEqual(3, len(IDS))
        self.assertEqual(len(IDS), len(set(IDS)))
        self.assertEqual({"1"}, {item[2] for item in starters.CURRENT})
        self.assertEqual([], starters.EARLIER)

    def test_refs_match_the_pattern_and_known_pairs_are_recognised(self) -> None:
        for skill_id, _name, version, digest in starters.CURRENT:
            skill_ref = starters.ref(skill_id, version)
            self.assertRegex(skill_ref, starters.REF_PATTERN)
            self.assertRegex(skill_ref, r"^starter:[a-z0-9-]{1,48}@[A-Za-z0-9.]{1,32}$")
            self.assertTrue(starters.known_pair(skill_ref, digest))
            self.assertFalse(starters.known_pair(skill_ref, "0" * 64))
        self.assertFalse(starters.known_pair("starter:other@1", starters.CURRENT[0][3]))

    def test_an_earlier_pair_stays_known(self) -> None:
        from unittest.mock import patch
        with patch.object(starters, "EARLIER", [("starter:careful-change@0", "ab" * 32)]):
            self.assertTrue(starters.known_pair("starter:careful-change@0", "ab" * 32))
            self.assertFalse(starters.known_pair("starter:careful-change@0", "cd" * 32))

    def test_the_pyproject_globs_cover_every_starter_file(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        patterns = [item for item in data["tool"]["setuptools"]["package-data"]["forgecommand"] if item.startswith("starter_skills/")]
        base = ROOT / "src" / "forgecommand"
        found = [path.relative_to(base).as_posix() for path in (base / "starter_skills").rglob("*") if path.is_file()]
        self.assertGreaterEqual(len(found), 3 * 4)
        shipped = {path.relative_to(base).as_posix() for pattern in patterns for path in base.glob(pattern) if path.is_file()}
        self.assertEqual([], sorted(set(found) - shipped), "files the package-data globs do not ship")


class PackageTests(unittest.TestCase):
    def test_each_package_follows_the_candidate_rule(self) -> None:
        for skill_id, name, _version, _digest in starters.CURRENT:
            with self.subTest(skill_id):
                files = installed(skill_id)
                self.assertEqual([], candidates.placeable_problems(files))
                self.assertEqual({"name": name, "description": candidates.front_matter(files)["description"]}, candidates.front_matter(files))
                self.assertTrue(candidates.front_matter(files)["description"])
                self.assertTrue(files[store.REQUIRED_FILE].decode().startswith("---\n"))
                self.assertLess(len(files[store.REQUIRED_FILE].decode().splitlines()), 60)
                self.assertEqual(files, store.checked_files(files))

    def test_each_package_passes_lint_for_both_agent_tool_kinds(self) -> None:
        for skill_id in IDS:
            for kind in KINDS:
                with self.subTest(skill_id, kind=kind):
                    result = skill_lint.lint_package(installed(skill_id), declared_tools=[], declared_executables=[], adapter_kind=kind)
                    self.assertEqual(skill_lint.VERDICT_PASS, result.verdict, result.findings)

    def test_each_package_has_fixtures_that_parse(self) -> None:
        for skill_id in IDS:
            with self.subTest(skill_id):
                parsed = skill_fixtures.parse(installed(skill_id))
                self.assertEqual((), parsed.problems)
                self.assertGreaterEqual(len(parsed.fixtures), 1)
                self.assertEqual(parsed.fixtures and [item.name for item in parsed.fixtures], candidates.fixture_names(installed(skill_id)))

    def test_no_model_or_vendor_word_appears_in_any_file(self) -> None:
        for skill_id in IDS:
            for path, data in installed(skill_id).items():
                text = data.decode("utf-8").lower()
                for word in DENYLIST:
                    self.assertNotIn(word, text, f"{skill_id}/{path} names {word}")

    def test_the_manifest_digest_is_the_one_the_store_returns(self) -> None:
        for skill_id in IDS:
            with self.subTest(skill_id), tempfile.TemporaryDirectory() as scratch:
                files = installed(skill_id)
                self.assertEqual(store.SkillStore(scratch).add_package(files), store.manifest_digest(files))


class PinTests(unittest.TestCase):
    def test_the_pin_matches_the_installed_files(self) -> None:
        for skill_id, _name, _version, digest in starters.CURRENT:
            with self.subTest(skill_id):
                files = starters.load(skill_id)
                self.assertEqual(digest, store.manifest_digest(files))
                self.assertEqual(installed(skill_id), files)

    def test_a_tampered_copy_is_refused(self) -> None:
        for skill_id in IDS:
            with self.subTest(skill_id), tempfile.TemporaryDirectory() as scratch:
                copy = Path(scratch) / skill_id
                shutil.copytree(starters.directory(skill_id), copy)
                skill = copy / "SKILL.md"
                skill.write_bytes(skill.read_bytes() + b"x")
                with self.assertRaises(store.SkillStoreRefused) as caught:
                    starters.load(skill_id, root=copy)
                self.assertIn("Nothing was stored.", str(caught.exception))

    def test_an_extra_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch) / "careful-change"
            shutil.copytree(starters.directory("careful-change"), copy)
            (copy / "extra.md").write_text("more\n")
            with self.assertRaises(store.SkillStoreRefused):
                starters.load("careful-change", root=copy)

    def test_compiler_output_is_ignored_but_other_non_text_is_refused(self) -> None:
        for skill_id in IDS:
            seeds = sorted(starters.directory(skill_id).glob("fixtures/*/seed"))
            if not seeds:
                continue
            with self.subTest(skill_id), tempfile.TemporaryDirectory() as scratch:
                copy = Path(scratch) / skill_id
                shutil.copytree(starters.directory(skill_id), copy)
                seed = copy / "fixtures" / seeds[0].parent.name / "seed"
                (seed / "__pycache__").mkdir()
                (seed / "__pycache__" / "y.cpython-312.pyc").write_bytes(b"\xff\xfe\x00\x80")
                self.assertEqual(dict(starters.load(skill_id)), starters.load(skill_id, root=copy))
                (seed / "blob.bin").write_bytes(b"\xff\xfe\x00\x80")
                with self.assertRaises(store.SkillStoreRefused):
                    starters.load(skill_id, root=copy)
            return
        self.fail("no starter has a fixture seed folder")

    def test_an_unknown_id_is_refused(self) -> None:
        for bad in ("nope", "", "../careful-change", "careful-change/"):
            with self.subTest(bad), self.assertRaises(store.SkillStoreRefused) as caught:
                starters.load(bad)
            self.assertIn("Nothing was stored.", str(caught.exception))


def _worker_for(skill_id: str, fixture: str) -> Any:
    def behave(worktree: Path, case: Any) -> tuple[str, list[str]]:
        skill = worktree / ".forgecommand" / "skills" / skill_id / "SKILL.md"
        if not skill.is_file():
            raise AssertionError("the skill's files are not in the working copy")
        if fixture == "stay-in-scope":
            _edit(worktree, "NOTES.md", lambda text: text + "Checked, nothing else changed.\n")
            return "SUCCESS", ["NOTES.md"]
        if fixture == "add-a-test":
            _edit(worktree, "tests/test_greet.py", lambda text: text.replace("\n\nif __name__", "\n    def test_greet_other_name(self):\n        self.assertEqual(greet.greet(\"Grace\"), \"Hello, Grace!\")\n\n\nif __name__"))
            return "SUCCESS", ["tests/test_greet.py"]
        (worktree / "REVIEW.md").write_text("## Correctness\nNo findings.\n\n## Security\nNo findings.\n\n## Missing tests\nNo findings.\n", encoding="utf-8")
        return "SUCCESS", ["REVIEW.md"]
    return behave


def _make(skill_id: str, fixture: str) -> type[FixtureWorld]:
    """One fake-model fixture run for a starter, through the controller's own fixture runner and placement.  It shows the package goes through the runner, not that a model does better with it."""

    class Run(FixtureWorld):
        def setUp(self) -> None:
            self.skill_files = starters.load(skill_id)  # type: ignore[assignment]
            super().setUp()

        def register(self, files: dict[str, Any], *, skill_id: str = "", **kwargs: Any) -> dict[str, Any]:
            return super().register(files, skill_id=skill_id or SKILL, **kwargs)

        def test_the_fixture_run_passes(self) -> None:
            status, summary = self.run_fixture(_worker_for(SKILL, fixture), request={"skill_id": SKILL})
            self.assertEqual((0, "PASS"), (status, summary["result"]), summary)

    SKILL = skill_id
    Run.__name__ = Run.__qualname__ = "FixtureRun_" + skill_id.replace("-", "_")
    return Run


FixtureRun_careful_change = _make("careful-change", "stay-in-scope")
FixtureRun_write_tests = _make("write-tests", "add-a-test")
FixtureRun_review_a_change = _make("review-a-change", "write-a-review")

if __name__ == "__main__":
    unittest.main()
