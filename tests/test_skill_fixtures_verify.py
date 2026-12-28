"""FC-23.3 verification pass (tester): adversarial checks of the skill fixture check that the feature's own tests do not make.

Nothing here touches a real endpoint, agent runtime or the live controller database: every run uses the qualification runner's fakes (``tests/skill_fixture_world.py``).  Gaps are written as
``expectedFailure`` tests that state the expected behaviour, so the suite stays green while each gap stays visible; when a gap is fixed the test reports an unexpected success and the decorator
is removed.  Characterization tests pin the current behaviour that is correct but easy to break.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import skill_fixtures as sf
from forgecommand import qualification_run as qrun
from forgecommand.intents import Principal
from tests import fast_fixtures
from tests.skill_fixture_world import ENDPOINT, LINE, SKILL_ID, FixtureWorld, appends_the_line, fixture_files, package_files
from tests.test_qualification_run import _edit
from tests.test_skill_fixtures import LedgerWorld, HEX


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def removes_the_skill_then_works(worktree: Path, case) -> tuple[str, list[str]]:
    """An agent that deletes the placed skill from its working copy and then does the work anyway."""
    shutil.rmtree(worktree / ".forgecommand" / "skills", ignore_errors=True)
    _edit(worktree, "NOTES.md", lambda text: text + LINE + "\n")
    return "SUCCESS", ["NOTES.md"]


class PlacementAndPreflightGaps(FixtureWorld):
    def test_an_agent_that_deletes_the_placed_skill_cannot_pass(self) -> None:
        """Characterization: the controller re-verifies the placed skill files at verification, so a deletion ends the task at REWORK and the check is FAIL, never PASS."""
        status, summary = self.run_fixture(removes_the_skill_then_works)
        self.assertEqual((1, "FAIL"), (status, summary["result"]))
        self.assertIn("REWORK", summary["runs"][0]["reason"])

    def test_a_live_database_without_the_ledger_table_is_refused_before_any_world_is_built(self) -> None:
        """GAP (medium): preflight checks that the database is readable but not that its schema is the current one.  The run then spends a live agent turn and only fails
        at the ledger insert (a ConfigurationError), leaving an orphan evidence file and no row."""
        connection = sqlite3.connect(self.settings.database)
        connection.execute("DROP TABLE skill_fixture_runs")
        connection.commit()
        connection.close()
        built = []
        original = qrun.prepare_case_world

        def spy(*args, **kwargs):
            built.append(1)
            return original(*args, **kwargs)

        with patch.object(qrun, "prepare_case_world", spy):
            with self.assertRaises(qrun.QualificationRefusal):
                self.run_fixture()
        self.assertEqual([], built)

    def test_a_disabled_skill_is_not_run_as_if_it_were_enabled(self) -> None:
        """GAP (medium): the throwaway settings are written with ``status: enabled`` whatever the live status is, and preflight never reads it.  Dispatch places only an enabled
        skill (a disabled one is never placed), so a fixture check of a disabled skill runs the skill as dispatch would not and can record a PASS for it."""
        self.register(package_files(), status="disabled")
        with patch.object(qrun, "prepare_case_world", side_effect=AssertionError("a world was built")):
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                self.run_fixture()
        self.assertEqual("SKILL_DISABLED", caught.exception.code)
        self.assertEqual([], self.rows())

    def test_a_principal_that_arrives_by_any_other_channel_is_refused(self) -> None:
        """Characterization: rights are the local, owner-named, human principal with fleet:requalify only; a network or any other auth method is refused before a world."""
        scopes = frozenset(self.admin.scopes)
        for label, method in (("a network peer", "network"), ("a web session", "session"), ("an empty method", "")):
            with self.subTest(label):
                principal = Principal(self.admin.principal_id, "human", scopes, method)
                with patch.object(qrun, "prepare_case_world", side_effect=AssertionError("a world was built")):
                    with self.assertRaises(qrun.QualificationRefusal) as caught:
                        self.run_fixture(request={"principal": principal})
                self.assertEqual("FIXTURE_NOT_ADMINISTRATOR", caught.exception.code)
        self.assertEqual([], self.rows())
        self.assertFalse((self.settings.runtime_dir / "skill-fixtures").exists())


class PureGaps(unittest.TestCase):
    def files(self, seed: bytes) -> dict[str, bytes]:
        base = {"SKILL.md": b"# skill\n", **{path: text.encode("utf-8") for path, text in fixture_files().items()}}
        base["fixtures/add-notes-line/seed/data.bin"] = seed
        return base

    def test_a_non_text_seed_file_is_a_plain_problem_not_an_exception(self) -> None:
        """GAP (low): a seed file that is not UTF-8 raises UnicodeDecodeError out of ``parse`` (which the view and preflight do not catch)."""
        parsed = sf.parse(self.files(b"\xff\xfe\x00"))
        self.assertTrue(any("data.bin" in item for item in parsed.problems))

    def test_classification_keeps_placement_first(self) -> None:
        self.assertEqual((sf.ERROR, "SKILL_NOT_PLACED"), sf._classify(True, "", {})[:2])
        self.assertEqual((sf.ERROR, "SKILL_NOT_PLACED"), sf._classify(False, "x", {"skill_placement": {"placed": False, "why": "no"}})[:2])
        self.assertEqual((sf.PASS, None), sf._classify(True, "", {"skill_placement": {"placed": True}})[:2])
        self.assertEqual((sf.FAIL, None), sf._classify(False, "content", {"skill_placement": {"placed": True}, "judged": True})[:2])
        self.assertEqual((sf.FAIL, None), sf._classify(False, "ended", {"skill_placement": {"placed": True}, "terminal_state": "REWORK"})[:2])
        self.assertEqual((sf.ERROR, "TIMEOUT"), sf._classify(False, "timed out after 60 s in state X", {"skill_placement": {"placed": True}})[:2])
        self.assertEqual((sf.ERROR, "NOT_JUDGED"), sf._classify(False, "stopped", {"skill_placement": {"placed": True}, "terminal_state": "BLOCKED"})[:2])

    def test_evidence_references_cannot_leave_the_run_directory_lexically(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            settings = type("S", (), {"runtime_dir": Path(temp) / "runtime"})
            outside = Path(temp) / "runtime" / "elsewhere"
            outside.mkdir(parents=True)
            body = b"{}"
            (outside / "evidence.json").write_bytes(body)
            digest = hashlib.sha256(body).hexdigest()
            for ref in (f"{sf.EVIDENCE_PREFIX}../elsewhere/evidence.json", f"{sf.EVIDENCE_PREFIX}/etc/passwd", "file:///etc/passwd", f"{sf.EVIDENCE_PREFIX}a/../../elsewhere/evidence.json"):
                with self.subTest(ref):
                    self.assertEqual(False, sf.verify_evidence(settings, {"evidence_ref": ref, "evidence_sha256": digest})[0])

    def test_an_evidence_file_reached_through_a_symlinked_folder_does_not_verify(self) -> None:
        """GAP (low): containment is checked on the lexical path; a run folder that is a symlink to a folder elsewhere is followed, and the file verifies if its digest matches.
        The runtime directory is the controller's own, so this needs write access that already controls the controller; the check should still refuse it."""
        with tempfile.TemporaryDirectory() as temp:
            settings = type("S", (), {"runtime_dir": Path(temp) / "runtime"})
            base = Path(temp) / "runtime" / "skill-fixtures"
            base.mkdir(parents=True)
            elsewhere = Path(temp) / "elsewhere"
            elsewhere.mkdir()
            body = b'{"x":1}'
            (elsewhere / "evidence.json").write_bytes(body)
            os.symlink(elsewhere, base / "skfx-link")
            ok, why = sf.verify_evidence(settings, {"evidence_ref": f"{sf.EVIDENCE_PREFIX}skfx-link/evidence.json", "evidence_sha256": hashlib.sha256(body).hexdigest()})
            self.assertFalse(ok, why)


class EquivalenceGaps(LedgerWorld):
    subjects = {"kind-one": "e" * 64, "kind-two": "a" * 64}

    def read(self) -> dict:
        return sf.equivalence(self.db, "example-skill", "fixture-one", self.subjects)

    def test_a_kind_that_only_fails_is_different_from_one_that_passes(self) -> None:
        """Repair cycle 1 (planner decision 2): the newest run of each kind counts whatever its result, so kind one passing and kind two failing reports DIFFERENT."""
        self.record("kind-one", subject=self.subjects["kind-one"])
        self.record("kind-two", "FAIL", subject=self.subjects["kind-two"])
        self.assertEqual((sf.DIFFERENT, ["kind-one", "kind-two"]), (self.read()["verdict"], self.read()["kinds"]))

    def test_a_kind_whose_newest_run_fails_is_not_reported_equivalent(self) -> None:
        """GAP (medium, planner's concern B): the newest PASS per kind is used even when a newer run of that kind FAILS, so a stale PASS keeps reporting EQUIVALENT
        while the latest run of the second kind fails.  The same view shows the failing row next to the equivalence line."""
        self.record("kind-one", subject=self.subjects["kind-one"])
        self.record("kind-two", subject=self.subjects["kind-two"])
        self.record("kind-two", "FAIL", subject=self.subjects["kind-two"])
        self.assertNotEqual(sf.EQUIVALENT, self.read()["verdict"])

    def test_passing_outcomes_of_one_fixture_cannot_differ_except_by_seeded_rows(self) -> None:
        """Characterization: for one fixture digest every PASS outcome is the same by construction (changed files, assertions, behaviour and terminal state are fixed by the expectation),
        so a real run can make the two kinds EQUIVALENT but never DIFFERENT; DIFFERENT is reachable only by rows the controller did not write itself."""
        self.record("kind-one", subject=self.subjects["kind-one"])
        self.record("kind-two", subject=self.subjects["kind-two"], outcome=self.outcome(changed_files=["NOTES.md", "EXTRA.md"]))
        self.assertEqual(sf.DIFFERENT, self.read()["verdict"])


if __name__ == "__main__":
    unittest.main()
