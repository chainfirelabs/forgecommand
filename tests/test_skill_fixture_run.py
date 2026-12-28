"""FC-23.3 (D-072): running a skill's fixture, end to end with the qualification runner's own fakes.

Nothing here touches a real model endpoint, agent runtime or the live controller database.  The model server is a loopback fake, the controller of the throwaway root has a fake console, and the
agent is a seam that edits the throwaway working copy (and, like an agent that reads its skill first, refuses to work when the skill's files are not there).  Everything after that is the
controller's own code: the candidate commit, the deterministic verification of the throwaway repository's check, the integration simulation and the human gate.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand import qualification_run as qrun
from forgecommand import skill_adapters, skill_fixtures as sf, skill_lint
from forgecommand.intents import Principal
from forgecommand.runtime import omp
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.skill_fixture_world import (DOCUMENT, ENDPOINT, FIXTURE_NAME, LINE, SKILL_ID, SKILL_MD, FixtureWorld, appends_the_line, appends_the_wrong_line, fixture_files, package_files)
from tests.test_qualification_run import _edit


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class Clock:
    """A monotonic clock a test advances by hand, so a worker that never answers reaches its timeout without waiting."""

    def __init__(self, step: float) -> None:
        self.now, self.step = 0.0, step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


# ============================================================================================================ a run that records
class RunTests(FixtureWorld):
    def test_a_passing_fixture_records_pass_with_the_outcome_the_subject_the_adapter_and_the_identity(self) -> None:
        status, summary = self.run_fixture()
        self.assertEqual((0, "PASS"), (status, summary["result"]))
        (row,) = self.rows()
        kind = skill_lint.step_adapter_kind(self.settings)
        prepared = skill_adapters.prepare(self.store.read_package(self.entry["digest"]), kind)
        identity = skill_lint.adapter_identity(self.settings, kind)
        self.assertIsNotNone(identity)
        self.assertEqual((SKILL_ID, self.entry["digest"], kind, "identity", 1, identity, FIXTURE_NAME, 1, "PASS"),
                         tuple(row[key] for key in ("skill_id", "package_digest", "adapter_kind", "adapter_id", "adapter_version", "adapter_identity", "fixture_name", "suite_version", "result")))
        self.assertEqual(skill_lint.entry_subject(self.entry, kind, self.store), row["subject_digest"])        # (what the agent tool received, the key the skill lint uses too)
        (fixture,) = sf.parse(self.store.read_package(self.entry["digest"])).fixtures
        self.assertEqual(fixture.digest, row["fixture_digest"])
        outcome = json.loads(row["outcome_json"])
        self.assertEqual({"result": "PASS", "changed_files": ["NOTES.md"], "assertions": [{"kind": "last_line", "path": "NOTES.md", "passed": True}], "behaviour": "NONE",
                          "terminal_state": "HUMAN_APPROVAL_REQUIRED", "error_code": None}, outcome)
        self.assertEqual(sf.outcome_digest(outcome), row["outcome_digest"])
        self.assertEqual(hashlib.sha256(sf.canonical_json(outcome)).hexdigest(), row["outcome_digest"])
        self.assertEqual(("local-uid-%d" % os.getuid(), summary["runs"][0]["run_id"], summary["runs"][0]["outcome_digest"]), (row["created_by"], row["run_id"], row["outcome_digest"]))
        self.assertEqual(summary["adapter"], {"id": "identity", "version": 1, "kind": kind, "output_digest": prepared.output_digest, "identity": identity})

    def test_the_evidence_file_holds_the_record_the_case_details_and_the_placement_and_verifies(self) -> None:
        _status, summary = self.run_fixture()
        (row,) = [dict(item) for item in self.rows()]
        evidence = self.evidence_of(summary)
        self.assertEqual("forgecommand-skill-fixture-evidence/1", evidence["schema"])
        self.assertEqual((row["run_id"], "PASS", row["outcome_digest"]), (evidence["run_id"], evidence["result"], evidence["outcome_digest"]))
        self.assertEqual(json.loads(row["outcome_json"]), evidence["outcome"])
        self.assertEqual(self.entry["digest"], evidence["skill"]["package_digest"])
        self.assertEqual(row["adapter_identity"], evidence["skill"]["adapter"]["identity"])
        self.assertEqual(sf.parse(self.store.read_package(self.entry["digest"])).fixtures[0].document, evidence["fixture"]["document"])
        case = evidence["case"]
        self.assertTrue(case["skill_placement"]["placed"])
        self.assertEqual(case["skill_placement"]["expected_adapter"], case["skill_placement"]["frozen_adapter"])      # (the packet of the throwaway attempt shows the skill frozen with the expected record)
        self.assertEqual(("HUMAN_APPROVAL_REQUIRED", "VERIFIED", ["NOTES.md"], [True], "NONE"),
                         (case["terminal_state"], case["verification_status"], case["verified_changed_files"], case["assertion_results"], case["behaviour_result"]))
        self.assertEqual("checking the greeting skill", evidence["reason"])
        self.assertEqual((True, ""), sf.verify_evidence(self.settings, row))
        self.assertEqual(row["evidence_sha256"], hashlib.sha256(Path(summary["runs"][0]["evidence"]).read_bytes()).hexdigest())
        self.assertEqual(f"local:skill-fixtures/{row['run_id']}/evidence.json", row["evidence_ref"])
        path = Path(summary["runs"][0]["evidence"])
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertFalse(sf.verify_evidence(self.settings, row)[0])

    def test_the_run_directory_is_private_and_keeps_the_evidence_but_not_the_work(self) -> None:
        _status, summary = self.run_fixture()
        run_dir = Path(summary["runs"][0]["evidence"]).parent
        self.assertEqual(self.settings.runtime_dir / "skill-fixtures", run_dir.parent)
        self.assertEqual(0o700, run_dir.stat().st_mode & 0o777)
        self.assertEqual(0o600, (run_dir / "evidence.json").stat().st_mode & 0o777)
        self.assertEqual(["evidence.json"], sorted(item.name for item in run_dir.iterdir()))

    def test_a_fixture_whose_assertion_fails_records_fail(self) -> None:
        status, summary = self.run_fixture(appends_the_wrong_line)
        self.assertEqual((1, "FAIL"), (status, summary["result"]))
        (row,) = self.rows()
        outcome = json.loads(row["outcome_json"])
        self.assertEqual(("FAIL", [False], ["NOTES.md"], "HUMAN_APPROVAL_REQUIRED", None), (row["result"], [item["passed"] for item in outcome["assertions"]], outcome["changed_files"], outcome["terminal_state"], outcome["error_code"]))
        self.assertIn("the controller-verified candidate does not do what the task asked", summary["runs"][0]["reason"])

    def test_a_worker_that_never_answers_is_an_error_after_the_timeout_and_everything_is_cleaned_up(self) -> None:
        clock = Clock(30.0)
        status, summary = self.run_fixture(lambda *_: None, request={"timeout": 60}, worker_seam=lambda controller, context: None, monotonic=clock)
        self.assertEqual((1, "ERROR"), (status, summary["result"]))
        (row,) = self.rows()
        outcome = json.loads(row["outcome_json"])
        self.assertEqual(("ERROR", "TIMEOUT"), (row["result"], outcome["error_code"]))
        self.assertIn("timed out after 60 s", summary["runs"][0]["reason"])
        evidence = self.evidence_of(summary)
        self.assertEqual("ERROR", evidence["result"])
        self.assertIn("canceled and its worker stopped", evidence["case"]["cleanup"])
        self.assertNotIn("cleanup_error", evidence["case"])
        run_dir = Path(summary["runs"][0]["evidence"]).parent
        self.assertFalse((run_dir / "work").exists())                              # (the throwaway world is gone; the evidence stays)
        self.assertEqual((True, ""), sf.verify_evidence(self.settings, dict(row)))

    def test_the_timeout_option_replaces_the_default_and_only_in_range(self) -> None:
        seen = []
        original = qrun._drive_case

        def spy(pre, case, seams, base, details, hooks=None):
            seen.append(seams.worker_timeout)
            return original(pre, case, seams, base, details, hooks)

        with patch.object(qrun, "_drive_case", spy):
            self.run_fixture(request={"timeout": 1800})
            self.run_fixture()
        self.assertEqual([1800.0, 120.0], seen)                                    # (the test seams carry 120 s; production carries the qualification default of 900 s)
        self.assertEqual(900.0, qrun.Seams().worker_timeout)
        for bad in (59, 3601):
            with self.subTest(bad), self.assertRaisesRegex(qrun.QualificationRefusal, "outside 60 to 3600"):
                self.run_fixture(request={"timeout": bad})

    def test_an_injection_that_is_broken_on_purpose_is_an_error_the_skill_was_not_placed(self) -> None:
        nothing = lambda pre, inspector: (lambda controller, settings, repository_id: None)    # noqa: E731
        for label, behavior in (("an agent that needs its skill", appends_the_line), ("an agent that does not look", lambda worktree, case: _no_look(worktree))):
            with self.subTest(label):
                status, summary = skill_fixtures_run(self, behavior, inject=nothing)
                self.assertEqual((1, "ERROR"), (status, summary["result"]))
                self.assertIn("the skill was not placed", summary["runs"][0]["reason"])
                row = self.rows()[-1]
                self.assertEqual(("ERROR", "SKILL_NOT_PLACED"), (row["result"], json.loads(row["outcome_json"])["error_code"]))
                self.assertFalse(self.evidence_of(summary)["case"]["skill_placement"]["placed"])

    def test_a_skill_that_is_frozen_with_another_adapter_record_is_not_placed_as_expected(self) -> None:
        other = skill_adapters.SkillAdapter("identity", 2, skill_adapters.IDENTITY.kinds, skill_adapters.IDENTITY.transform)
        original = skill_adapters.ADAPTERS
        # The throwaway controller prepares the skill with whatever adapter is registered when it dispatches; the check expects the one it saw at its own preflight.
        real_prepare = sf.preflight

        def preflight_then_change(*args, **kwargs):
            pre = real_prepare(*args, **kwargs)
            skill_adapters.ADAPTERS = (other,)
            return pre

        try:
            with patch.object(sf, "preflight", preflight_then_change):
                status, summary = self.run_fixture()
        finally:
            skill_adapters.ADAPTERS = original
        self.assertEqual((1, "ERROR"), (status, summary["result"]))
        self.assertIn("the skill was not placed", summary["runs"][0]["reason"])

    def test_every_fixture_of_a_skill_runs_one_after_another_and_each_is_recorded(self) -> None:
        second = {**DOCUMENT, "objective": "Append the second line.", "assertions": [{"kind": "last_line", "path": "NOTES.md", "text": "Never written."}]}
        entry = self.register({**package_files(), **fixture_files("second-fixture", second)}, status="enabled")
        status, summary = self.run_fixture()
        self.assertEqual((1, "FAIL"), (status, summary["result"]))
        self.assertEqual([("add-notes-line", "PASS"), ("second-fixture", "FAIL")], [(item["fixture"], item["result"]) for item in summary["runs"]])
        self.assertEqual([("add-notes-line", "PASS"), ("second-fixture", "FAIL")], [(row["fixture_name"], row["result"]) for row in self.rows()])
        self.assertEqual({entry["digest"]}, {row["package_digest"] for row in self.rows()})
        self.assertEqual(len({row["run_id"] for row in self.rows()}), 2)
        status, summary = self.run_fixture(request={"fixture": "add-notes-line"})
        self.assertEqual((0, ["add-notes-line"]), (status, [item["fixture"] for item in summary["runs"]]))

    def test_what_the_controller_did_not_judge_is_an_error_and_only_a_judgement_is_a_fail(self) -> None:
        """Repair cycle 1 (planner decision 4): a missing integration simulation or a candidate commit that cannot be found is not a judgement of the work."""
        real = qrun._row
        for label, table in (("no integration simulation", "integration_jobs"), ("a candidate that cannot be found", "FROM worktrees")):
            with self.subTest(label):
                def withhold(controller, sql, args=(), _table=table):
                    return None if _table in sql else real(controller, sql, args)

                with patch.object(qrun, "_row", withhold):
                    status, summary = self.run_fixture()
                self.assertEqual((1, "ERROR"), (status, summary["result"]))
                row = self.rows()[-1]
                self.assertEqual(("ERROR", "NOT_JUDGED"), (row["result"], json.loads(row["outcome_json"])["error_code"]))
                self.assertFalse(self.evidence_of(summary)["case"]["judged"])
        status, summary = self.run_fixture(appends_the_wrong_line)
        self.assertEqual("FAIL", summary["result"])
        self.assertTrue(self.evidence_of(summary)["case"]["judged"])

    def test_the_worker_is_never_the_judge(self) -> None:
        """A worker that claims success but changed the wrong file, or changed nothing, is judged by the controller's verification alone."""
        def lies(worktree, case):
            _edit(worktree, "greet.py", lambda text: text + "# changed\n")
            return "SUCCESS", ["NOTES.md"]                      # (it says NOTES.md, it changed greet.py)

        status, summary = self.run_fixture(lies)
        self.assertNotEqual("PASS", summary["result"])
        self.assertEqual(1, status)
        self.assertNotEqual("PASS", self.rows()[-1]["result"])


def _no_look(worktree: Path) -> tuple[str, list[str]]:
    _edit(worktree, "NOTES.md", lambda text: text + LINE + "\n")
    return "SUCCESS", ["NOTES.md"]


def skill_fixtures_run(world: FixtureWorld, behavior, **kwargs):
    return sf.execute(world.fixture_request(), world.fixture_seams(behavior), **kwargs)


# ============================================================================================================ the live controller is untouched
def dump(database: Path, skip: tuple[str, ...]) -> dict[str, list[tuple]]:
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
        tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name") if name not in skip]
        return {table: [tuple(row) for row in connection.execute(f"SELECT * FROM {table}")] for table in tables}


def tree(directory: Path) -> dict[str, bytes]:
    return {str(path.relative_to(directory)): path.read_bytes() for path in sorted(directory.rglob("*")) if path.is_file()}


class LiveControllerUnchangedExceptEvidenceTests(FixtureWorld):
    def test_after_a_run_the_live_settings_assignments_store_and_database_are_byte_identical_except_the_evidence(self) -> None:
        live = SettingsStore(self.controller.db, skills=self.store)
        record = live.current()
        store_before = tree(self.settings.runtime_dir / "skills")
        rows_before = dump(Path(self.settings.database), skip=("skill_fixture_runs", "audit_events"))
        audit_before = len(self.controller.db.query("SELECT * FROM audit_events"))
        _status, summary = self.run_fixture()
        after = live.current()
        self.assertEqual((record.version, record.values, record.skill_assignments, record.skills), (after.version, after.values, after.skill_assignments, after.skills))
        self.assertEqual([], after.skill_assignments)
        self.assertEqual("registered", after.skills[0]["status"])
        self.assertEqual(store_before, tree(self.settings.runtime_dir / "skills"))
        self.assertEqual(rows_before, dump(Path(self.settings.database), skip=("skill_fixture_runs", "audit_events")))
        self.assertEqual(1, len(self.rows()))
        new_audit = self.controller.db.query("SELECT event_type FROM audit_events ORDER BY audit_id")[audit_before:]
        self.assertEqual(["SKILL_FIXTURE_RUN"], [row["event_type"] for row in new_audit])
        self.assertTrue(Path(summary["runs"][0]["evidence"]).is_file())

    def test_the_skill_is_placed_through_the_throwaway_settings_and_store_only(self) -> None:
        seen = {}

        def watch(controller, context) -> None:
            if "settings" not in seen:
                record = SettingsStore(controller.db).current()
                seen.update(settings=record, root=context.root, project=context.repository_id)

        self.run_fixture(request={}, worker_seam=lambda controller, context: (watch(controller, context), self.fixture_seams().worker_seam(controller, context))[1])
        record = seen["settings"]
        self.assertEqual([SKILL_ID], [item["id"] for item in record.skills])
        self.assertEqual(("enabled", "deployment"), (record.skills[0]["status"], record.skills[0]["scope"]))
        self.assertEqual([{"subject": f"skill:{SKILL_ID}", "target": f"project:{seen['project']}", "effect": "allow"}], record.skill_assignments)
        self.assertEqual("qualification/skill-fixture", seen["project"])
        self.assertNotEqual(self.settings.root, seen["root"])
        self.assertIn(str(self.settings.runtime_dir / "skill-fixtures"), str(seen["root"]))

    def test_no_fleet_no_qualification_and_no_activation_is_touched(self) -> None:
        before = {name: self.controller.db.query(f"SELECT COUNT(*) c FROM {name}")[0]["c"] for name in ("fleet_manifests", "fleet_activation_events", "qualification_records", "capability_claims")}
        self.run_fixture()
        self.assertEqual(before, {name: self.controller.db.query(f"SELECT COUNT(*) c FROM {name}")[0]["c"] for name in before})

    def test_the_approved_script_commands_of_the_live_settings_are_not_copied_and_not_changed(self) -> None:
        record = self.editor.current()
        self.run_fixture()
        self.assertEqual(record.command_approvals, self.editor.current().command_approvals)


# ============================================================================================================ refusals before any world is built
class PreflightTests(FixtureWorld):
    def refused(self, code: str, **options):
        built = []
        with patch.object(qrun, "prepare_case_world", side_effect=lambda *a, **k: built.append(1)), patch.object(qrun, "_drive_case", side_effect=lambda *a, **k: built.append(1)):
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                self.run_fixture(**options)
        self.assertEqual(code, caught.exception.code)
        self.assertEqual([], built, "a world was built")
        self.assertFalse((self.settings.runtime_dir / "skill-fixtures").exists(), "a run directory was made")
        self.assertEqual([], self.rows())
        self.assertIn("Next:", str(caught.exception))
        return caught.exception

    def test_an_unknown_endpoint(self) -> None:
        error = self.refused("ENDPOINT_NOT_CONFIGURED", request={"endpoint_id": "nobody"})
        self.assertIn("Configured endpoints: local-large, local-primary", str(error))

    def test_an_unreadable_agent_identity(self) -> None:
        def broken(_path):
            raise skill_lint.ConductorError("the program would not answer")

        with patch.object(skill_lint.acp_runtime, "installed_omp_version", broken):
            error = self.refused("AGENT_IDENTITY_UNKNOWN")
        self.assertIn("could not tell which build of the agent program", str(error))
        with patch.object(skill_lint, "_file_digest", lambda path: None):
            self.refused("AGENT_IDENTITY_UNKNOWN")

    def test_a_skill_that_is_not_registered(self) -> None:
        self.refused("SKILL_UNKNOWN", request={"skill_id": "nobody"})
        self.refused("SKILL_UNKNOWN", request={"skill_id": "Bad Id!"})

    def test_an_incompatible_adapter_kind(self) -> None:
        self.register(package_files(), adapter_kinds=["another-agent-tool"])
        error = self.refused("SKILL_INCOMPATIBLE")
        self.assertIn("declared for other agent tools (another-agent-tool)", str(error))

    def test_a_skill_with_no_adapter_for_the_kind(self) -> None:
        with patch.object(skill_adapters, "ADAPTERS", ()):
            self.refused("SKILL_NO_ADAPTER")

    def test_a_damaged_package(self) -> None:
        objects = self.settings.runtime_dir / "skills"
        target = next(path for path in objects.iterdir() if path.name != self.entry["digest"] and path.read_bytes() == SKILL_MD.encode())
        target.chmod(0o600)
        target.write_bytes(b"damaged")
        error = self.refused("SKILL_PACKAGE_DAMAGED")
        self.assertIn("missing or damaged", str(error))

    def test_a_principal_that_is_not_a_local_administrator(self) -> None:
        scopes = frozenset(self.admin.scopes)
        for label, principal in (("a token", Principal("token-1", "human", scopes, "token")), ("a person without the requalification scope", Principal(self.admin.principal_id, "human", scopes - {"fleet:requalify"}, "local")),
                                 ("an automation principal", Principal(self.admin.principal_id, "automation", scopes, "local")), ("a socket peer", Principal(self.admin.principal_id, "human", scopes, "socket")),
                                 ("nobody", None), ("another kind of name", Principal("someone", "human", scopes, "local"))):
            with self.subTest(label):
                self.refused("FIXTURE_NOT_ADMINISTRATOR", request={"principal": principal})

    def test_a_disabled_skill_is_refused_and_a_registered_or_validated_one_is_not(self) -> None:
        self.register(package_files(), status="disabled")
        error = self.refused("SKILL_DISABLED")
        self.assertIn("forgecommand skill enable greeting-notes", str(error))
        for status in ("registered", "validated", "enabled"):
            with self.subTest(status):
                self.register(package_files(), status=status)
                _code, summary = self.run_fixture()
                self.assertEqual("PASS", summary["result"])

    def test_a_database_without_the_ledger_is_refused_with_the_upgrade_words_before_any_world(self) -> None:
        with closing(sqlite3.connect(self.settings.database)) as connection:
            connection.execute("DROP TABLE skill_fixture_runs")
            connection.commit()
        built = []
        with patch.object(qrun, "prepare_case_world", side_effect=lambda *a, **k: built.append(1)), patch.object(qrun, "_drive_case", side_effect=lambda *a, **k: built.append(1)):
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                self.run_fixture()
        self.assertEqual(("DATABASE_NOT_UPGRADED", []), (caught.exception.code, built))
        self.assertIn("run the backed-up upgrade first", str(caught.exception))
        self.assertFalse((self.settings.runtime_dir / "skill-fixtures").exists())

    def test_the_other_things_a_run_needs(self) -> None:
        self.refused("FIXTURE_REASON_REQUIRED", request={"reason": "  "})
        self.refused("FIXTURE_UNKNOWN", request={"fixture": "nobody"})
        broken = self.register({**package_files(), "fixtures/broken/fixture.json": "{}"})
        self.assertEqual(broken["digest"], self.editor.current().skills[0]["digest"])
        self.assertIn("is missing", str(self.refused("FIXTURE_INVALID")))                                # (every fixture must read before a run of all of them starts)
        self.assertIn("is missing", str(self.refused("FIXTURE_INVALID", request={"fixture": "broken"})))
        self.register({"SKILL.md": SKILL_MD})
        self.refused("FIXTURE_NONE")

    def test_an_endpoint_with_active_worker_claims_is_not_loaded(self) -> None:
        class Claimed(sf.ReadOnlyDatabase):
            def query(self, sql, *args, **kwargs):
                return [("pane-omp:local-primary",)] if "capability_claims" in sql else super().query(sql, *args, **kwargs)

        with patch.object(sf, "ReadOnlyDatabase", Claimed):
            self.refused("ENDPOINT_IN_USE")

    def test_a_stored_claim_under_either_pane_spelling_is_in_use_and_a_machine_claim_is_not(self) -> None:
        """Read from the real table: ``<adapter>:<endpoint>`` counts under both pane spellings.  A claim named ``...@<machine>`` runs on that
        machine's own model server, which a fixture check does not load, so it leaves the endpoint free here."""
        for number, capability in enumerate((f"{omp.LEGACY_ALIASES[0]}:{ENDPOINT}", f"{omp.RUNTIME_ADAPTER_ID}:{ENDPOINT}", f"{omp.RUNTIME_ADAPTER_ID}:{ENDPOINT}@machine-one")):
            with closing(sqlite3.connect(self.controller.db.path)) as connection:  # a raw connection: foreign keys are off, so a bare claim row can be staged
                connection.execute("UPDATE capability_claims SET state='RELEASED'")
                connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id) VALUES(?,?,?,?,1,'ACTIVE','2026-10-06T00:00:00+00:00',?)",
                                   (f"claim-{number}", capability, f"task-{number}", f"attempt-{number}", "machine-one" if "@" in capability else "local"))
                connection.commit()
            with patch.object(sf.Database, "_verify_skill_fixture_runs_shape"):      # (its foreign-key check would refuse the bare claim row, which has no task)
                if "@" not in capability:
                    self.refused("ENDPOINT_IN_USE")
                    continue
                with patch.object(sf, "RepositoryRegistry", side_effect=LookupError("past the in-use check")):      # (the step right after the in-use check)
                    with self.assertRaisesRegex(LookupError, "past the in-use check"):
                        self.run_fixture()

    def test_the_run_lock_is_the_qualification_lock_for_the_endpoint(self) -> None:
        with qrun.endpoint_run_lock(self.settings, ENDPOINT):
            import threading
            outcome = []

            def other() -> None:
                try:
                    self.run_fixture()
                except qrun.QualificationRefusal as exc:
                    outcome.append(exc.code)

            thread = threading.Thread(target=other)
            thread.start()
            thread.join(30)
        self.assertEqual(["QUALIFICATION_ALREADY_RUNNING"], outcome)
        self.assertEqual([], self.rows())


# ============================================================================================================ the command line
class CommandLineTests(FixtureWorld):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(self.root), "--json", *argv])
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_fixtures_lists_them_with_their_latest_results_and_the_equivalence_line(self) -> None:
        self.run_fixture()
        code, out, err = self.run_cli("skill", "fixtures", SKILL_ID)
        self.assertEqual(0, code, err)
        shown = json.loads(out)
        self.assertEqual(SKILL_ID, shown["skill"])
        (item,) = shown["fixtures"]
        (latest,) = item["latest"]
        self.assertEqual((FIXTURE_NAME, "PASS", True, True), (item["name"], latest["result"], latest["evidence_verifies"], latest["current"]))
        self.assertEqual(skill_fixtures_not_enough(), item["equivalence"]["verdict"])
        self.assertEqual([], shown["problems"])

    def test_fixtures_of_a_skill_that_is_not_registered_is_refused(self) -> None:
        code, out, _err = self.run_cli("skill", "fixtures", "nobody")
        self.assertEqual(1, code)
        self.assertEqual("SKILL_UNKNOWN", json.loads(out)["error"]["code"])

    def test_inspect_shows_a_short_summary(self) -> None:
        self.run_fixture()
        code, out, err = self.run_cli("skill", "inspect", SKILL_ID)
        self.assertEqual(0, code, err)
        summary = json.loads(out)["fixtures"]
        self.assertEqual((True, 1, 0), (summary["ok"], summary["fixtures"], summary["problems"]))
        self.assertEqual([{"fixture": FIXTURE_NAME, "adapter_kind": skill_lint.step_adapter_kind(self.settings), "result": "PASS", "current": True}], summary["latest"])
        self.assertEqual(f"forgecommand skill fixtures {SKILL_ID}", summary["more"])

    def test_the_plain_words_view_names_each_fixture_and_what_the_result_means(self) -> None:
        self.run_fixture()
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(0, cli.main(["--root", str(self.root), "skill", "fixtures", SKILL_ID]))
        text = out.getvalue()
        for words in ("1 fixture for the skill greeting-notes", FIXTURE_NAME, "PASS", "evidence for a person to read", "forgecommand skill fixture-run greeting-notes"):
            self.assertIn(words, text)

    def test_fixture_run_refuses_in_plain_words_before_anything_runs(self) -> None:
        for argv, code in ((("skill", "fixture-run", "nobody", "--endpoint", ENDPOINT, "--reason", "x"), "SKILL_UNKNOWN"),
                           (("skill", "fixture-run", SKILL_ID, "--endpoint", "nobody", "--reason", "x"), "ENDPOINT_NOT_CONFIGURED"),
                           (("skill", "fixture-run", SKILL_ID, "--endpoint", ENDPOINT, "--reason", "x", "--timeout", "5"), "FIXTURE_TIMEOUT_INVALID"),
                           (("skill", "fixture-run", SKILL_ID, "--endpoint", ENDPOINT, "--reason", "x", "--fixture", "nobody"), "FIXTURE_UNKNOWN")):
            with self.subTest(code), patch.object(qrun, "prepare_case_world", side_effect=AssertionError("a world was built")):
                status, out, _err = self.run_cli(*argv)
                self.assertEqual(1, status)
                self.assertEqual(code, json.loads(out)["error"]["code"])
                self.assertIn("Next:", json.loads(out)["error"]["message"])
        self.assertEqual([], self.rows())
        self.assertFalse((self.settings.runtime_dir / "skill-fixtures").exists())

    def test_fixture_run_needs_the_owner_of_the_controllers_state(self) -> None:
        from forgecommand.intents import IntentAuthenticationError
        with patch("forgecommand.intents.local_principal", side_effect=IntentAuthenticationError("You are uid 1, but the state is owned by uid 2.")), \
                patch.object(qrun, "prepare_case_world", side_effect=AssertionError("a world was built")):
            status, out, _err = self.run_cli("skill", "fixture-run", SKILL_ID, "--endpoint", ENDPOINT, "--reason", "x")
        self.assertEqual(1, status)
        error = json.loads(out)["error"]
        self.assertEqual("FIXTURE_NOT_ADMINISTRATOR", error["code"])
        self.assertIn("administrator at the controller's own command line", error["message"])

    def test_fixture_run_takes_a_reason_and_an_endpoint(self) -> None:
        for argv in (("skill", "fixture-run", SKILL_ID, "--endpoint", ENDPOINT), ("skill", "fixture-run", SKILL_ID, "--reason", "x")):
            with self.subTest(argv):
                status, _out, err = self.run_cli(*argv)
                self.assertEqual(2, status)
                self.assertIn("this needs --", err)      # HO-RUN-08: the missing option is named in plain words

    def test_a_passing_run_from_the_command_line_prints_the_outcome_and_exits_zero(self) -> None:
        """The whole command, with the qualification runner's fakes standing in for the agent and the throwaway controller (nothing live is touched)."""
        seams = self.fixture_seams()
        real = sf.execute
        with patch.object(sf, "execute", lambda request, given=None, **kw: real(request, seams, **kw)):
            code, out, err = self.run_cli("skill", "fixture-run", SKILL_ID, "--endpoint", ENDPOINT, "--reason", "checking from the command line", "--timeout", "120")
        self.assertEqual(0, code, err)
        shown = json.loads(out)
        self.assertEqual(("PASS", [FIXTURE_NAME]), (shown["result"], [item["fixture"] for item in shown["runs"]]))
        self.assertEqual(1, len(self.rows()))
        self.assertEqual("checking from the command line", self.evidence_of(shown)["reason"])


def skill_fixtures_not_enough() -> str:
    return sf.NOT_ENOUGH


if __name__ == "__main__":
    unittest.main()
