"""PX-1i: ``task.finalize_candidate``, so a person finishes a changed SUCCESS ACP result from the app.

Real controller, database, Git worktree and in-process intent service with real accounts; no network, no model.
"""
from __future__ import annotations

import json
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import step_up as step_up_module
from forgecommand.errors import ConductorError
from forgecommand.intents import TOKEN_PRESETS, FINALIZE_TOKEN_REAUTH, IntentError, IntentService, ledger_actor, local_principal
from forgecommand.packets import atomic_write_json
from forgecommand.runtime.acp import process_identity
from forgecommand.service import run_maintenance_cycle
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests import test_controller
from tests.intent_world import MovableClock, REPOSITORY
from tests.password_world import GOOD


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ChangedResultWorld(unittest.TestCase):
    """A run-plan task whose worker reported a changed SUCCESS packet with no commit (the controller has not finalized it)."""

    def setUp(self) -> None:
        self.controller_tests = test_controller.ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.controller_tests.setUp()
        self.addCleanup(self.controller_tests.tearDown)
        self.controller = self.controller_tests.controller
        self.db = self.controller.db
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)

    def changed_result(self, task_id: str = "finalize-task", *, risk: str = "HIGH", path: str = "feature.txt", content: str = "candidate\n") -> dict:
        receipt = self.controller_tests.dispatch_run_owned(task_id=task_id, path=path)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET risk_class=? WHERE task_id=?", (risk, receipt["task_id"]))
        worktree = Path(receipt["worktree_path"])
        (worktree / path).write_text(content, encoding="utf-8")
        result_path, packet = self.controller_tests.result_packet(receipt, status="SUCCESS")
        packet["result_commit_sha"] = ""
        packet["changed_files"] = [path]
        atomic_write_json(result_path, packet)
        self.assertEqual("accepted", self.controller.ingest_result(result_path))
        return receipt

    def task_state(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def attempt(self, attempt_id: str):
        return self.db.query("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,))[0]


class StopAtBaseTests(ChangedResultWorld):
    def test_a_high_run_plan_with_a_changed_success_packet_stays_result_pending_on_the_controllers_own_tick(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.controller.continue_automated_pipeline(receipt["attempt_id"])
        self.controller.recover()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertIn(self.attempt(receipt["attempt_id"])["result_commit_sha"], ("", None, self.attempt(receipt["attempt_id"])["base_sha"]))
        with self.assertRaisesRegex(Exception, "awaits explicit controller candidate finalization"):
            self.controller.verify_attempt(receipt["attempt_id"])


TYPE = "task.finalize_candidate"


class FinalizeWorld(ChangedResultWorld):
    """Alex (administrator), Ann (approve on the project), Bob (review only), Cara (no access); each signs in to a session.  The service is called in-process."""

    def setUp(self) -> None:
        super().setUp()
        self.clock = MovableClock()
        self.service = IntentService(self.db, root=self.controller_tests.root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: "acp")
        self.service.credentials._n = 16      # noqa: SLF001 - a fast password hash for tests
        self.local = local_principal(os.path.dirname(str(self.controller.settings.database)))
        for name, role in (("Alex", "admin"), ("Ann", "operator"), ("Bob", "operator"), ("Cara", "operator")):
            self.service.accounts.create(name, role, actor="test")
        self.service.accounts.grant(REPOSITORY, "Ann", "approve", actor="test")
        self.service.accounts.grant(REPOSITORY, "Bob", "review", actor="test")

    def sign_in(self, name: str):
        code = self.service.credentials.issue_setup_code(name, actor="test", origin=None)["once"]["setup_code"]
        answer = self.service.sign_in({"setup_code": code, "password": GOOD, "remember": False}, address="127.0.0.1")
        return self.service.authenticate_session("Bearer " + answer["session"])

    def preview(self, principal, task_id: str) -> dict:
        return self.service.precondition(TYPE, task_id, {}, principal=principal)

    def proof(self, principal, digest: str, *, password: str = GOOD) -> str:
        return self.service.step_up(principal, {"purpose": step_up_module.TASK_FINALIZE, "target": digest, "password": password}, address="127.0.0.1")["step_up"]["proof"]

    def send(self, principal, task_id: str, proof: str | None = None, *, digest: str | None = None) -> dict:
        """Submit the finalize; a refusal before the executor is returned as {"outcome": "REFUSED", "error": {...}} so every refusal reads alike."""
        params = {} if proof is None else {"step_up": proof}
        digest = digest or self.service.precondition_digest(TYPE, task_id, {}, principal)
        envelope = self.service.new_envelope(TYPE, task_id, params, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=digest)
        try:
            return self.service.submit(principal, envelope)
        except IntentError as exc:
            return {"outcome": "REFUSED", "error": {"message": str(exc), "type": type(exc).__name__}}

    def nothing_finalized(self, receipt: dict) -> None:
        attempt = self.attempt(receipt["attempt_id"])
        self.assertIn(attempt["result_commit_sha"], ("", None, attempt["base_sha"]))
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='CANDIDATE_FINALIZED'"))
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))

    def finalized(self, receipt: dict) -> bool:
        attempt = self.attempt(receipt["attempt_id"])
        return attempt["result_commit_sha"] not in ("", None, attempt["base_sha"])

    def audits(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def message(self, answer: dict) -> str:
        return str(answer["error"]["message"])


class PreviewTests(FinalizeWorld):
    def test_an_eligible_result_shows_the_facts_the_digest_is_bound_to(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        ann = self.sign_in("Ann")
        facts = self.preview(ann, receipt["task_id"])["facts"]
        attempt = self.attempt(receipt["attempt_id"])
        self.assertEqual((receipt["task_id"], receipt["attempt_id"], "RESULT_PENDING", "HIGH", attempt["base_sha"]),
                         (facts["task_id"], facts["attempt_id"], facts["task_state"], facts["risk_class"], facts["base_sha"]))
        self.assertEqual((["feature.txt"], 1, True, True, None), (facts["changed_files"], facts["changed_file_count"], facts["needs_step_up"], facts["eligible"], facts["refusal"]))
        self.assertIn("not approval", " ".join(facts["will_happen"]))

    def test_low_risk_needs_no_step_up_and_a_long_list_is_shown_in_part_but_digested_whole(self) -> None:
        receipt = self.changed_result(risk="LOW")
        facts = self.preview(self.sign_in("Ann"), receipt["task_id"])["facts"]
        self.assertFalse(facts["needs_step_up"])
        before = facts["changed_files_digest"]
        packet = json.loads(self.attempt(receipt["attempt_id"])["result_packet_json"])
        packet["changed_files"] = [f"f{n:03d}.txt" for n in range(120)]
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps(packet), receipt["attempt_id"]))
        facts = self.preview(self.sign_in("Ann"), receipt["task_id"])["facts"]
        self.assertEqual((IntentService.FINALIZE_SHOWN_FILES, 120), (len(facts["changed_files"]), facts["changed_file_count"]))
        self.assertNotEqual(before, facts["changed_files_digest"])

    def test_a_step_that_is_not_waiting_says_so_in_plain_words(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, receipt["task_id"]))
        facts = self.preview(self.sign_in("Ann"), receipt["task_id"])["facts"]
        self.assertFalse(facts["eligible"])
        self.assertIn("not waiting", facts["refusal"])


class ApplyTests(FinalizeWorld):
    def test_low_risk_from_a_session_needs_no_step_up_and_the_person_is_the_audit_actor(self) -> None:
        receipt = self.changed_result(risk="LOW")
        ann = self.sign_in("Ann")
        done = self.send(ann, receipt["task_id"])
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertTrue(self.finalized(receipt))
        self.assertEqual(self.attempt(receipt["attempt_id"])["result_commit_sha"], done["result"]["candidate_sha"])
        rows = self.audits("CANDIDATE_FINALIZED")
        self.assertEqual([ledger_actor(ann.principal_id)], [row["actor"] for row in rows])
        self.assertEqual(0, len(self.audits("STEP_UP_USED")))

    def test_high_risk_from_a_session_needs_a_proof_for_this_preview_and_spends_it(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        ann = self.sign_in("Ann")
        digest = self.preview(ann, receipt["task_id"])["precondition_digest"]
        missing = self.send(ann, receipt["task_id"])
        self.assertEqual("FAILED", missing["outcome"], missing)
        self.assertIn("fresh confirmation", self.message(missing))
        self.nothing_finalized(receipt)
        wrong = self.send(ann, receipt["task_id"], self.proof(ann, "ab" * 32))      # a proof earned for another digest is refused and spent
        self.assertEqual("FAILED", wrong["outcome"], wrong)
        self.assertIn("confirmation is spent", self.message(wrong))
        self.nothing_finalized(receipt)
        proof = self.proof(ann, digest)
        done = self.send(ann, receipt["task_id"], proof)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(("password", True), (done["result"]["reauthenticated_by"], self.finalized(receipt)))
        self.assertEqual(1, len(self.audits("STEP_UP_USED")))
        again = self.send(ann, receipt["task_id"], proof)      # (a spent proof is never reusable; the step is also already finalized now)
        self.assertNotEqual("SUCCEEDED", again["outcome"])
        self.assertEqual([ledger_actor(ann.principal_id)], [row["actor"] for row in self.audits("CANDIDATE_FINALIZED")])

    def test_a_failure_after_the_proof_is_spent_says_the_confirmation_was_used_and_nothing_was_finalized(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        ann = self.sign_in("Ann")
        proof = self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"])
        with patch.object(type(self.controller), "finalize_candidate", side_effect=ConductorError("the working copy changed")):
            answer = self.send(ann, receipt["task_id"], proof)
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertIn("confirmation was used and nothing was finalized", self.message(answer))
        self.nothing_finalized(receipt)

    def test_the_workstation_and_a_token_need_no_proof_for_high_risk(self) -> None:
        for who in ("workstation", "token"):
            with self.subTest(who):
                receipt = self.changed_result(f"finalize-{who}", risk="HIGH", path=f"{who}.txt")
                if who == "workstation":
                    principal, expected = self.local, step_up_module.LOCAL
                else:
                    issued = self.service.token_store.issue(principal_id="ann-finalizer", kind="human", scopes=[*TOKEN_PRESETS["dashboard-actions"], "task:review"], expires_in_seconds=3600, actor="test")
                    self.service.accounts.attach("ann-finalizer", "Ann", actor="test")
                    principal, expected = self.service.token_store.authenticate("Bearer " + issued["token"]), FINALIZE_TOKEN_REAUTH
                done = self.send(principal, receipt["task_id"])
                self.assertEqual(("SUCCEEDED", expected), (done["outcome"], done["result"]["reauthenticated_by"]), done)
                self.assertTrue(self.finalized(receipt))

    def test_an_unknown_kind_of_sign_in_fails_closed_for_high_risk(self) -> None:
        import dataclasses
        receipt = self.changed_result(risk="HIGH")
        strange = dataclasses.replace(self.sign_in("Ann"), via="oidc")
        answer = self.send(strange, receipt["task_id"])
        self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
        self.nothing_finalized(receipt)

    def test_a_moved_preview_refuses_with_nothing_changed(self) -> None:
        receipt = self.changed_result(risk="LOW")
        ann = self.sign_in("Ann")
        digest = self.preview(ann, receipt["task_id"])["precondition_digest"]
        packet = json.loads(self.attempt(receipt["attempt_id"])["result_packet_json"])
        packet["changed_files"] = ["feature.txt", "extra.txt"]
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps(packet), receipt["attempt_id"]))
        answer = self.send(ann, receipt["task_id"], digest=digest)
        self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertIn("changed since", self.message(answer))
        self.nothing_finalized(receipt)

    def test_a_step_not_waiting_and_an_already_finalized_one_are_refused(self) -> None:
        receipt = self.changed_result(risk="LOW")
        ann = self.sign_in("Ann")
        self.assertEqual("SUCCEEDED", self.send(ann, receipt["task_id"])["outcome"])
        again = self.send(ann, receipt["task_id"])
        self.assertEqual("FAILED", again["outcome"], again)
        self.assertIn("already finalized", self.message(again))
        self.assertEqual(1, len(self.audits("CANDIDATE_FINALIZED")))
        other = self.changed_result("finalize-other", risk="LOW", path="other.txt")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, other["task_id"]))
        refused = self.send(ann, other["task_id"])
        self.assertEqual("FAILED", refused["outcome"], refused)
        self.assertIn("not waiting", self.message(refused))
        self.assertFalse(self.finalized(other))

    def test_below_approve_a_stranger_and_automation_are_refused_before_any_proof_is_spent(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        bob, cara = self.sign_in("Bob"), self.sign_in("Cara")
        automation = self.service.token_store.issue(principal_id="bot", kind="automation", scopes=["read", "task:review"], expires_in_seconds=3600, actor="test")
        bot = self.service.token_store.authenticate("Bearer " + automation["token"])
        for label, person in (("review only", bob), ("no access", cara), ("automation", bot)):
            with self.subTest(label):
                digest = self.service.precondition_digest(TYPE, receipt["task_id"], {})
                before = len(self.service.step_ups._live)      # noqa: SLF001
                answer = self.send(person, receipt["task_id"], digest=digest)
                self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
                self.assertEqual(before, len(self.service.step_ups._live))      # noqa: SLF001
                self.nothing_finalized(receipt)

    def test_after_finalizing_verification_no_longer_refuses_as_awaiting_finalization(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        with self.assertRaisesRegex(Exception, "awaits explicit controller candidate finalization"):
            self.controller.verify_attempt(receipt["attempt_id"])
        ann = self.sign_in("Ann")
        done = self.send(ann, receipt["task_id"], self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"]))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertNotEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]), outcome)


class StepUpEndpointTests(FinalizeWorld):
    def test_a_session_gets_a_proof_for_a_digest_in_finalize_words_and_a_bad_target_is_refused(self) -> None:
        ann = self.sign_in("Ann")
        shown = self.service.step_up(ann, {"purpose": step_up_module.TASK_FINALIZE, "target": "a1" * 32, "password": GOOD}, address="127.0.0.1")["step_up"]
        self.assertEqual((step_up_module.TASK_FINALIZE, 120), (shown["purpose"], shown["expires_in_seconds"]))
        self.assertIn("result", shown["note"])
        with self.assertRaises(IntentError):
            self.service.step_up(ann, {"purpose": step_up_module.TASK_FINALIZE, "target": "feature", "password": GOOD}, address="127.0.0.1")

    def test_the_workstation_and_a_restricted_sign_in_are_refused(self) -> None:
        with self.assertRaises(IntentError):
            self.service.step_up(self.local, {"purpose": step_up_module.TASK_FINALIZE, "target": "a1" * 32}, address="127.0.0.1")


if __name__ == "__main__":
    unittest.main()


class RealTickAfterFinalizeTests(FinalizeWorld):
    def exit_the_acp_run(self, receipt: dict) -> None:
        """The worker's ACP run ended normally (recorded EXITED, its process proven gone on the tick), as after a real run."""
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        with self.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-finalize-tick", receipt["task_id"], receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1, "c" * 64, "EXITED",
                 identity.pid, identity.boot_id, identity.start_ticks, "t" * 64, "now", "now"))

    def tick(self) -> dict:
        with patch("forgecommand.controller.process_identity", return_value=None), patch("forgecommand.controller.process_absent", return_value=True):
            run_maintenance_cycle(self.controller)
            return {"verified_attempts": [row["attempt_id"] for row in self.audits("FINALIZED_RESULT_VERIFICATION_STARTED")],
                    "rejected_results": [row["attempt_id"] for row in self.audits("RESULT_REJECTED")]}

    def test_a_high_changed_result_finalized_by_a_person_is_taken_on_by_the_controllers_own_maintenance_tick(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        before = self.tick()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]), before)
        self.assertNotIn(receipt["attempt_id"], before["verified_attempts"])
        self.assertEqual([], self.audits("CANDIDATE_FINALIZED"))
        ann = self.sign_in("Ann")
        with patch("forgecommand.controller.process_identity", return_value=None), patch("forgecommand.controller.process_absent", return_value=True):
            done = self.send(ann, receipt["task_id"], self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"]))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(1, len(self.audits("CANDIDATE_FINALIZED")))
        self.assertTrue(self.finalized(receipt))
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))      # finalizing alone moves nothing
        after = self.tick()
        self.assertNotEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]), after)
        self.assertIn(receipt["attempt_id"], after["verified_attempts"], after)
        self.assertEqual([], after["rejected_results"], after)

    def finalize_as_person(self, receipt: dict) -> None:
        ann = self.sign_in("Ann")
        with patch("forgecommand.controller.process_identity", return_value=None), patch("forgecommand.controller.process_absent", return_value=True):
            done = self.send(ann, receipt["task_id"], self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"]))
        self.assertEqual("SUCCEEDED", done["outcome"], done)

    def test_the_sweep_writes_one_audit_row_naming_the_person_and_a_second_cycle_writes_no_more(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        self.tick()
        self.finalize_as_person(receipt)
        self.tick()
        self.tick()
        rows = self.audits("FINALIZED_RESULT_VERIFICATION_STARTED")
        self.assertEqual(1, len(rows))
        details = json.loads(rows[0]["details_json"])
        self.assertEqual(self.audits("CANDIDATE_FINALIZED")[0]["actor"], details["finalized_by"])
        self.assertEqual(self.attempt(receipt["attempt_id"])["result_commit_sha"], details["commit_sha"])
        self.assertEqual(receipt["attempt_id"], details["attempt_id"])

    def finalize_as(self, receipt: dict, actor: str) -> None:
        with patch("forgecommand.controller.process_identity", return_value=None), patch("forgecommand.controller.process_absent", return_value=True):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"], actor=actor)

    def test_a_finalization_by_the_controllers_own_automation_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        self.tick()
        self.finalize_as(receipt, "controller")
        self.tick()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits("FINALIZED_RESULT_VERIFICATION_STARTED"))

    def test_a_finalization_whose_actor_is_no_signed_in_person_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        self.tick()
        self.finalize_as(receipt, "human")      # (the bare command-line default names no authenticated principal)
        self.tick()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits("FINALIZED_RESULT_VERIFICATION_STARTED"))

    def test_a_result_with_no_finalization_at_all_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        self.tick()
        self.tick()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits("FINALIZED_RESULT_VERIFICATION_STARTED"))

    def test_an_attempt_that_still_holds_an_active_lease_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.exit_the_acp_run(receipt)
        self.tick()
        self.finalize_as_person(receipt)
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='ACTIVE' WHERE attempt_id=?", (receipt["attempt_id"],))
        self.controller.verify_finalized_results()
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits("FINALIZED_RESULT_VERIFICATION_STARTED"))


class CliFinalizeThroughTheIntentTests(FinalizeWorld):
    """PX-1i-3 (I6): ``task finalize-candidate`` is the same intent as the app's, so it works while serve holds the controller lock."""

    def hold_serve_lock(self) -> None:
        from tests.test_lock_discipline import HOLDER, SRC
        import subprocess
        import sys
        state_dir = Path(self.controller.settings.database).parent
        child = subprocess.Popen([sys.executable, "-c", HOLDER, str(state_dir), "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                 env={**os.environ, "PYTHONPATH": SRC, "PYTHONDONTWRITEBYTECODE": "1"})

        def reap() -> None:
            child.stdin.close()
            child.wait(timeout=15)
            child.stdout.close()

        self.addCleanup(reap)
        self.assertEqual("ready", child.stdout.readline().strip())

    def manifest(self, paths: list) -> str:
        target = Path(self.controller_tests.root) / f"manifest-{os.urandom(4).hex()}.json"
        target.write_text(json.dumps(paths), encoding="utf-8")
        return str(target)

    def finalize(self, attempt_id: str, paths: list) -> tuple[int, dict]:
        from tests.test_lock_discipline import run_cli
        with patch("forgecommand.controller.process_identity", return_value=None), patch("forgecommand.controller.process_absent", return_value=True):
            code, out, _err = run_cli(Path(self.controller_tests.root), "task", "finalize-candidate", attempt_id, "--manifest", self.manifest(paths))
        return code, json.loads(out)

    def intent_rows(self) -> list:
        return self.db.query("SELECT * FROM controller_intents WHERE intent_type='task.finalize_candidate'")

    def test_with_serve_holding_the_lock_the_cli_finalizes_as_the_workstation_person_through_one_intent(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.hold_serve_lock()
        code, body = self.finalize(receipt["attempt_id"], ["feature.txt"])
        self.assertEqual(0, code, body)
        self.assertNotEqual("CONTROLLER_BUSY", body.get("error", {}).get("code"))
        self.assertTrue(body["finalized"], body)
        self.assertEqual(receipt["attempt_id"], body["attempt_id"])
        self.assertEqual(1, body["changed_file_count"])
        self.assertTrue(body["candidate_sha"])
        self.assertIn("reauthenticated_by", body)
        self.assertTrue(self.finalized(receipt))
        rows = self.audits("CANDIDATE_FINALIZED")
        self.assertEqual(1, len(rows))
        self.assertEqual(f"local-uid-{os.getuid()}", rows[0]["actor"])
        self.assertEqual(1, len(self.intent_rows()))

    def refused(self, receipt: dict, attempt_id: str, paths: list, *, words: str) -> None:
        code, body = self.finalize(attempt_id, paths)
        self.assertEqual(1, code, body)
        self.assertIn(words, body["error"]["message"])
        self.assertIn("Nothing was finalized.", body["error"]["message"])
        self.assertEqual([], self.audits("CANDIDATE_FINALIZED"))
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.finalized(receipt))

    def test_a_manifest_that_is_not_exactly_the_previewed_list_refuses(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.hold_serve_lock()
        self.refused(receipt, receipt["attempt_id"], ["feature.txt", "other.txt"], words="manifest")
        self.refused(receipt, receipt["attempt_id"], ["other.txt"], words="manifest")
        self.refused(receipt, receipt["attempt_id"], [], words="manifest")

    def test_a_duplicate_path_refuses(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.refused(receipt, receipt["attempt_id"], ["feature.txt", "feature.txt"], words="manifest")

    def test_an_unknown_attempt_refuses(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        self.refused(receipt, "attempt-does-not-exist", ["feature.txt"], words="not known")

    def test_an_attempt_that_is_not_the_steps_current_attempt_refuses(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=current_attempt+1 WHERE task_id=?", (receipt["task_id"],))
        self.refused(receipt, receipt["attempt_id"], ["feature.txt"], words="not the current attempt")

    def test_a_step_that_is_not_waiting_refuses(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.QUEUED, receipt["task_id"]))
        code, body = self.finalize(receipt["attempt_id"], ["feature.txt"])
        self.assertEqual(1, code, body)
        self.assertIn("Nothing was finalized.", body["error"]["message"])
        self.assertEqual([], self.audits("CANDIDATE_FINALIZED"))
        self.assertFalse(self.finalized(receipt))


class AuthorityUnderTheLockTests(FinalizeWorld):
    """PX-1i r2 (S1): the level and the credential are judged again under the execution lock, before a confirmation is spent."""

    def submit_with_revocation(self, person, receipt: dict, revoke, proof: str | None = None) -> dict:
        original = self.service._execution      # noqa: SLF001
        from contextlib import contextmanager

        @contextmanager
        def revoking(on_busy=None):
            revoke()      # (between the pre-lock authorization and the executor)
            with original(on_busy) as held:
                yield held
        with patch.object(self.service, "_execution", revoking):
            return self.send(person, receipt["task_id"], proof)

    def test_a_membership_revoked_after_authorization_refuses_with_nothing_finalized_and_the_proof_unspent(self) -> None:
        for risk in ("LOW", "HIGH"):
            with self.subTest(risk):
                receipt = self.changed_result(f"revoked-{risk.lower()}", risk=risk)
                ann = self.sign_in("Ann")
                proof = self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"]) if risk == "HIGH" else None
                live = len(self.service.step_ups._live)      # noqa: SLF001
                answer = self.submit_with_revocation(ann, receipt, lambda: self.service.accounts.revoke(REPOSITORY, "Ann", actor="test"), proof)
                self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
                self.assertFalse(self.finalized(receipt))
                self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
                self.assertEqual(live, len(self.service.step_ups._live))      # noqa: SLF001 - the confirmation was not spent
                self.assertEqual([], self.audits("STEP_UP_USED"))
                self.service.accounts.grant(REPOSITORY, "Ann", "approve", actor="test")

    def test_a_sign_in_ended_after_authorization_refuses_with_nothing_finalized_and_the_proof_unspent(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        ann = self.sign_in("Ann")
        proof = self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"])
        live = len(self.service.step_ups._live)      # noqa: SLF001
        session = str(ann.token_id).split(".")[-1]
        from forgecommand import credentials as cred
        session_id = str(ann.token_id)[len(cred.SESSION_TOKEN_PREFIX):]
        answer = self.submit_with_revocation(ann, receipt, lambda: self.service.credentials.end_session(session_id, actor="test", reason="test"), proof)
        self.assertNotEqual("SUCCEEDED", answer["outcome"], (answer, session))
        self.assertIn("sign-in", self.message(answer) if "error" in answer else "")
        self.assertFalse(self.finalized(receipt))
        self.assertEqual(live, len(self.service.step_ups._live))      # noqa: SLF001
        self.assertEqual([], self.audits("STEP_UP_USED"))

    def test_an_account_disabled_after_authorization_refuses(self) -> None:
        receipt = self.changed_result(risk="LOW")
        ann = self.sign_in("Ann")
        answer = self.submit_with_revocation(ann, receipt, lambda: self.service.accounts.set_state("Ann", "disabled", actor="test"))
        self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertFalse(self.finalized(receipt))

    def test_a_still_valid_approver_finalizes_as_before(self) -> None:
        receipt = self.changed_result(risk="LOW")
        ann = self.sign_in("Ann")
        self.assertEqual("SUCCEEDED", self.submit_with_revocation(ann, receipt, lambda: None)["outcome"])
        self.assertTrue(self.finalized(receipt))

    # PX-1i r3, I1r3: judged again inside the durable effect, on the transaction's own connection
    def submit_revoking_after_reauthorization(self, person, receipt: dict, revoke, proof: str | None = None) -> dict:
        """Revoke from an independent connection (the accounts service opens its own) immediately after the executor's own ``_finalize_reauthorize`` returns, before the finalization commits."""
        original = self.service._finalize_reauthorize      # noqa: SLF001
        calls: list[int] = []

        def revoking(principal, target, params, connection=None):
            original(principal, target, params, connection)
            if connection is None and not calls:      # (the executor's own call; the hook's call carries the transaction's connection)
                calls.append(1)
                revoke()
        with patch.object(self.service, "_finalize_reauthorize", revoking):
            answer = self.send(person, receipt["task_id"], proof)
        self.assertEqual([1], calls)
        return answer

    def nothing_committed(self, receipt: dict) -> None:
        self.assertFalse(self.finalized(receipt))
        self.assertEqual([], [row for row in self.audits("CANDIDATE_FINALIZED") if row["attempt_id"] == receipt["attempt_id"]])
        self.assertEqual([], self.db.query("SELECT 1 FROM candidate_finalizations WHERE state='COMMITTED' AND attempt_id=?", (receipt["attempt_id"],)))
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))

    def test_a_revocation_right_after_the_reauthorization_is_refused_inside_the_commit_and_records_nothing(self) -> None:
        from forgecommand import credentials as cred
        for label in ("project share", "sign-in"):
            with self.subTest(label):
                receipt = self.changed_result("late-" + label.replace(" ", "-"), risk="LOW")
                ann = self.sign_in("Ann")
                if label == "project share":
                    revoke = lambda: self.service.accounts.revoke(REPOSITORY, "Ann", actor="test")      # noqa: E731
                else:
                    session_id = str(ann.token_id)[len(cred.SESSION_TOKEN_PREFIX):]
                    revoke = lambda: self.service.credentials.end_session(session_id, actor="test", reason="test")      # noqa: E731
                answer = self.submit_revoking_after_reauthorization(ann, receipt, revoke)
                self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
                self.nothing_committed(receipt)
                prepared = self.db.query("SELECT state FROM candidate_finalizations WHERE attempt_id=?", (receipt["attempt_id"],))
                self.assertEqual(["PREPARED"], [row["state"] for row in prepared])      # (the Git commit waits; a later authorized finalize adopts it)
                self.service.accounts.grant(REPOSITORY, "Ann", "approve", actor="test")
                self.assertEqual("SUCCEEDED", self.send(self.sign_in("Ann"), receipt["task_id"])["outcome"])
                self.assertTrue(self.finalized(receipt))
                self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='CANDIDATE_FINALIZED' AND attempt_id=?", (receipt["attempt_id"],))))

    def test_a_late_revocation_after_a_spent_proof_says_the_confirmation_was_used_and_nothing_was_finalized(self) -> None:
        receipt = self.changed_result("late-high", risk="HIGH")
        ann = self.sign_in("Ann")
        proof = self.proof(ann, self.preview(ann, receipt["task_id"])["precondition_digest"])
        answer = self.submit_revoking_after_reauthorization(ann, receipt, lambda: self.service.accounts.revoke(REPOSITORY, "Ann", actor="test"), proof)
        self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertIn("confirmation was used", self.message(answer))
        self.nothing_committed(receipt)

    def test_the_hook_reads_through_the_commit_transaction_so_a_commit_made_before_it_is_seen(self) -> None:
        """The judgement inside the finalization's transaction reads that transaction's own connection (the write lock is held), so a revocation committed before the transaction began refuses."""
        receipt = self.changed_result("hook-direct", risk="LOW")
        ann = self.sign_in("Ann")
        self.service.accounts.revoke(REPOSITORY, "Ann", actor="test")
        seen: list[str] = []
        real = self.db.query

        def spying(sql, parameters=(), *, connection=None):
            seen.append("own" if connection is not None or self.db._session_connection() is not None else "new")      # noqa: SLF001
            return real(sql, parameters, connection=connection)
        with self.db.transaction() as connection:
            with patch.object(self.db, "query", spying):
                with self.assertRaises(ConductorError):
                    self.service._finalize_reauthorize(ann, receipt["task_id"], {}, connection)      # noqa: SLF001
        self.assertTrue(seen)
        self.assertEqual({"own"}, set(seen))


class ChangedFilesShapeTests(FinalizeWorld):
    """PX-1i r2 (S5): the manifest is a list of non-empty, distinct strings, or there is nothing to finalize."""

    def set_changed_files(self, receipt: dict, value) -> None:
        attempt = self.attempt(receipt["attempt_id"])
        packet = json.loads(attempt["result_packet_json"])
        packet["changed_files"] = value
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps(packet), receipt["attempt_id"]))

    def test_duplicates_and_non_strings_and_empty_entries_are_not_eligible(self) -> None:
        for label, value in (("duplicate", ["feature.txt", "feature.txt"]), ("non-string", ["feature.txt", 7]), ("empty", ["feature.txt", ""]), ("nested", [["feature.txt"]]), ("null", [None])):
            with self.subTest(label):
                receipt = self.changed_result(f"shape-{label}", risk="LOW")
                self.set_changed_files(receipt, value)
                ann = self.sign_in("Ann")
                facts = self.preview(ann, receipt["task_id"])["facts"]
                self.assertFalse(facts["eligible"], facts)
                self.assertIn("malformed", facts["refusal"])
                answer = self.send(ann, receipt["task_id"])
                self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
                self.assertFalse(self.finalized(receipt))

    def test_a_well_formed_list_is_still_eligible(self) -> None:
        receipt = self.changed_result(risk="LOW")
        self.assertTrue(self.preview(self.sign_in("Ann"), receipt["task_id"])["facts"]["eligible"])

    def test_a_path_that_is_not_already_canonical_refuses_in_the_preview_and_the_apply_with_nothing_spent(self) -> None:
        """PX-1i r3 (I10r3): another spelling of a file (an alias, a repeated separator, a parent step, an absolute or backslash path) is malformed, so it never reaches a confirmation."""
        for label, extra in (("dot-slash", "./feature.txt"), ("double-slash", "a//b"), ("parent-step", "a/../b"), ("absolute", "/abs"), ("backslash", "a\\b"), ("trailing-slash", "a/")):
            with self.subTest(label):
                receipt = self.changed_result(f"canon-{label}", risk="HIGH")
                self.set_changed_files(receipt, ["feature.txt", extra])
                ann = self.sign_in("Ann")
                preview = self.preview(ann, receipt["task_id"])
                self.assertFalse(preview["facts"]["eligible"], preview["facts"])
                self.assertIn("malformed", preview["facts"]["refusal"])
                proof = self.proof(ann, preview["precondition_digest"])
                live = len(self.service.step_ups._live)      # noqa: SLF001
                answer = self.send(ann, receipt["task_id"], proof)
                self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
                self.assertEqual(live, len(self.service.step_ups._live))      # noqa: SLF001 - the confirmation was not spent
                self.assertEqual([], self.audits("STEP_UP_USED"))
                self.assertFalse(self.finalized(receipt))


class FinalizerEnforcementTests(ChangedResultWorld):
    """PX-1i r2 (S6) / r3 (I11r3): the controller's finalizer commits nothing for an unreported change, an out-of-scope path, a ../ path or an escaping symlink.  Each case reports in its
    ResultPacket exactly the manifest it passes, so the refusal asserted is the branch under test and never the earlier manifest-mismatch one.
    Already covered elsewhere: a manifest that is not the reported list (tests.test_controller test_explicit_candidate_finalization_requires_exact_manifest), executable repository Git
    configuration (test_finalization_refuses_executable_repository_git_configuration) and a foreign commit (test_prepared_finalization_..._foreign...)."""

    SCOPE_WORDS = "outside immutable write scope"
    MANIFEST_WORDS = "exact approved change manifest"
    CANONICAL_WORDS = "plain repository paths"
    LINK_WORDS = "symbolic link whose target is absolute or leaves the step"

    def head(self, receipt: dict) -> str:
        import subprocess
        return subprocess.check_output(["git", "-C", receipt["worktree_path"], "rev-parse", "HEAD"], text=True).strip()

    def report(self, receipt: dict, paths: list, *, scope: list | None = None) -> None:
        """The ResultPacket reports exactly ``paths`` (what the finalizer is given), and the step's write scope is widened when a case needs it."""
        packet = json.loads(self.attempt(receipt["attempt_id"])["result_packet_json"])
        packet["changed_files"] = list(paths)
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps(packet), receipt["attempt_id"]))
            if scope is not None:
                connection.execute("UPDATE tasks SET allowed_write_scope_json=? WHERE task_id=?", (json.dumps(scope), receipt["task_id"]))

    def refuses(self, receipt: dict, paths: list, words: str, *, scope: list | None = None) -> None:
        self.report(receipt, paths, scope=scope)
        before = self.head(receipt)
        with self.assertRaises(ConductorError) as caught:
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=paths)
        self.assertIn(words, str(caught.exception))
        self.assertEqual(before, self.head(receipt))
        attempt = self.attempt(receipt["attempt_id"])
        self.assertIn(attempt["result_commit_sha"], ("", None, attempt["base_sha"]))
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='CANDIDATE_FINALIZED'"))

    def test_an_unreported_extra_change_commits_nothing(self) -> None:
        receipt = self.changed_result()
        (Path(receipt["worktree_path"]) / "unreported.txt").write_text("sneaky\n", encoding="utf-8")
        self.refuses(receipt, ["feature.txt"], self.MANIFEST_WORDS)

    def test_a_path_outside_the_write_scope_commits_nothing(self) -> None:
        receipt = self.changed_result()
        (Path(receipt["worktree_path"]) / "outside.txt").write_text("out\n", encoding="utf-8")
        self.refuses(receipt, ["feature.txt", "outside.txt"], self.SCOPE_WORDS)

    def test_a_parent_directory_path_commits_nothing(self) -> None:
        receipt = self.changed_result()
        escape = Path(receipt["worktree_path"]).parent / "escape.txt"
        escape.write_text("escaped\n", encoding="utf-8")
        self.refuses(receipt, ["../escape.txt"], self.CANONICAL_WORDS)      # (the controller refuses the spelling before it touches Git)
        self.refuses(receipt, ["feature.txt", "sub/../../escape.txt"], self.CANONICAL_WORDS)

    def test_the_git_layer_refuses_a_parent_directory_path_on_its_own(self) -> None:
        """Defence in depth: the Git layer, called without the controller's check, still refuses a ../ manifest as outside the write scope."""
        receipt = self.changed_result()
        attempt = self.attempt(receipt["attempt_id"])
        for paths in (["../escape.txt"], ["feature.txt", "sub/../../escape.txt"], ["/abs.txt"]):
            with self.subTest(paths), self.assertRaises(ConductorError) as caught:
                self.controller.git.prepare_controller_candidate(Path(receipt["worktree_path"]), base_sha=attempt["base_sha"], expected_paths=paths, allowed_scope=["feature.txt"])
            self.assertIn(self.SCOPE_WORDS, str(caught.exception))

    def test_a_path_that_is_not_canonical_commits_nothing(self) -> None:
        receipt = self.changed_result()
        for paths in (["./feature.txt"], ["feature.txt", "./feature.txt"], ["a//b"], ["a\\b"], [""], []):
            with self.subTest(paths), self.assertRaises(ConductorError) as caught:
                self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=paths)
            self.assertIn(self.CANONICAL_WORDS, str(caught.exception))
        self.assertEqual([], self.db.query("SELECT 1 FROM candidate_finalizations"))
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='CANDIDATE_FINALIZED'"))

    def test_a_symlink_at_a_path_outside_the_write_scope_commits_nothing(self) -> None:
        receipt = self.changed_result()
        outside = Path(receipt["worktree_path"]).parent / "secret.txt"
        outside.write_text("secret\n", encoding="utf-8")
        (Path(receipt["worktree_path"]) / "elsewhere.txt").symlink_to(outside)
        self.refuses(receipt, ["feature.txt", "elsewhere.txt"], self.SCOPE_WORDS)

    def test_a_path_that_goes_through_a_directory_link_commits_nothing(self) -> None:
        """Git lists the link itself, not what is behind it, so a reported path through the link does not match the working copy's own list (the manifest branch)."""
        receipt = self.changed_result()
        outside = Path(receipt["worktree_path"]).parent / "linked-dir"
        outside.mkdir()
        (outside / "escape.txt").write_text("escaped\n", encoding="utf-8")
        (Path(receipt["worktree_path"]) / "linkdir").symlink_to(outside)
        self.refuses(receipt, ["feature.txt", "linkdir/escape.txt"], self.MANIFEST_WORDS, scope=["feature.txt", "linkdir/**"])

    def test_the_link_itself_to_an_outside_directory_commits_nothing(self) -> None:
        receipt = self.changed_result()
        outside = Path(receipt["worktree_path"]).parent / "linked-dir"
        outside.mkdir()
        (Path(receipt["worktree_path"]) / "linkdir").symlink_to(outside)
        self.refuses(receipt, ["feature.txt", "linkdir"], self.LINK_WORDS, scope=["feature.txt", "linkdir"])

    def test_a_link_with_an_escaping_target_commits_nothing_and_no_host_path_is_recorded(self) -> None:
        """A link at a path inside the write scope is refused when its target is absolute, climbs out of the repository, or lands inside the repository but outside the write scope."""
        for label, target in (("absolute", None), ("climbs-out", "../secret.txt"), ("climbs-out-deeper", "docs/../../secret.txt"), ("outside-scope", "other.txt"), ("root", ".")):
            with self.subTest(label):
                receipt = self.changed_result(f"link-{label}")
                outside = Path(receipt["worktree_path"]).parent / "secret.txt"
                outside.write_text("secret-content\n", encoding="utf-8")
                link = Path(receipt["worktree_path"]) / "feature.txt"
                link.unlink()
                link.symlink_to(str(outside) if target is None else target)
                self.refuses(receipt, ["feature.txt"], self.LINK_WORDS, scope=["feature.txt", "docs/**"])
                self.assertEqual([], [row for row in self.db.query("SELECT state FROM candidate_finalizations WHERE attempt_id=?", (receipt["attempt_id"],)) if row["state"] == "COMMITTED"])

    def test_an_in_scope_relative_link_is_committed_as_the_link_text_never_the_target_content(self) -> None:
        """A relative link whose target stays inside the write scope is the worker's reported change, recorded as a link (its text), so nothing outside the working copy is read into the commit."""
        import subprocess
        receipt = self.changed_result()
        outside = Path(receipt["worktree_path"]).parent / "secret.txt"
        outside.write_text("secret-content\n", encoding="utf-8")
        link = Path(receipt["worktree_path"]) / "feature.txt"
        link.unlink()
        link.symlink_to("docs/notes.txt")
        self.report(receipt, ["feature.txt"], scope=["feature.txt", "docs/**"])
        sha = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"])["candidate_sha"]
        tree = subprocess.check_output(["git", "-C", receipt["worktree_path"], "ls-tree", sha, "feature.txt"], text=True)
        self.assertTrue(tree.startswith("120000 blob"), tree)
        blob = subprocess.check_output(["git", "-C", receipt["worktree_path"], "cat-file", "blob", f"{sha}:feature.txt"], text=True)
        self.assertEqual("docs/notes.txt", blob)
        self.assertNotIn("secret-content", subprocess.check_output(["git", "-C", receipt["worktree_path"], "show", sha], text=True))
        self.assertNotIn(str(outside), subprocess.check_output(["git", "-C", receipt["worktree_path"], "show", sha], text=True))


class SweepProvenanceAndAtomicityTests(FinalizeWorld):
    """PX-1i r2 (S2, S3, S4): the sweep needs a succeeded task.finalize_candidate intent behind the finalization, writes its start record with the state change, and bounds attempts."""

    START = "FINALIZED_RESULT_VERIFICATION_STARTED"

    def quiet(self):
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(patch("forgecommand.controller.process_identity", return_value=None))
        stack.enter_context(patch("forgecommand.controller.process_absent", return_value=True))
        return stack

    def person_finalized(self, task_id: str) -> dict:
        receipt = self.changed_result(task_id, risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.quiet():
            self.assertEqual("SUCCEEDED", self.send(self.sign_in("Ann"), receipt["task_id"])["outcome"])
        return receipt

    def sweep(self) -> list:
        with self.quiet():
            return self.controller.verify_finalized_results()

    def consistent(self, receipt: dict) -> tuple[str, int]:
        """The invariant of S3: the task has left RESULT_PENDING exactly when one start row exists."""
        state, rows = self.task_state(receipt["task_id"]), len(self.audits(self.START))
        self.assertEqual(state != TaskState.RESULT_PENDING, rows == 1, (state, rows))
        self.assertLessEqual(rows, 1)
        return state, rows

    # S2
    def test_a_forged_workstation_looking_audit_row_beside_a_controller_finalization_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.quiet():
            result = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"], actor="controller")
        with self.db.transaction() as connection:      # (a forged row: a human-looking actor, no intent behind it)
            self.db.audit(connection, actor="local-uid-anything", event_type="CANDIDATE_FINALIZED", reason="forged", controller_version="x", policy_version="x",
                          task_id=receipt["task_id"], attempt_id=receipt["attempt_id"], commit_sha=result["candidate_sha"], details={})
        self.assertEqual([], self.sweep())
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits(self.START))

    def test_a_human_looking_actor_on_a_controller_finalization_is_not_swept(self) -> None:
        receipt = self.changed_result(risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.quiet():
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"], actor=ledger_actor(self.local.principal_id))
        self.assertEqual([], self.sweep())
        self.assertEqual([], self.audits(self.START))

    def test_the_genuinely_person_finalized_result_is_swept_with_its_intent_correlated(self) -> None:
        """The positive control for the two refusals above: the CANDIDATE_FINALIZED row carries the intent_id of the succeeded task.finalize_candidate intent that made it."""
        receipt = self.person_finalized("provenance-a")
        intents = self.db.query("SELECT intent_id,principal_id,outcome FROM controller_intents WHERE intent_type='task.finalize_candidate' AND target=?", (receipt["task_id"],))
        self.assertEqual(1, len(intents))
        finalized = self.audits("CANDIDATE_FINALIZED")
        self.assertEqual((intents[0]["intent_id"], ledger_actor(intents[0]["principal_id"]), "SUCCEEDED"), (finalized[0]["intent_id"], finalized[0]["actor"], intents[0]["outcome"]))
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        self.assertEqual(1, len(self.audits(self.START)))

    def test_a_result_finalized_at_the_workstation_through_the_intent_is_swept(self) -> None:
        """The workstation operator (a local principal: no operator_principals row) finalizes through the same intent; the sweep must verify it, naming that person."""
        receipt = self.changed_result("provenance-local", risk="HIGH")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.quiet():
            self.assertEqual("SUCCEEDED", self.send(self.local, receipt["task_id"])["outcome"])
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        rows = self.audits(self.START)
        self.assertEqual(1, len(rows))
        self.assertEqual(ledger_actor(self.local.principal_id), json.loads(rows[0]["details_json"])["finalized_by"])

    # S3
    def test_the_start_row_is_written_with_the_state_change_and_names_the_person(self) -> None:
        receipt = self.person_finalized("atomic-ok")
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        self.assertEqual((1, True), (len(self.audits(self.START)), self.task_state(receipt["task_id"]) != TaskState.RESULT_PENDING))
        self.assertEqual([], self.sweep())
        self.assertEqual(1, len(self.audits(self.START)))

    def test_a_failure_while_the_start_record_is_written_changes_nothing_and_the_next_tick_resumes(self) -> None:
        receipt = self.person_finalized("atomic-audit")
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == self.START:
                raise RuntimeError("injected failure during the start record")
            return real(connection, **kwargs)
        with patch.object(self.db, "audit", side_effect=failing):
            self.assertEqual([], self.sweep())
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits(self.START))
        self.assertEqual([], self.audits("RESULT_REJECTED"))      # (a failed record is not the worker's failure)
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        self.consistent(receipt)

    def test_a_crash_after_the_state_write_inside_the_transaction_leaves_neither_and_the_next_tick_resumes(self) -> None:
        receipt = self.person_finalized("atomic-crash")

        class Crash(BaseException):
            pass
        original = self.controller._transition_in_transaction      # noqa: SLF001

        def write_then_crash(*args, **kwargs):
            original(*args, **kwargs)
            raise Crash()
        with patch.object(self.controller, "_transition_in_transaction", side_effect=write_then_crash):
            with self.assertRaises(Crash):
                self.sweep()
        self.assertEqual((TaskState.RESULT_PENDING, 0), (self.task_state(receipt["task_id"]), len(self.audits(self.START))))
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        self.consistent(receipt)

    def test_an_error_after_the_state_write_inside_the_transaction_is_one_state_and_one_row(self) -> None:
        receipt = self.person_finalized("atomic-error")
        original = self.controller._transition_in_transaction      # noqa: SLF001

        def write_then_fail(*args, **kwargs):
            original(*args, **kwargs)
            raise ConductorError("injected failure after the state write")
        with patch.object(self.controller, "_transition_in_transaction", side_effect=write_then_fail):
            self.sweep()
        state, rows = self.consistent(receipt)
        self.assertEqual((TaskState.REWORK, 1), (state, rows))
        self.assertEqual(1, len(self.audits("RESULT_REJECTED")))
        self.assertEqual("REJECTED", json.loads(self.audits(self.START)[0]["details_json"])["outcome"])

    def test_a_failure_before_verification_reaches_its_transaction_is_one_state_and_one_row(self) -> None:
        receipt = self.person_finalized("atomic-before")
        with patch.object(self.controller, "_release_acp_result_ownership_for_verification", side_effect=ConductorError("injected failure before the transaction")):
            self.sweep()
        self.assertEqual((TaskState.REWORK, 1), self.consistent(receipt))
        self.assertEqual([], self.sweep())      # (nothing is picked again)
        self.assertEqual(1, len(self.audits(self.START)))

    # S4
    def test_attempts_are_bounded_per_tick_and_failures_count(self) -> None:
        receipts = [self.person_finalized(f"bounded-{n}") for n in range(6)]
        calls: list[str] = []

        def failing(attempt_id, **kwargs):
            calls.append(attempt_id)
            raise ConductorError("injected verification failure")
        with patch.object(self.controller, "verify_attempt", side_effect=failing):
            self.sweep()
            self.assertEqual(4, len(calls))
            self.assertEqual(4, len(self.audits("RESULT_REJECTED")))
            self.sweep()
        self.assertEqual(6, len(calls))      # (the second tick took the two that were left; the four rejected are not picked again)
        self.assertEqual(6, len(set(calls)))
        for receipt in receipts:
            self.assertEqual(TaskState.REWORK, self.task_state(receipt["task_id"]))


    # PX-1i r3, I7r3
    def test_a_finalization_whose_intent_was_not_completed_before_a_crash_is_still_swept(self) -> None:
        class Crash(BaseException):
            pass
        receipt = self.changed_result("crash-before-completion", risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        real = self.db.audit

        def dying(connection, **kwargs):
            if kwargs.get("event_type") == "INTENT_COMPLETED":
                raise Crash()      # (the controller dies after the finalization committed, before the intent's outcome is recorded)
            return real(connection, **kwargs)
        ann = self.sign_in("Ann")
        with self.quiet(), patch.object(self.db, "audit", side_effect=dying), self.assertRaises(Crash):
            self.send(ann, receipt["task_id"])
        intents = self.db.query("SELECT outcome FROM controller_intents WHERE intent_type='task.finalize_candidate' AND target=?", (receipt["task_id"],))
        self.assertEqual(["PENDING"], [row["outcome"] for row in intents])
        self.assertEqual(1, len(self.audits("CANDIDATE_FINALIZED")))
        self.assertEqual([receipt["attempt_id"]], self.sweep())
        self.assertEqual(1, len(self.audits(self.START)))

    def test_a_failed_intent_is_never_swept(self) -> None:
        receipt = self.changed_result("failed-intent", risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        ann = self.sign_in("Ann")
        with self.quiet(), patch.object(self.service, "_bounded", side_effect=ConductorError("injected failure after the effect")):      # (the effect commits, then the intent is recorded as FAILED)
            answer = self.send(ann, receipt["task_id"])
        self.assertNotEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertEqual(["FAILED"], [row["outcome"] for row in self.db.query("SELECT outcome FROM controller_intents WHERE intent_type='task.finalize_candidate' AND target=?", (receipt["task_id"],))])
        self.assertEqual(1, len(self.audits("CANDIDATE_FINALIZED")))
        self.assertEqual([], self.sweep())
        self.assertEqual([], self.audits(self.START))

    def test_maintenance_cannot_sweep_between_the_effect_and_a_failed_outcome(self) -> None:
        # PX-1i r4 (Sol PX1i-1-R2 S2): the outcome is recorded before the execution lock is released, so a maintenance tick (which shares that lock) never sees the effect-complete PENDING row.
        receipt = self.changed_result("failed-intent-barrier", risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        ann = self.sign_in("Ann")
        lock = threading.RLock()
        decided, paused, release, swept = threading.Event(), threading.Event(), threading.Event(), threading.Event()
        real_now, swept_rows, errors = self.service._now, [], []

        def failing(*args, **kwargs):
            decided.set()      # (the effect has committed; the outcome is now FAILED)
            raise ConductorError("injected failure after the effect")

        def pausing_now():
            if decided.is_set() and not paused.is_set():      # (the first clock read after the decision belongs to the outcome transaction)
                paused.set()
                release.wait(timeout=30)
            return real_now()

        def request() -> None:
            try:
                with self.quiet():
                    self.send(ann, receipt["task_id"])
            except BaseException as exc:      # noqa: BLE001 - reported to the main thread
                errors.append(exc)

        def maintenance() -> None:
            try:
                with lock:      # (maintenance runs verify_finalized_results under the same execution lock)
                    swept_rows.extend(self.sweep())
            except BaseException as exc:      # noqa: BLE001
                errors.append(exc)
            finally:
                swept.set()
        with patch.object(self.service, "_lock", lock), patch.object(self.service, "_bounded", side_effect=failing), patch.object(self.service, "_now", side_effect=pausing_now):
            requester = threading.Thread(target=request)
            requester.start()
            try:
                self.assertTrue(paused.wait(timeout=30), "the request never reached the outcome transaction")
                sweeper = threading.Thread(target=maintenance)
                sweeper.start()
                self.assertFalse(swept.wait(timeout=1.0), "maintenance ran while the request was between its effect and its outcome")
            finally:
                release.set()
            requester.join(timeout=30)
            sweeper.join(timeout=30)
        self.assertFalse(requester.is_alive() or sweeper.is_alive())
        self.assertEqual([], errors)
        self.assertEqual([], swept_rows)
        self.assertEqual([], self.audits(self.START))
        self.assertEqual(["FAILED"], [row["outcome"] for row in self.db.query("SELECT outcome FROM controller_intents WHERE intent_type='task.finalize_candidate' AND target=?", (receipt["task_id"],))])

    def test_an_intent_id_reused_on_another_attempt_or_commit_is_not_swept(self) -> None:
        from forgecommand.database import CURRENT_INTENT_ID
        for label, other, other_commit in (("another attempt", True, None), ("another commit", False, "f" * 40)):
            with self.subTest(label):
                receipt = self.person_finalized("reused-" + label.replace(" ", "-"))
                other_attempt = self.changed_result("later-" + label.replace(" ", "-"), risk="LOW")["attempt_id"] if other else None
                row = self.audits("CANDIDATE_FINALIZED")[-1]
                token = CURRENT_INTENT_ID.set(row["intent_id"])
                try:
                    with self.db.transaction() as connection:      # (an audit row copied onto a later attempt, or a later commit, carrying the older intent's id)
                        self.db.audit(connection, actor=row["actor"], event_type="CANDIDATE_FINALIZED", reason="copied intent id", controller_version="x", policy_version="x",
                                      task_id=receipt["task_id"], attempt_id=other_attempt or receipt["attempt_id"], commit_sha=other_commit or row["commit_sha"], details={})
                finally:
                    CURRENT_INTENT_ID.reset(token)
                self.assertEqual([], self.sweep())
                self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
                self.assertEqual([], [r for r in self.audits(self.START) if r["attempt_id"] == receipt["attempt_id"]])

    # PX-1i r3, I8r3
    def crash_once(self, name: str):
        class Crash(BaseException):
            pass

        def dying(*args, **kwargs):
            raise Crash()
        return Crash, patch.object(self.controller, name, side_effect=dying)

    def test_a_started_verification_with_no_check_job_is_resumed_once_by_the_next_tick(self) -> None:
        receipt = self.person_finalized("resume-start")      # (finalized; the sweep has not yet run)
        crash, dying = self.crash_once("_checks_for_depth")      # (the controller dies after the start transaction, before any check job is stored)
        with dying, self.assertRaises(crash):
            self.sweep()
        self.assertEqual(TaskState.VERIFYING_CODE, self.task_state(receipt["task_id"]))
        evidence = json.loads(self.attempt(receipt["attempt_id"])["verification_json"])
        self.assertEqual(("RUNNING", False), (evidence["status"], "check_job" in evidence))
        self.assertEqual(1, len(self.audits(self.START)))
        with self.quiet():
            advanced = self.controller.advance_verifications()
        self.assertEqual([receipt["attempt_id"]], advanced)      # (resumed and finished: this world declares no checks, so it ends in the rework a finalized-but-uncheckable result gets)
        self.assertNotEqual(TaskState.VERIFYING_CODE, self.task_state(receipt["task_id"]))
        self.assertEqual(1, len(self.audits(self.START)))      # (no second start row)
        with self.quiet():
            self.assertEqual([], self.controller.advance_verifications())
            self.assertEqual([], self.controller.verify_finalized_results())
        self.assertEqual(1, len(self.audits(self.START)))

    def test_a_verification_the_command_line_started_without_a_start_row_is_left_alone(self) -> None:
        receipt = self.changed_result("resume-cli", risk="LOW")
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.quiet():
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"], actor="controller")
        crash, dying = self.crash_once("_checks_for_depth")
        with self.quiet(), dying, self.assertRaises(crash):
            self.controller.verify_attempt(receipt["attempt_id"], checks="job")
        self.assertEqual(TaskState.VERIFYING_CODE, self.task_state(receipt["task_id"]))
        with self.quiet():
            self.assertEqual([], self.controller.advance_verifications())
        self.assertEqual(TaskState.VERIFYING_CODE, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits(self.START))

    # PX-1i r3, I9r3
    def test_start_record_failures_across_two_ticks_try_at_most_four_each_and_all_five_finish_within_two_ticks_once_it_clears(self) -> None:
        receipts = [self.person_finalized(f"starved-{n}") for n in range(5)]
        real_audit = self.db.audit
        real_verify = self.controller.verify_attempt
        calls: list[str] = []

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == self.START:
                raise RuntimeError("injected failure during the start record")
            return real_audit(connection, **kwargs)

        def counting(attempt_id, **kwargs):
            calls.append(attempt_id)
            return real_verify(attempt_id, **kwargs)
        with patch.object(self.controller, "verify_attempt", side_effect=counting), patch.object(self.db, "audit", side_effect=failing):
            self.assertEqual([], self.sweep())
            self.assertEqual([], self.sweep())
        self.assertEqual(8, len(calls))      # (at most four a tick, the same oldest four: oldest first is kept)
        self.assertEqual(4, len(set(calls)))
        for receipt in receipts:
            self.assertEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.audits(self.START))
        done = self.sweep() + self.sweep()      # (the failure has cleared)
        self.assertEqual(sorted(r["attempt_id"] for r in receipts), sorted(done))
        for receipt in receipts:
            self.assertNotEqual(TaskState.RESULT_PENDING, self.task_state(receipt["task_id"]))
        self.assertEqual(5, len(self.audits(self.START)))
