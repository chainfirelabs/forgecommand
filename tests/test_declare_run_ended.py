"""P9-01 B: an administrator declares a local agent run ended when its supervisor died on this boot without recording proof.

The run rows are inserted directly (the supervisor is never started): a recorded pid that is absent stands for a supervisor that was killed.
Nothing here signals a process."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.cli import main
from forgecommand.errors import ConductorError
from forgecommand.packets import atomic_write_json
from forgecommand.intents import IntentForbidden, IntentInvalid, IntentPreconditionFailed, IntentService, OperatorTokens, local_principal
from forgecommand.runtime.acp import process_identity
from forgecommand.runtime.workspace_view import view_directory
from tests import fast_fixtures
from tests import test_controller


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


GONE = 4_000_000      # a pid that is not running (above any default pid limit in use here)
WHY = "the supervisor was killed by the out-of-memory killer"


class Fixture(unittest.TestCase):
    setUp = test_controller.ControllerTests.setUp
    tearDown = test_controller.ControllerTests.tearDown
    dispatch = test_controller.ControllerTests.dispatch
    _restart_run = test_controller.ControllerTests._restart_run
    result_packet = test_controller.ControllerTests.result_packet
    OLD_BOOT = test_controller.ControllerTests.OLD_BOOT

    def current(self) -> str:
        current = self.controller._current_boot_id()
        if current is None:
            self.skipTest("no readable boot id on this machine")
        return current

    def run_of(self, runner_id: str):
        return self.controller.db.query("SELECT state,evidence_json,completed_at FROM runtime_runs WHERE runner_id=?", (runner_id,))[0]

    def lease_state(self, receipt) -> str:
        return self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"]

    def assert_untouched(self, receipt, runner_id: str) -> None:
        self.assertEqual("RUNNING", self.run_of(runner_id)["state"])
        self.assertEqual("ACTIVE", self.lease_state(receipt))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='ACP_RUN_DECLARED_ENDED'"))



class DeclareEnded(Fixture):
    # ---- the controller
    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_run_whose_supervisor_is_gone_on_this_boot_is_ended_and_its_lease_freed(self, _health):
        receipt, runner_id = self._restart_run("gone", boot_id=self.current(), pid=GONE)
        result = self.controller.declare_run_ended(runner_id, actor="admin-1", reason=WHY, actor_name="Alex")
        run = self.run_of(runner_id)
        self.assertEqual("FAILED", run["state"])
        self.assertTrue(run["completed_at"])
        evidence = json.loads(run["evidence_json"])
        self.assertEqual("declared_by_person", evidence["ended_by"])
        self.assertTrue(evidence["runner_shutdown_proven"])
        self.assertEqual(f"Declared ended by Alex: {WHY}", evidence["reason"])
        self.assertEqual((WHY, "admin-1", GONE, self.current()), (evidence["person_reason"], evidence["actor"], evidence["recorded_pid"], evidence["recorded_boot_id"]))
        terminal = self.controller.db.query("SELECT state,termination_reason FROM terminal_operations WHERE runner_id=?", (runner_id,))[0]
        self.assertEqual(("KILLED", "declared_by_person"), (terminal["state"], terminal["termination_reason"]))
        self.assertEqual("RELEASED", self.lease_state(receipt))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) n FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'", (receipt["attempt_id"],))[0]["n"])
        self.assertNotEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks WHERE task_id='gone'")[0]["state"])
        audit = self.controller.db.query("SELECT actor,reason,details_json FROM audit_events WHERE event_type='ACP_RUN_DECLARED_ENDED' AND task_id='gone'")
        self.assertEqual(1, len(audit))
        self.assertEqual("admin-1", audit[0]["actor"])
        self.assertIn(WHY, audit[0]["reason"])
        self.assertEqual(runner_id, result["runner_id"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_supervisor_that_is_still_running_is_refused_and_nothing_changes(self, _health):
        identity = process_identity(os.getpid())
        receipt, runner_id = self._restart_run("alive", boot_id=self.current(), pid=os.getpid())
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET process_start_ticks=? WHERE runner_id=?", (identity.start_ticks, runner_id))
        with self.assertRaisesRegex(ConductorError, "still running.*Use Cancel"):
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_an_unreadable_current_boot_id_refuses(self, _health):
        receipt, runner_id = self._restart_run("unreadable", boot_id=self.current(), pid=GONE)
        with patch.object(type(self.controller), "_current_boot_id", staticmethod(lambda: None)):
            with self.assertRaisesRegex(ConductorError, "boot identity"):
                self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_run_from_another_boot_is_not_declared_here(self, _health):
        self.current()
        receipt, runner_id = self._restart_run("old-boot", boot_id=self.OLD_BOOT, pid=GONE)
        with self.assertRaisesRegex(ConductorError, "before the machine last restarted"):
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_run_on_another_machine_is_refused(self, _health):
        receipt, runner_id = self._restart_run("remote-run", boot_id=self.current(), pid=GONE)
        with self.controller.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("UPDATE runtime_runs SET machine_id='other-machine' WHERE runner_id=?", (runner_id,))
        with self.assertRaisesRegex(ConductorError, "another machine"):
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assertEqual("RUNNING", self.run_of(runner_id)["state"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_reused_pid_counts_as_gone_and_is_never_signalled(self, _health):
        receipt, runner_id = self._restart_run("reused", boot_id=self.current(), pid=os.getpid())      # recorded start ticks "0": this process started at another time
        with patch("os.kill") as kill, patch("os.killpg") as killpg:
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        kill.assert_not_called()
        killpg.assert_not_called()
        run = self.run_of(runner_id)
        self.assertEqual("FAILED", run["state"])
        self.assertEqual("RELEASED", self.lease_state(receipt))
        self.assertTrue(self.controller._acp_failure_shutdown_proven(runner_id=runner_id, state="FAILED", pid=os.getpid(), evidence_json=run["evidence_json"], boot_id=self.current()))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_declared_proof_is_not_accepted_while_the_recorded_program_runs(self, _health):
        identity = process_identity(os.getpid())
        evidence = json.dumps({"runner_shutdown_proven": True, "ended_by": "declared_by_person", "recorded_pid": os.getpid(),
                               "recorded_boot_id": identity.boot_id, "recorded_process_start_ticks": identity.start_ticks})
        self.assertFalse(self.controller._acp_failure_shutdown_proven(runner_id="none", state="FAILED", pid=os.getpid(), evidence_json=evidence, boot_id=identity.boot_id))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_leftover_process_of_the_run_blocks_the_declaration_and_is_named(self, _health):
        receipt, runner_id = self._restart_run("leftover", boot_id=self.current(), pid=GONE)
        view = view_directory(self.controller.settings.runtime_dir, runner_id)
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", str(view)])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        with self.assertRaisesRegex(ConductorError, rf"still running with this run's working files \(process {process.pid}\)"):
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_names_the_command_and_a_declared_run_can_then_be_canceled(self, _health):
        receipt, runner_id = self._restart_run("cancel-hint", boot_id=self.current(), pid=GONE, terminal=False)
        with self.assertRaisesRegex(ConductorError, rf"lacks authenticated cancellation evidence.*forgecommand runtime declare-ended {runner_id} --reason"):
            self.controller.cancel_task("cancel-hint")
        self.assertEqual("CANCEL_REQUESTED", self.controller.db.query("SELECT state FROM tasks WHERE task_id='cancel-hint'")[0]["state"])
        self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assertEqual("CANCELED", self.controller.db.query("SELECT state FROM tasks WHERE task_id='cancel-hint'")[0]["state"])
        self.assertEqual("RELEASED", self.lease_state(receipt))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_task_read_model_offers_the_run_only_when_it_qualifies(self, _health):
        from forgecommand.request_flow import declarable_run
        receipt, runner_id = self._restart_run("offered", boot_id=self.current(), pid=GONE)
        attempt = self.controller.db.query("SELECT current_attempt,state FROM tasks WHERE task_id='offered'")[0]
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertEqual(runner_id, declarable_run(self.controller, connection, "offered", attempt["current_attempt"], attempt["state"]))
            self.assertIsNone(declarable_run(self.controller, connection, "offered", attempt["current_attempt"], "QUEUED"))
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET pid=? WHERE runner_id=?", (os.getpid(), runner_id))
            connection.execute("UPDATE runtime_runs SET process_start_ticks=? WHERE runner_id=?", (process_identity(os.getpid()).start_ticks, runner_id))
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertIsNone(declarable_run(self.controller, connection, "offered", attempt["current_attempt"], attempt["state"]))


class DeclareEndedIntent(Fixture):
    """The same run, through the intent pipeline and the command line."""

    def service(self) -> IntentService:
        return IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller)

    def a_run(self, name: str = "via-intent"):
        receipt, runner_id = self._restart_run(name, boot_id=self.current(), pid=GONE)
        return receipt, runner_id

    def local(self):
        return local_principal(Path(self.controller.settings.database).parent)

    def send(self, service, principal, runner_id, params, *, digest=None):
        digest = digest or service.precondition("runtime.declare_ended", runner_id, params)["precondition_digest"]
        return service.submit(principal, service.new_envelope("runtime.declare_ended", runner_id, params, precondition_digest=digest))

    def run_main(self, *argv: str, terminal: bool = False, answer: str | list[str] = "") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}))
            stack.enter_context(patch("forgecommand.qualification_run.interactive_terminal", return_value=terminal))
            stack.enter_context(patch("forgecommand.qualification_run._default_ask", **({"side_effect": answer} if isinstance(answer, list) else {"return_value": answer})))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue(), err.getvalue()

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_workstation_declares_the_run_ended_through_the_intent_and_the_facts_say_what_happens(self, _health):
        receipt, runner_id = self.a_run()
        service = self.service()
        facts = service.precondition("runtime.declare_ended", runner_id, {})["facts"]
        self.assertTrue(facts["eligible"])
        self.assertEqual(1, facts["open_terminals"])
        self.assertTrue(any("failed" in line for line in facts["will_happen"]) and any("killed" in line for line in facts["will_happen"]) and any("slot" in line for line in facts["will_happen"]))
        outcome = self.send(service, self.local(), runner_id, {"reason": WHY})
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        self.assertEqual("FAILED", self.run_of(runner_id)["state"])
        self.assertEqual("RELEASED", self.lease_state(receipt))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_reason_is_required_and_bounded(self, _health):
        _receipt, runner_id = self.a_run()
        service = self.service()
        for params in ({}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * 501}, {"reason": "ok", "extra": 1}, {"reason": "the password=hunter2hunter2 was used"}):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                service.submit(self.local(), service.new_envelope("runtime.declare_ended", runner_id, params))
        self.assertEqual("RUNNING", self.run_of(runner_id)["state"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_device_without_an_admin_session_and_an_automation_token_are_refused(self, _health):
        receipt, runner_id = self.a_run()
        service = self.service()
        tokens = OperatorTokens(self.controller.db)
        for kind in ("human", "automation"):
            issued = tokens.issue(principal_id=f"dev-{kind}", kind=kind, scopes=["read", "control:switch", "task:review", "task:cancel", "machine:abandon"], expires_in_seconds=3600, actor="test-admin")
            principal = tokens.authenticate("Bearer " + issued["token"])
            with self.subTest(kind=kind), self.assertRaises(IntentForbidden):
                service.submit(principal, service.new_envelope("runtime.declare_ended", runner_id, {"reason": WHY}))
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_digest_read_for_another_state_is_refused(self, _health):
        receipt, runner_id = self.a_run()
        service = self.service()
        stale = service.precondition("runtime.declare_ended", runner_id, {})["precondition_digest"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE terminal_operations SET state='EXITED',completed_at='now' WHERE runner_id=?", (runner_id,))
        with self.assertRaises(IntentPreconditionFailed):
            self.send(service, self.local(), runner_id, {"reason": WHY}, digest=stale)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_command_plans_then_confirms_with_the_digest(self, _health):
        receipt, runner_id = self.a_run()
        status, out, err = self.run_main("runtime", "declare-ended", runner_id, "--plan")
        self.assertEqual(4, status, out + err)
        plan = json.loads(out)
        self.assertRegex(plan["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertIn(f"--confirm {plan['precondition_digest']}", plan["next"])
        self.assertEqual("RUNNING", self.run_of(runner_id)["state"])
        status, out, err = self.run_main("runtime", "declare-ended", runner_id, "--confirm", plan["precondition_digest"], "--reason", WHY)
        self.assertEqual(0, status, out + err)
        self.assertEqual("FAILED", self.run_of(runner_id)["state"])
        self.assertEqual("RELEASED", self.lease_state(receipt))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_command_refuses_a_wrong_digest_and_an_unattended_run_without_confirmation_or_reason(self, _health):
        receipt, runner_id = self.a_run()
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--confirm", "f" * 64, "--reason", WHY)
        self.assertEqual((1, "RUNTIME_PLAN_STALE"), (status, json.loads(out)["error"]["code"]))
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--reason", WHY)
        error = json.loads(out)["error"]
        self.assertEqual((1, "RUNTIME_CONFIRMATION_REQUIRED"), (status, error["code"]))
        self.assertIn("--plan", error["message"])
        digest = json.loads(self.run_main("runtime", "declare-ended", runner_id, "--plan")[1])["precondition_digest"]
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--confirm", digest)
        self.assertEqual((1, "RUNTIME_REASON_REQUIRED"), (status, json.loads(out)["error"]["code"]))
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--confirm", "nothex", "--reason", WHY)
        self.assertEqual("RUNTIME_BAD_DIGEST", json.loads(out)["error"]["code"])
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_terminal_is_asked_and_a_no_answer_changes_nothing(self, _health):
        receipt, runner_id = self.a_run()
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--reason", WHY, terminal=True, answer="n")
        self.assertEqual(0, status)
        self.assertIn("nothing was changed", json.loads(out)["message"])
        self.assert_untouched(receipt, runner_id)
        status, out, err = self.run_main("runtime", "declare-ended", runner_id, "--reason", WHY, terminal=True, answer="y")
        self.assertEqual(0, status, out + err)
        self.assertEqual("FAILED", self.run_of(runner_id)["state"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_command_says_in_words_why_a_run_cannot_be_declared(self, _health):
        status, out, _err = self.run_main("runtime", "declare-ended", "runner-nothing", "--plan")
        self.assertEqual(1, status)
        self.assertIn("No agent run", json.loads(out)["error"]["message"])
        identity = process_identity(os.getpid())
        receipt, runner_id = self._restart_run("cli-alive", boot_id=self.current(), pid=os.getpid())
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET process_start_ticks=? WHERE runner_id=?", (identity.start_ticks, runner_id))
        status, out, _err = self.run_main("runtime", "declare-ended", runner_id, "--plan")
        self.assertEqual(1, status)
        self.assertRegex(json.loads(out)["error"]["message"], "still running.*Use Cancel")

    def test_the_intent_is_listed_for_the_pages_and_the_schema(self) -> None:
        from forgecommand.intents import DASHBOARD_ACTIONS
        schema = json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/controller-intent-v1.schema.json").read_text())
        self.assertIn("runtime.declare_ended", DASHBOARD_ACTIONS)
        self.assertIn("runtime.declare_ended", json.dumps(schema))
        spec = self.service().specs["runtime.declare_ended"]
        self.assertTrue(spec.admin and spec.human_only)



class ConfirmationShowsTheServersLines(unittest.TestCase):
    """P9-01 S6: every surface shows the precondition answer's ``will_happen`` lines, never fixed words."""

    def test_dashboard_review_and_map_render_facts_will_happen_and_carry_no_fixed_consequences(self) -> None:
        templates = Path(__file__).resolve().parents[1] / "src/forgecommand/templates"
        for name in ("dashboard.js", "review.js"):
            source = (templates / name).read_text()
            with self.subTest(page=name):
                self.assertIn("willHappen:true", source)
                self.assertIn("facts.will_happen", source)
                self.assertNotIn("declared ended by you", source)
                self.assertNotIn("Any open command of the run is recorded as killed", source)
        self.assertIn("facts.will_happen", (templates / "agent-map.js").read_text())


class ResultLeftByAnEndedRun(Fixture):
    """P9-01 S1: a run that left a ResultPacket and then ended by a restart or a declaration follows the normal release-then-verify path."""

    def _result_pending(self, task_id: str, *, boot_id: str, pid: int):
        receipt, runner_id = self._restart_run(task_id, boot_id=boot_id, pid=pid)
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.assertEqual("RESULT_PENDING", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        return receipt, runner_id

    def _attempt_status(self, receipt) -> str:
        return self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"]

    def _assert_released_and_verified(self, receipt, task_id: str) -> None:
        self.assertEqual("RELEASED", self.lease_state(receipt))
        self.assertNotEqual("MISSING_RESULT", self._attempt_status(receipt))
        self.assertNotEqual("RESULT_PENDING", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) n FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'", (receipt["attempt_id"],))[0]["n"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_declared_run_with_an_absent_pid_releases_and_verifies_its_result(self, _health):
        receipt, runner_id = self._result_pending("rp-declared-gone", boot_id=self.current(), pid=GONE)
        with patch("os.kill") as kill, patch("os.killpg") as killpg:
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        kill.assert_not_called()
        killpg.assert_not_called()
        self._assert_released_and_verified(receipt, "rp-declared-gone")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_declared_run_with_a_reused_pid_releases_and_verifies_its_result(self, _health):
        receipt, runner_id = self._result_pending("rp-declared-reused", boot_id=self.current(), pid=os.getpid())      # recorded start ticks "0": another process now
        with patch("os.kill") as kill, patch("os.killpg") as killpg:
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        kill.assert_not_called()
        killpg.assert_not_called()
        self._assert_released_and_verified(receipt, "rp-declared-reused")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_machine_restart_with_an_absent_pid_releases_and_verifies_the_result(self, _health):
        receipt, _runner_id = self._result_pending("rp-restart-gone", boot_id=self.OLD_BOOT, pid=GONE)
        reconciled = self.controller.reconcile_runtime()
        self.assertIn(receipt["attempt_id"], reconciled["verified_attempts"])
        self.assertNotIn(receipt["worker_id"], reconciled["missing_results"])
        self._assert_released_and_verified(receipt, "rp-restart-gone")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_machine_restart_with_a_reused_pid_releases_and_verifies_the_result(self, _health):
        receipt, _runner_id = self._result_pending("rp-restart-reused", boot_id=self.OLD_BOOT, pid=os.getpid())
        reconciled = self.controller.reconcile_runtime()
        self.assertIn(receipt["attempt_id"], reconciled["verified_attempts"])
        self.assertNotIn(f"{receipt['worker_id']}:ACP_EXIT_UNPROVEN", reconciled["missing_workers"])
        self._assert_released_and_verified(receipt, "rp-restart-reused")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_read_model_offers_the_declaration_for_a_result_pending_step(self, _health):
        from forgecommand.request_flow import declarable_run
        _receipt, runner_id = self._result_pending("rp-offered", boot_id=self.current(), pid=GONE)
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertEqual(runner_id, declarable_run(self.controller, connection, "rp-offered", 1, "RESULT_PENDING"))


class BootIdShape(Fixture):
    """P9-01 S3: only a well-formed kernel boot id is a boot identity."""

    def _read_as(self, text: str | None):
        with patch("pathlib.Path.read_text", return_value=text) if text is not None else patch("pathlib.Path.read_text", side_effect=OSError("denied")):
            return self.controller._current_boot_id()

    def test_only_a_well_formed_lowercase_boot_id_is_accepted(self):
        good = "0123abcd-4567-89ab-cdef-0123456789ab"
        self.assertEqual(good, self._read_as(good + "\n"))
        self.assertEqual(good, self._read_as(good))
        for bad in ("", "   \n", good.upper() + "\n", good[:-1] + "\n", good[:20] + "\n", " " + good + "\n", good + "\n\n", good + " \n", "not-a-boot-id\n"):
            with self.subTest(bad=bad):
                self.assertIsNone(self._read_as(bad))
        self.assertIsNone(self._read_as(None))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_malformed_current_boot_id_changes_nothing_and_refuses_a_declaration(self, _health):
        good = self.current()
        receipt, runner_id = self._restart_run("malformed-boot", boot_id=good, pid=GONE)
        other, other_runner = self._restart_run("malformed-boot-other", boot_id=self.OLD_BOOT, pid=GONE)
        for bad in (good[:-3] + "\n", good.upper() + "\n", " \n", good[:10] + "\n"):
            with self.subTest(bad=bad), patch("pathlib.Path.read_text", return_value=bad):
                self.assertEqual([], self.controller.end_runs_from_previous_boot())
                with self.assertRaisesRegex(ConductorError, "boot identity"):
                    self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)
        self.assertEqual("RUNNING", self.run_of(other_runner)["state"])
        self.assertEqual("ACTIVE", self.lease_state(other))


class ProcessScanFailsClosed(Fixture):
    """P9-01 S4: the scan for leftover processes is an extra check that refuses when it cannot be completed."""

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_an_unlistable_proc_refuses_in_plain_words_and_changes_nothing(self, _health):
        receipt, runner_id = self._restart_run("no-proc", boot_id=self.current(), pid=GONE)
        with patch("os.listdir", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(ConductorError, "cannot list the processes.*Nothing was changed"):
                self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
            self.assertFalse(self.controller.declared_end_assessment(runner_id)["eligible"])
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_an_unreadable_command_line_of_a_same_user_process_refuses(self, _health):
        receipt, runner_id = self._restart_run("no-cmdline", boot_id=self.current(), pid=GONE)
        real_open = open

        def failing_open(path, *args, **kwargs):
            if str(path).endswith("/cmdline"):
                raise PermissionError("denied")
            return real_open(path, *args, **kwargs)
        with patch("builtins.open", side_effect=failing_open):
            with self.assertRaisesRegex(ConductorError, r"cannot read process \d+.*Nothing was changed"):
                self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assert_untouched(receipt, runner_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_process_that_exits_while_being_read_is_not_a_failure(self, _health):
        receipt, runner_id = self._restart_run("vanishing", boot_id=self.current(), pid=GONE)
        real_open = open

        def vanishing_open(path, *args, **kwargs):
            if str(path).endswith("/cmdline"):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)
        with patch("builtins.open", side_effect=vanishing_open):
            self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assertEqual("FAILED", self.run_of(runner_id)["state"])


class OnlyTheDeclaredAttemptIsSettled(Fixture):
    """P9-01 S5: a declaration (which the command line runs beside a live service) never reconciles other work."""

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_an_unrelated_attempt_ready_for_reconciliation_is_untouched(self, _health):
        receipt, runner_id = self._restart_run("declared-one", boot_id=self.current(), pid=GONE)
        other, other_runner = self._restart_run("unrelated", boot_id=self.OLD_BOOT, pid=GONE)       # a global reconcile would end it as a machine restart
        result_path, packet = self.result_packet(other)
        atomic_write_json(result_path, packet)      # ... and ingest its result
        self.controller.declare_run_ended(runner_id, actor="a", reason=WHY)
        self.assertEqual("RELEASED", self.lease_state(receipt))
        self.assertEqual("RUNNING", self.run_of(other_runner)["state"])
        self.assertEqual("ACTIVE", self.lease_state(other))
        self.assertEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks WHERE task_id='unrelated'")[0]["state"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('ACP_RUN_ENDED_BY_MACHINE_RESTART','RESULT_INGESTED') AND task_id='unrelated'"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_reconcile_runtime_for_one_attempt_skips_the_sweeps(self, _health):
        _receipt, _runner = self._restart_run("alone", boot_id=self.OLD_BOOT, pid=GONE)
        with patch.object(type(self.controller), "end_runs_from_previous_boot") as boots, patch.object(type(self.controller), "expire_stale_leases") as expiry:
            self.controller.reconcile_runtime(attempt_id="no-such-attempt")
        boots.assert_not_called()
        expiry.assert_not_called()


if __name__ == "__main__":
    unittest.main()
