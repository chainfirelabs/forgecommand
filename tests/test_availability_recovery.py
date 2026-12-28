"""Fable review slice A: controller availability and recovery (FR-01, FR-02, FR-23, FR-28, FR-29).

Every test drives the real controller against a temporary database and a temporary Git repository; nothing here
touches a live controller, service, or network.
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import Mock, patch

from forgecommand import operator_state as ops
from forgecommand import service
from forgecommand.controller import Controller
from forgecommand.database import utc_now
from forgecommand.errors import ConductorError
from forgecommand.packets import atomic_write_json
from forgecommand.states import TaskState, legal_operator_actions
from tests import test_controller as controller_tests

REPO = "example/forgecommand"
HEALTHY_ENDPOINT = patch("forgecommand.controller.endpoint_healthy", return_value=True)


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class RecoveryFixture(unittest.TestCase):
    """The ControllerTests repository/controller fixture plus its dispatch and candidate helpers."""

    dispatch = controller_tests.ControllerTests.dispatch
    result_packet = controller_tests.ControllerTests.result_packet
    commit_candidate = controller_tests.ControllerTests.commit_candidate

    def setUp(self) -> None:
        controller_tests.ControllerTests.setUp(self)
        self.addCleanup(self.temp.cleanup)
        self.controller.herdr.list_agents = lambda: []

    # ------------------------------------------------------------ helpers
    def one(self, sql: str, args: tuple = ()):
        return self.controller.db.query(sql, args)[0]

    def task_state(self, task_id: str = "D") -> str:
        return str(self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])

    def job(self, task_id: str = "D"):
        return self.one("SELECT * FROM integration_jobs WHERE task_id=?", (task_id,))

    def audit(self, event_type: str) -> list:
        return self.controller.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def verified_candidate(self, task_id: str = "D", relative: str = "feature.txt"):
        receipt = self.dispatch(task_id=task_id)
        path, packet, _worktree, sha = self.commit_candidate(receipt, relative, f"{task_id} candidate\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state(task_id))
        return receipt, sha

    def advance_main(self, relative: str = "other.txt") -> str:
        (self.repo / relative).write_text("main moved\n")
        subprocess.run(["git", "-C", self.repo, "add", relative], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "main moved"], check=True)
        return subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()

    def crashed_integration(self, receipt, sha, *, make_result: bool = True):
        """What a crash after the merge but before the checks leaves behind: RUNNING job, INTEGRATING task."""
        attempt = self.one("SELECT attempt_number,base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))
        git = self.controller.git
        head = git.resolve(self.repo, "main")
        branch = git.integration_branch_name(REPO, receipt["task_id"], attempt["attempt_number"])
        worktree = self.controller.settings.integration_dir / "example-forgecommand" / receipt["task_id"] / f"attempt-{attempt['attempt_number']}"
        git.create_worktree(self.repo, worktree, branch, head)
        if make_result:
            git.integrate_candidate(worktree, candidate_base=attempt["base_sha"], candidate_sha=sha, integration_head=head)
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO integration_jobs
                   (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,
                    status,created_at,branch_name,worktree_path)
                   VALUES(?,?,?,?,?,?,'RUNNING','now',?,?)""",
                (f"integration-{receipt['attempt_id']}", REPO, receipt["task_id"], receipt["attempt_id"], sha, head, branch, str(worktree)),
            )
            connection.execute("UPDATE tasks SET state='INTEGRATING' WHERE task_id=?", (receipt["task_id"],))
        return worktree, head

    @staticmethod
    def git_in(worktree: Path, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(worktree), *args], text=True).strip()


# ---------------------------------------------------------------------------------------------------- FR-01
class IntegrationJobClosureTests(RecoveryFixture):
    @HEALTHY_ENDPOINT
    def test_reject_is_refused_while_integrating_and_the_job_stays_consistent(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        with self.assertRaisesRegex(ConductorError, "reject is not available while task D is INTEGRATING"):
            self.controller.review_task("D", "reject", "operator tried to reject mid-integration")
        self.assertEqual("INTEGRATING", self.task_state())
        self.assertEqual("RUNNING", self.job()["status"])

    @HEALTHY_ENDPOINT
    def test_every_edge_out_of_integrating_closes_the_job_in_the_same_transaction(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        # An edge that fails after closing the job must roll the closure back with it.
        with patch.object(self.controller, "_task_presentation", side_effect=RuntimeError("late failure")):
            with self.assertRaises(RuntimeError):
                self.controller.transition("D", TaskState.REWORK, actor="operator", reason="rework")
        self.assertEqual(("INTEGRATING", "RUNNING"), (self.task_state(), self.job()["status"]))
        self.controller.transition("D", TaskState.REWORK, actor="operator", reason="rework")
        self.assertEqual(("REWORK", "ABANDONED"), (self.task_state(), self.job()["status"]))
        self.assertIsNotNone(self.job()["completed_at"])
        self.controller.recover()  # nothing left to resume: returns
        self.assertEqual("REWORK", self.task_state())

    @HEALTHY_ENDPOINT
    def test_cancel_while_integrating_closes_the_job(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        self.controller.herdr.close_workspace = lambda *_: {"result": {}}
        self.controller.cancel_task("D")
        self.assertEqual("ABANDONED", self.job()["status"])
        self.controller.recover()
        self.assertEqual("CANCELED", self.task_state())

    @HEALTHY_ENDPOINT
    def test_recover_abandons_an_orphaned_running_job_and_the_repository_integrates_again(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        # The pre-fix defect: the task left INTEGRATING (reject) while its job stayed RUNNING.
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id='D'")
        before_audit = len(self.audit("CONTROLLER_PHASE_FAULT"))
        recovery = self.controller.recover()  # used to raise "task D is not INTEGRATING"
        self.assertEqual([f"integration-{receipt['attempt_id']}"], recovery["integration_abandoned"])
        self.assertEqual("ABANDONED", self.job()["status"])
        self.assertEqual(before_audit, len(self.audit("CONTROLLER_PHASE_FAULT")))
        self.assertEqual(1, len(self.audit("INTEGRATION_ABANDONED")))
        # The single writer slot is free again: a different task integrates.
        second, _sha = self.verified_candidate(task_id="E", relative="second.txt")
        outcome = self.controller.integrate_task("E")
        self.assertEqual("SIMULATED", outcome["outcome"], outcome)

    @HEALTHY_ENDPOINT
    def test_recover_isolates_one_failing_integration_job_and_audits_it_once(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        with patch.object(self.controller, "integrate_task", side_effect=subprocess.TimeoutExpired(["git"], 30)):
            first = self.controller.recover()
            second = self.controller.recover()
        self.assertEqual(["D"], first["integration_deferred"])
        self.assertEqual(["D"], second["integration_deferred"])
        self.assertEqual("RUNNING", self.job()["status"])  # nothing was invented; the job is retried later
        faults = self.audit("CONTROLLER_PHASE_FAULT")
        self.assertEqual(1, len(faults), "a persistent fault must not write one audit row per recovery")
        details = json.loads(faults[0]["details_json"])
        self.assertEqual(("recover.integrate_task", "TimeoutExpired"), (details["phase"], details["error_type"]))
        self.assertEqual(("D", REPO), (faults[0]["task_id"], faults[0]["repository_id"]))
        self.assertEqual("FAILED", faults[0]["outcome_class"])

    @HEALTHY_ENDPOINT
    def test_a_safety_refusal_inside_recovery_still_refuses(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.crashed_integration(receipt, sha)
        self.controller.set_switch("emergency_stop", True)
        recovery = self.controller.recover()
        self.assertEqual(["D"], recovery["integration_deferred"])
        self.assertEqual([], recovery["integration_reconciled"])
        self.assertEqual("INTEGRATING", self.task_state())
        self.assertEqual([], self.audit("CONTROLLER_PHASE_FAULT"))


class MaintenanceLoopTests(RecoveryFixture):
    @staticmethod
    def phase_controller(controller: Controller) -> Controller:
        for name in ("apply_due_retries", "refresh_ready", "refresh_capabilities", "reconcile_runtime", "dispatch_ready", "integrate_ready"):
            setattr(controller, name, Mock(return_value=[]))
        return controller

    def test_a_raising_phase_is_recorded_once_and_the_remaining_phases_and_next_tick_still_run(self) -> None:
        controller = self.phase_controller(self.controller)
        controller.refresh_ready.side_effect = sqlite_busy = RuntimeError("database is locked")
        for _tick in range(3):
            service.run_maintenance_cycle(controller)
        for name in ("apply_due_retries", "refresh_ready", "reconcile_runtime", "dispatch_ready", "integrate_ready"):
            self.assertEqual(3, getattr(controller, name).call_count, name)
        self.assertEqual(1, controller.refresh_capabilities.call_count)  # never observed, then throttled for 30 seconds
        faults = self.audit("CONTROLLER_PHASE_FAULT")
        self.assertEqual(1, len(faults))
        self.assertEqual("maintenance.refresh_ready", json.loads(faults[0]["details_json"])["phase"])
        self.assertNotIn(str(sqlite_busy), faults[0]["reason"])
        # Once the phase recovers and later fails again, the new failure is audited again.
        controller.refresh_ready.side_effect = None
        service.run_maintenance_cycle(controller)
        controller.refresh_ready.side_effect = RuntimeError("database is locked")
        service.run_maintenance_cycle(controller)
        self.assertEqual(2, len(self.audit("CONTROLLER_PHASE_FAULT")))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_running_controller_refreshes_stale_capability_health_at_most_every_30_seconds(self, healthy) -> None:
        """Operator report 2026-10-08: an idle controller showed stale health, and `capabilities --refresh` is refused beside serve."""
        self.controller.herdr.health = lambda: {"healthy": False}
        clock = [1000.0]
        with patch("forgecommand.service.time.monotonic", side_effect=lambda: clock[0]):
            self.assertTrue(service.refresh_stale_capabilities(self.controller))  # nothing observed yet
            probes = healthy.call_count
            self.assertGreater(probes, 0)
            self.assertFalse(service.refresh_stale_capabilities(self.controller))  # fresh for a minute
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00'")
            self.assertFalse(service.refresh_stale_capabilities(self.controller))  # stale, but checked under 30 seconds ago
            clock[0] += 31
            self.assertTrue(service.refresh_stale_capabilities(self.controller))
            self.assertGreater(healthy.call_count, probes)
        newest = self.controller.db.query("SELECT MAX(stale_after) newest FROM worker_capabilities WHERE machine_id='local'")[0]["newest"]
        self.assertGreater(newest, utc_now())

    def test_a_fault_that_cannot_be_audited_never_stops_the_loop(self) -> None:
        controller = self.phase_controller(self.controller)
        controller.dispatch_ready.side_effect = RuntimeError("boom")
        with patch.object(controller.db, "audit", side_effect=sqlite_error()):
            service.run_maintenance_cycle(controller)
        self.assertEqual(1, controller.integrate_ready.call_count)

    def _serve_ticks(self, controller, ticks: int) -> None:
        handlers: dict[int, object] = {}

        class Server:
            timeout = 0.0
            requests = 0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass

            def handle_request(self) -> None:
                Server.requests += 1
                if Server.requests >= ticks:
                    handlers[15](15, None)

            def server_close(self) -> None: pass

        instance = Server()
        with mock.patch("forgecommand.service.ThreadingHTTPServer", return_value=instance), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: instance.handle_request()), \
             mock.patch("forgecommand.service.make_handler", return_value=object()), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(controller, maintenance_interval_seconds=0.0)

    def test_no_scheduling_phase_runs_until_startup_recovery_succeeds(self) -> None:
        controller = self.phase_controller(self.controller)
        order: list[str] = []
        controller.recover = Mock(side_effect=RuntimeError("recover failed"))
        for name in ("apply_due_retries", "refresh_ready", "reconcile_runtime", "dispatch_ready", "integrate_ready"):
            getattr(controller, name).side_effect = (lambda n: (lambda: order.append(n) or []))(name)
        self._serve_ticks(controller, 3)
        self.assertEqual(4, controller.recover.call_count, "a failed startup recovery is retried on every tick")
        self.assertEqual([], order, "no phase may dispatch or integrate against unreconciled state")
        phases = sorted(json.loads(row["details_json"])["phase"] for row in self.audit("CONTROLLER_PHASE_FAULT"))
        self.assertEqual(["maintenance.recover"], phases, "the repeated recovery fault is audited once")

    def test_the_serve_loop_survives_a_failing_phase_once_recovered(self) -> None:
        controller = self.phase_controller(self.controller)
        order: list[str] = []
        controller.recover = Mock(side_effect=[RuntimeError("recover failed"), {}, {}])
        controller.apply_due_retries.side_effect = lambda: order.append("retries") or []
        controller.dispatch_ready.side_effect = lambda: order.append("dispatch") or []
        controller.refresh_ready.side_effect = lambda: order.append("refresh") or (_ for _ in ()).throw(RuntimeError("refresh failed"))
        self._serve_ticks(controller, 3)
        self.assertEqual(2, controller.recover.call_count, "recovery stops being retried once it succeeds")
        self.assertEqual(3, order.count("dispatch"), "after recovery, a failing phase does not stop the others")
        self.assertLess(order.index("retries"), order.index("refresh"), "due retries are applied before readiness")
        phases = sorted(json.loads(row["details_json"])["phase"] for row in self.audit("CONTROLLER_PHASE_FAULT"))
        self.assertEqual(["maintenance.recover", "maintenance.refresh_ready"], phases)


class SchedulingVisibilityTests(RecoveryFixture):
    """REL-05: a startup recovery that keeps failing (or a maintenance cycle that stopped) is visible: `health --probe` fails readiness and
    the operator state and Status page say no work is scheduled, with the fault text.  Before, both said ok."""

    phase_controller = staticmethod(MaintenanceLoopTests.phase_controller)
    _serve_ticks = MaintenanceLoopTests._serve_ticks

    def probe(self):
        from forgecommand import health
        with patch("forgecommand.health._controller_running", return_value=None):      # as if a live serve process held the lock
            return health.probe(self.controller.settings.root)

    def maintenance_item(self):
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = ops.operator_view(connection)
        return {item["subject"]: item for item in items}.get("health:maintenance")

    def write_state(self, value: dict) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('maintenance_state',?,?) "
                               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(value), utc_now()))

    def test_a_failing_startup_recovery_fails_the_probe_and_shows_on_status(self) -> None:
        controller = self.phase_controller(self.controller)
        seen: list = []

        def failing_recover():
            seen.append((self.probe(), self.maintenance_item()))      # what a probe and `status` see while the controller runs
            raise RuntimeError("recover failed: database disk image is malformed")
        controller.recover = Mock(side_effect=failing_recover)
        self._serve_ticks(controller, 2)
        (healthy, message), item = seen[-1]
        self.assertFalse(healthy, f"readiness must fail while startup recovery has not completed: {message}")
        self.assertIn("Startup recovery has not completed", message)
        self.assertIn("recover failed", message, "the probe names the fault")
        self.assertIsNotNone(item, "operator state must show that no work is scheduled")
        self.assertEqual(ops.BLOCKED, item["state"])
        self.assertIn("maintenance.recover", item["reason"])
        self.assertEqual("forgecommand doctor", item["next_action"])
        self.assertTrue(self.probe()[0], "a controller that stopped is not read as a stalled one by the database probe")
        self.assertIsNone(self.maintenance_item())

    def test_a_maintenance_cycle_that_stopped_fails_the_probe(self) -> None:
        self.write_state({"recovered": True, "started_at": "2026-01-01T00:00:00+00:00", "last_cycle_completed_at": "2026-01-01T00:01:00+00:00",
                          "interval_seconds": 1.0})
        healthy, message = self.probe()
        self.assertFalse(healthy)
        self.assertIn("maintenance cycle last completed at 2026-01-01T00:01:00+00:00", message)
        self.assertEqual(ops.BLOCKED, self.maintenance_item()["state"])

    def test_a_recent_cycle_is_ready_and_healthy(self) -> None:
        controller = self.phase_controller(self.controller)
        seen: list = []
        controller.dispatch_ready.side_effect = lambda: seen.append((self.probe(), self.maintenance_item())) or []
        self._serve_ticks(controller, 3)
        (healthy, message), item = seen[-1]
        self.assertTrue(healthy, message)
        self.assertEqual(ops.HEALTHY, item["state"])


class RepeatingFaultVisibilityTests(RecoveryFixture):
    """Once startup recovery has completed, a step that keeps failing with an error that is not the result's own (a git failure while a result is
    taken in) leaves the result waiting and writes one audit row an hour.  Before, Status and `forgecommand status` then showed the controller as
    healthy.  Now the still-unresolved repeating fault is shown, in words with the guided command, until it stops recurring, and a restart keeps it."""

    phase_controller = staticmethod(MaintenanceLoopTests.phase_controller)
    _serve_ticks = vars(MaintenanceLoopTests)["_serve_ticks"]      # (the shared serve driver, without one more private-member access)
    probe = SchedulingVisibilityTests.probe
    maintenance_item = SchedulingVisibilityTests.maintenance_item

    GIT_FAULT = subprocess.CalledProcessError(128, ["git", "rev-parse", "HEAD"], stderr="fatal: bad object HEAD")

    def failing_ingest(self, controller, seen: list, *, failing: list[bool]):
        self.status_lines: list[list[str]] = []
        def reconcile():
            if failing[0]:
                controller.record_row_fault("recover.ingest_active_result", {"lease_id": "lease-7"}, self.GIT_FAULT)
            seen.append((self.probe(), self.maintenance_item()))
            with self.controller.db.transaction(immediate=False) as connection:      # what `forgecommand status` prints
                self.status_lines.append(ops.format_lines(ops.operator_view(connection)[0]))
            return []
        controller.reconcile_runtime.side_effect = reconcile

    def assert_shown(self, item) -> None:
        self.assertIsNotNone(item)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"], item["reason"])
        self.assertIn("keeps failing", item["reason"])
        self.assertIn("ingest active result (during startup recovery) for lease-7", item["reason"])
        self.assertIn("CalledProcessError", item["reason"])
        self.assertIn("The work it holds waits until the step succeeds", item["reason"])
        self.assertEqual("forgecommand doctor", item["next_action"])

    def test_a_repeating_fault_after_recovery_shows_on_status_and_survives_a_restart(self) -> None:
        controller = self.phase_controller(self.controller)
        seen: list = []
        failing = [True]
        self.failing_ingest(controller, seen, failing=failing)
        self._serve_ticks(controller, 4)
        (healthy, message), item = seen[-1]
        self.assertTrue(healthy, f"scheduling runs, so readiness holds: {message}")
        self.assertEqual(1, len(self.audit("CONTROLLER_PHASE_FAULT")), "still one audit row: the repeats are suppressed")
        self.assert_shown(item)
        self.assertEqual(ops.HEALTHY, seen[0][1]["state"], "one fault on its own is not yet a repeating one")
        self.assertTrue(any("keeps failing" in line for line in self.status_lines[-1]), "`forgecommand status` prints it (while the controller runs)")

        # a restart: the new process remembers nothing; the record carries the fault over until it has not recurred for a while
        for memory in ("_open_faults", "_phase_faults"):
            controller.__dict__.pop(memory, None)
        failing[0] = False
        seen.clear()
        self._serve_ticks(controller, 2)
        self.assert_shown(seen[0][1])
        self.assert_shown(seen[-1][1])

        failing[0] = True                       # and it keeps recurring after the restart
        seen.clear()
        self._serve_ticks(controller, 3)
        self.assert_shown(seen[-1][1])
        self.assertEqual(7, controller.open_faults(600.0)[0]["count"], "the count goes on from the previous run (4 then 3 more)")
        self.assertNotIn("128..", seen[-1][1]["reason"])

    def test_a_fault_that_stops_recurring_is_resolved(self) -> None:
        controller = self.phase_controller(self.controller)
        for _ in range(3):
            controller.record_row_fault("recover.ingest_active_result", {"lease_id": "lease-7"}, self.GIT_FAULT)
        self.assertEqual(1, len(controller.open_faults(600.0)))
        import time as clock
        self.assertEqual([], controller.open_faults(600.0, now=clock.monotonic() + 601), "not seen for the whole window: resolved")
        for _ in range(2):
            controller.record_phase_fault("maintenance.refresh_ready", RuntimeError("database is locked"))
        self.assertEqual(1, len(controller.open_faults(600.0)))
        controller.isolated_phase("maintenance.refresh_ready", lambda: [])
        self.assertEqual([], controller.open_faults(600.0), "a phase that runs through is resolved at once")


def sqlite_error() -> Exception:
    import sqlite3
    return sqlite3.OperationalError("database is locked")


# ---------------------------------------------------------------------------------------------------- FR-02
class IntegrationAdoptionTests(RecoveryFixture):
    def assert_failed_and_preserved(self, worktree: Path, receipt) -> None:
        self.assertEqual("FAILED", self.job()["status"])
        self.assertEqual("REWORK", self.task_state())
        self.assertTrue(worktree.exists(), "the worktree is preserved for inspection")
        self.assertEqual("INTEGRATION_FAILED", self.audit("INTEGRATION_FAILED")[-1]["event_type"])

    @HEALTHY_ENDPOINT
    def test_an_extra_commit_after_the_merge_is_not_adopted(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        worktree, _head = self.crashed_integration(receipt, sha)
        (worktree / "INJECTED.txt").write_text("never verified\n")
        subprocess.run(["git", "-C", worktree, "add", "INJECTED.txt"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "injected"], check=True)
        recovery = self.controller.recover()
        self.assertEqual("REWORK", recovery["integration_reconciled"][0]["outcome"])
        self.assert_failed_and_preserved(worktree, receipt)
        self.assertTrue((worktree / "INJECTED.txt").exists())
        self.assertIsNone(self.job()["integration_sha"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='INTEGRATION_SIMULATED'"))

    @HEALTHY_ENDPOINT
    def test_an_extra_commit_on_a_merge_result_is_not_adopted(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.advance_main()
        worktree, _head = self.crashed_integration(receipt, sha)
        self.assertEqual(2, len(self.git_in(worktree, "rev-list", "--parents", "-n", "1", "HEAD").split()) - 1)
        (worktree / "INJECTED.txt").write_text("never verified\n")
        subprocess.run(["git", "-C", worktree, "add", "INJECTED.txt"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "injected"], check=True)
        self.assertEqual("REWORK", self.controller.recover()["integration_reconciled"][0]["outcome"])
        self.assert_failed_and_preserved(worktree, receipt)

    @HEALTHY_ENDPOINT
    def test_a_merge_with_the_right_parents_but_a_different_tree_is_not_adopted(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        self.advance_main()
        worktree, _head = self.crashed_integration(receipt, sha)
        (worktree / "INJECTED.txt").write_text("hidden in the merge commit\n")
        subprocess.run(["git", "-C", worktree, "add", "INJECTED.txt"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-q", "--amend", "--no-edit"], check=True)
        self.assertEqual(2, len(self.git_in(worktree, "rev-list", "--parents", "-n", "1", "HEAD").split()) - 1)
        self.assertEqual("REWORK", self.controller.recover()["integration_reconciled"][0]["outcome"])
        self.assertIn("tree differs", json.loads(self.job()["verification_json"])["error"])
        self.assert_failed_and_preserved(worktree, receipt)

    @HEALTHY_ENDPOINT
    def test_a_dirty_worktree_is_not_adopted(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        worktree, _head = self.crashed_integration(receipt, sha)
        (worktree / "scratch.txt").write_text("untracked leftover\n")
        self.assertEqual("REWORK", self.controller.recover()["integration_reconciled"][0]["outcome"])
        self.assertIn("not clean", json.loads(self.job()["verification_json"])["error"])
        self.assert_failed_and_preserved(worktree, receipt)

    @HEALTHY_ENDPOINT
    def test_the_exact_fast_forward_result_is_adopted(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        worktree, head = self.crashed_integration(receipt, sha)
        self.assertEqual(sha, self.git_in(worktree, "rev-parse", "HEAD"))
        outcome = self.controller.recover()["integration_reconciled"][0]
        self.assertEqual(("SIMULATED", sha), (outcome["outcome"], outcome["integration_sha"]))
        self.assertEqual("SIMULATED", self.job()["status"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state())

    @HEALTHY_ENDPOINT
    def test_the_exact_two_parent_merge_result_is_adopted_and_leaves_no_scratch_worktree(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        main_head = self.advance_main()
        worktree, head = self.crashed_integration(receipt, sha)
        self.assertEqual(main_head, head)
        merged = self.git_in(worktree, "rev-parse", "HEAD")
        self.assertEqual([head, sha], self.git_in(worktree, "rev-list", "--parents", "-n", "1", "HEAD").split()[1:])
        outcome = self.controller.recover()["integration_reconciled"][0]
        self.assertEqual(("SIMULATED", merged), (outcome["outcome"], outcome["integration_sha"]))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state())
        self.assertEqual([], [path.name for path in worktree.parent.iterdir() if path.name.startswith(".adopt-")])
        self.assertNotIn(".adopt-", self.git_in(self.repo, "worktree", "list"))

    @HEALTHY_ENDPOINT
    def test_a_resumed_worktree_still_at_the_expected_head_is_merged_again(self, _health) -> None:
        receipt, sha = self.verified_candidate()
        worktree, head = self.crashed_integration(receipt, sha, make_result=False)
        self.assertEqual(head, self.git_in(worktree, "rev-parse", "HEAD"))
        self.assertEqual("SIMULATED", self.controller.recover()["integration_reconciled"][0]["outcome"])


# ---------------------------------------------------------------------------------------------------- FR-28
class ReviewDecisionTests(RecoveryFixture):
    REJECT_FROM = {TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.PUBLICATION_REVIEW_REQUIRED}
    RETRY_FROM = {TaskState.REWORK, TaskState.BLOCKED, TaskState.BLOCKED_REMOTE_CONNECTIVITY, TaskState.STALLED}

    def setUp(self) -> None:
        super().setUp()
        self.controller.add_task(task_id="S", repository_id=REPO, objective="x", risk_class="LOW")

    def force_state(self, state: TaskState) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id='S'", (state.value,))

    def test_every_decision_and_state_combination(self) -> None:
        for decision, allowed, target in (("reject", self.REJECT_FROM, TaskState.QUEUED), ("retry", self.RETRY_FROM, TaskState.QUEUED)):
            for state in TaskState:
                with self.subTest(decision=decision, state=state.value):
                    self.force_state(state)
                    if state in allowed:
                        self.controller.review_task("S", decision, "operator decision")
                        self.assertEqual(target, self.task_state("S"))
                    else:
                        with self.assertRaisesRegex(ConductorError, f"{decision} is not available while task S is {state.value}"):
                            self.controller.review_task("S", decision, "operator decision")
                        self.assertEqual(state, self.task_state("S"))
        with self.assertRaisesRegex(ConductorError, "unknown review decision"):
            self.controller.review_task("S", "explode", "x")

    def test_what_the_operator_surface_advertises_is_what_review_task_accepts(self) -> None:
        for state in TaskState:
            actions = {item["action"] for item in legal_operator_actions(state, "SHADOW")}
            with self.subTest(state=state.value):
                self.assertEqual("retry" in actions, state in self.RETRY_FROM)
                self.assertEqual("human_reject" in actions, state == TaskState.HUMAN_APPROVAL_REQUIRED)
                self.force_state(state)
                if "retry" in actions:
                    self.controller.review_task("S", "retry", "advertised")
                    self.assertEqual(TaskState.QUEUED, self.task_state("S"))
                elif "human_reject" in actions:
                    self.controller.review_task("S", "reject", "advertised")
                    self.assertEqual(TaskState.QUEUED, self.task_state("S"))  # (a reject with attempts left is queued again at once, HO-WEB-15)

    @HEALTHY_ENDPOINT
    def test_retry_requeues_and_supersedes_waiting_decisions_in_one_transaction(self, _health) -> None:
        receipt = self.dispatch()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id='D'")
            connection.execute(
                """INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,
                       policy_version,retry_count,deferred_until,approval_required,status,created_at)
                   VALUES('rd-1','1.0','D',?,'MERGE_CONFLICT','APPROVAL_REQUIRED','conflict','test',1,NULL,1,'WAITING_APPROVAL','2026-01-01T00:00:00+00:00')""",
                (receipt["attempt_id"],),
            )
        with patch.object(self.controller, "_task_presentation", side_effect=RuntimeError("late failure")):
            with self.assertRaises(RuntimeError):
                self.controller.review_task("D", "retry", "again")
        self.assertEqual(("REWORK", "WAITING_APPROVAL"), (self.task_state("D"), self.one("SELECT status FROM retry_decisions")["status"]))
        self.controller.review_task("D", "retry", "again")
        self.assertEqual(("QUEUED", "SUPERSEDED"), (self.task_state("D"), self.one("SELECT status FROM retry_decisions")["status"]))

    def test_reject_on_a_running_task_no_longer_orphans_its_lease(self) -> None:
        self.force_state(TaskState.RUNNING)
        with self.assertRaises(ConductorError):
            self.controller.review_task("S", "reject", "stop it")
        self.assertEqual(TaskState.RUNNING, self.task_state("S"))

    @HEALTHY_ENDPOINT
    def test_a_due_deferred_retry_is_applied_by_one_maintenance_cycle(self, _health) -> None:
        receipt = self.dispatch()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id='D'")
        from datetime import UTC, datetime
        from forgecommand.failures import FailureClass
        decision = self.controller.record_failure(
            task_id="D", attempt_id=receipt["attempt_id"], failure_class=FailureClass.TIMEOUT, reason="lease expired",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertEqual("PENDING", decision["status"])
        for name in ("reconcile_runtime", "dispatch_ready", "integrate_ready"):
            setattr(self.controller, name, Mock(return_value=[]))
        service.run_maintenance_cycle(self.controller)
        self.assertEqual("READY", self.task_state("D"))  # QUEUED by apply_due_retries, READY by refresh_ready, same cycle
        self.assertEqual("APPLIED", self.one("SELECT status FROM retry_decisions WHERE decision_id=?", (decision["decision_id"],))["status"])


# ---------------------------------------------------------------------------------------------------- FR-29
class VerificationRecoveryTests(RecoveryFixture):
    def staged_no_change(self):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        return receipt

    def rewind(self, receipt, state: str, evidence: dict | None) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id='D'", (state,))
            if evidence is not None:
                connection.execute("UPDATE attempts SET verification_json=? WHERE attempt_id=?", (json.dumps(evidence), receipt["attempt_id"]))

    def verified_evidence(self, receipt) -> dict:
        return json.loads(self.one("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))["verification_json"])

    @HEALTHY_ENDPOINT
    def test_interrupted_checks_are_rerun_by_recovery(self, _health) -> None:
        receipt = self.staged_no_change()
        self.rewind(receipt, "VERIFYING_CODE", {"status": "RUNNING", "started_at": "2026-01-01T00:00:00+00:00"})
        recovery = self.controller.recover()
        self.assertEqual([receipt["attempt_id"]], recovery["verification_resumed"])
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state())
        self.assertEqual("VERIFIED", self.verified_evidence(receipt)["status"])
        self.assertEqual([], self.audit("CONTROLLER_PHASE_FAULT"))
        self.assertEqual([], self.controller.recover()["verification_resumed"])  # idempotent: nothing left to resume

    @HEALTHY_ENDPOINT
    def test_verified_evidence_on_every_stranded_state_advances_without_rerunning_checks(self, _health) -> None:
        receipt = self.staged_no_change()
        self.controller.verify_attempt(receipt["attempt_id"])
        evidence = self.verified_evidence(receipt)
        self.assertEqual("VERIFIED", evidence["status"])
        for stranded in ("VERIFYING_CODE", "CODE_VALID", "DOC_IMPACT_CHECK"):
            with self.subTest(state=stranded):
                self.rewind(receipt, stranded, evidence)
                with patch("forgecommand.controller.run_checks", side_effect=AssertionError("checks rerun")):
                    recovery = self.controller.recover()
                self.assertEqual([receipt["attempt_id"]], recovery["verification_resumed"])
                self.assertEqual("READY_FOR_INTEGRATION", self.task_state())

    @HEALTHY_ENDPOINT
    def test_verified_evidence_and_both_transitions_commit_together(self, _health) -> None:
        receipt = self.staged_no_change()
        real = self.controller._transition_in_transaction

        def failing(connection, task_id, target, **kwargs):
            if target == TaskState.DOC_IMPACT_CHECK:
                raise RuntimeError("crash between the two transitions")
            return real(connection, task_id, target, **kwargs)

        with patch.object(self.controller, "_transition_in_transaction", side_effect=failing):
            with self.assertRaisesRegex(RuntimeError, "crash between"):
                self.controller.verify_attempt(receipt["attempt_id"])
        # Nothing of the final step was committed: the evidence is still the RUNNING marker and the state VERIFYING_CODE,
        # which is exactly the shape recovery knows how to resume.
        self.assertEqual("VERIFYING_CODE", self.task_state())
        self.assertEqual("RUNNING", self.verified_evidence(receipt)["status"])
        self.assertEqual([receipt["attempt_id"]], self.controller.recover()["verification_resumed"])
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state())

    @HEALTHY_ENDPOINT
    def test_a_verification_fault_is_isolated_per_attempt(self, _health) -> None:
        receipt = self.staged_no_change()
        self.rewind(receipt, "VERIFYING_CODE", {"status": "RUNNING", "started_at": "2026-01-01T00:00:00+00:00"})
        with patch.object(self.controller, "verify_attempt", side_effect=subprocess.TimeoutExpired(["git"], 5)):
            recovery = self.controller.recover()
        self.assertEqual([], recovery["verification_resumed"])
        self.assertEqual("VERIFYING_CODE", self.task_state())
        self.assertEqual(1, len(self.audit("CONTROLLER_PHASE_FAULT")))


# ---------------------------------------------------------------------------------------------------- FR-23
class InterruptedIntentTests(RecoveryFixture):
    def insert_intent(self, intent_id: str, expires_at: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,
                       idempotency_key,issued_at,expires_at,created_at,outcome)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,'PENDING')""",
                (intent_id, "local:uid:1000", "human", "local", "task.cancel", "T1", "a" * 64, f"key-{intent_id}",
                 "2026-01-01T00:00:00+00:00", expires_at, "2026-01-01T00:00:00+00:00"),
            )

    def test_recovery_finalizes_expired_pending_intents_as_interrupted_and_leaves_live_ones(self) -> None:
        self.insert_intent("intent-expired-1", "2026-01-01T00:10:00+00:00")
        self.insert_intent("intent-live-0001", "2999-01-01T00:00:00+00:00")
        recovery = self.controller.recover()
        self.assertEqual(["intent-expired-1"], recovery["intents_interrupted"])
        expired = self.one("SELECT outcome,result_json,completed_at FROM controller_intents WHERE intent_id='intent-expired-1'")
        self.assertEqual("FAILED", expired["outcome"])
        self.assertEqual({"error": "interrupted"}, json.loads(expired["result_json"]))
        self.assertIsNotNone(expired["completed_at"])
        self.assertEqual("PENDING", self.one("SELECT outcome FROM controller_intents WHERE intent_id='intent-live-0001'")["outcome"])
        audit = self.audit("INTENT_INTERRUPTED")
        self.assertEqual(1, len(audit))
        self.assertEqual("intent-expired-1", audit[0]["intent_id"])
        self.assertEqual([], self.controller.recover()["intents_interrupted"])  # finalize-once: a second recovery is a no-op

    def test_interrupted_intents_are_visible_in_operator_state_and_every_next_action_is_a_real_command(self) -> None:
        self.insert_intent("intent-expired-1", "2026-01-01T00:10:00+00:00")
        self.controller.recover()
        with self.controller.db.transaction(immediate=False) as connection:
            # completed_at is "now", so it is inside the one-day window.
            facts = ops.facts_from_connection(connection)
        self.assertEqual([{"intent_id": "intent-expired-1", "intent_type": "task.cancel", "target": "T1"}], facts["interrupted_intents"])
        items = [item for item in ops.classify(facts) if item["subject"].startswith("intent:")]
        self.assertEqual(1, len(items))
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, items[0]["state"])
        self.assertIn("interrupted", items[0]["reason"])
        from tests.test_stage11b import parse_command
        parse_command(items[0]["next_action"])
        # Facts without the key (older callers) produce no intent items.
        self.assertEqual([], [item for item in ops.classify({"tasks": [], "health": {}}) if item["subject"].startswith("intent:")])


if __name__ == "__main__":
    unittest.main()
