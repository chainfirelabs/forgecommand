"""PX-R8 part B (ECO-D-146): S3, the worker's systemd user unit (Delegate=yes, KillMode=mixed, the delegation check, the planned stop that records every job's end), and S8 worker
side (a stop notice counts as reported only on a first-time accept or the controller's duplicate answer; a 409 keeps it pending and the report says so).
The acceptance test THROUGH a real installed unit (a job, a planned restart, the controller gets the stop) is tests/test_px11_r8_s3_unit_acceptance.py (PX-R8 part B2)."""
from __future__ import annotations

import json
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand.worker import job_group
from forgecommand.worker.executor import JobExecution, stop_notice_answer
from forgecommand.worker.guard_state import StateStore, empty_body
from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker.runner import RECORDED_END_STATES, WorkerRunner
from forgecommand.worker.user_unit import delegation_problem, unit_text
from tests.test_px11_r8_worker import R8World
from tests.user_unit_world import fake_account
from tests.px11_r9_schema import with_r9_fields

UNIT = "forgecommand-worker-example-machine.service"


class Reply:
    def __init__(self, status: int, body: dict[str, Any] | None = None) -> None:
        self.status, self.body = status, json.dumps(body or {}).encode()

    def json(self) -> dict[str, Any]:
        return json.loads(self.body)

    def error(self) -> tuple[str, str]:
        found = self.json().get("error") or {}
        return str(found.get("code") or ""), str(found.get("message") or "")


# ---- S3: the unit
class UnitTextTests(unittest.TestCase):
    def test_the_unit_is_delegated_with_a_mixed_kill_mode_and_a_bounded_stop(self) -> None:
        text = unit_text("example-machine", Path("/opt/fc/bin/forgecommand-worker"), Path("/home/u/fc"))
        service = text.split("[Service]\n", 1)[1].split("\n\n", 1)[0].splitlines()
        for line in ("Delegate=yes", "KillMode=mixed", "KillSignal=SIGTERM", "TimeoutStopSec=90"):
            self.assertIn(line, service)
        self.assertNotIn("KillMode=control-group", text)

    def test_the_delegation_check(self) -> None:
        good = f"Delegate=yes\nKillMode=mixed\nControlGroup=/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}\n"
        self.assertIsNone(delegation_problem(UNIT, 1000, good))
        self.assertIsNone(delegation_problem(UNIT, 1000, good.replace("app.slice/", "")))
        self.assertIn("Delegate=no", delegation_problem(UNIT, 1000, good.replace("Delegate=yes", "Delegate=no")) or "")
        self.assertIn("KillMode=control-group", delegation_problem(UNIT, 1000, good.replace("mixed", "control-group")) or "")
        self.assertIn("not under", delegation_problem(UNIT, 1000, good.replace("user@1000.service/app.slice", "system.slice")) or "")
        self.assertIn("Delegate=nothing", delegation_problem(UNIT, 1000, "") or "")

    def test_the_checked_cgroup_is_where_unit_parents_looks(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as base:
            for middle in ("app.slice/", ""):
                group = f"/user.slice/user-1000.slice/user@1000.service/{middle}{UNIT}"
                self.assertIsNone(delegation_problem(UNIT, 1000, f"Delegate=yes\nKillMode=mixed\nControlGroup={group}\n"))
                Path(base + group).mkdir(parents=True)
                self.assertIn(Path(base + group), job_group.unit_parents(1000, root=Path(base)))

    def test_a_failed_delegation_check_is_said_plainly_and_the_worker_still_starts(self) -> None:
        from forgecommand.worker.user_unit import start_user_unit
        account = fake_account(self)
        account.delegate = "no"
        root = account.base / "root"
        lines: list[str] = []
        started = start_user_unit(root=root, machine_id="example-machine", ask=lambda _q: "y", say=lines.append, target=account.target, resume="setup --resume",
                                  on_written=lambda _s: None)
        self.assertIsNotNone(started)
        text = "\n".join(lines)
        self.assertIn("WARNING: the delegation check FAILED", text)
        self.assertIn("UNQUALIFIED", text)

    def test_a_writable_but_undelegated_unit_cgroup_is_not_a_job_group_parent(self) -> None:
        user = Path(f"/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}")
        asked: list[list[str]] = []

        def answer(value: str, code: int = 0):
            def run(argv: list[str]) -> tuple[int, str]:
                asked.append(argv)
                return code, value
            return run
        self.assertIsNone(job_group.unit_undelegated(user, answer("yes\n")))
        self.assertEqual(["systemctl", "--user", "show", UNIT, "--property=Delegate", "--value"], asked[-1])
        self.assertIn("Delegate=no", job_group.unit_undelegated(user, answer("no\n")) or "")
        self.assertIn("no answer", job_group.unit_undelegated(user, answer("", 1)) or "")
        self.assertIsNone(job_group.unit_undelegated(Path("/sys/fs/cgroup/system.slice/x.service"), answer("yes")))
        self.assertEqual(["systemctl", "show", "x.service", "--property=Delegate", "--value"], asked[-1])
        self.assertIn("tmux-1.scope is not delegated", job_group.unit_undelegated(Path("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/tmux-1.scope"),
                                                                                  answer("no")) or "", "PX-R8 C0: a scope is asked like a service")


class UnqualifiedReportTests(R8World):
    def test_a_worker_without_a_job_cgroup_reports_its_bound_unqualified(self) -> None:
        groups = SimpleNamespace(mechanism="fallback", reason=f"the worker's cgroup is not writable; {job_group.SETUP_AGAIN}", root=self.root,
                                 folder=lambda _job: None, parents=lambda: [])
        (self.root / job_group.UNQUALIFIED_NAME).write_text("unqualified\n")
        _ledger, guard = self.guard_with(groups=groups)
        report = guard.report() or {}
        self.assertEqual({"qualified": False, "reason": "no_job_cgroup"}, {key: report["signal_bound"][key] for key in ("qualified", "reason")})
        self.assertIn("No per-job cgroup", report["words"])
        self.assertIn("run `forgecommand-worker setup` again on this machine", report["words"])
        self.assertIn("has no cgroup of its own for jobs, so a stop cannot be confirmed", report["words"])
        self.assertLess(len(report["words"]), 400, "the words are not cut")

    def test_no_job_cgroup_is_a_distinct_reason_in_the_union_enum(self) -> None:
        from jsonschema import Draft202012Validator
        from forgecommand.worker.guard_state import SIGNAL_BOUND_REASONS
        self.assertEqual((None, "cpu_below_minimum", "memory_below_minimum", "limits_unknown", "no_job_cgroup", "no_cgroup_namespace"), SIGNAL_BOUND_REASONS)
        schema = json.loads((Path(__file__).parent / "fixtures" / "px11" / "worker-protocol-v1.schema.2a4f3eed.json").read_text(encoding="utf-8"))
        pinned = schema["$defs"]["signalBound"]["properties"]["reason"]["enum"]
        self.assertEqual(["no_job_cgroup", "no_cgroup_namespace"], [value for value in SIGNAL_BOUND_REASONS if value not in pinned],
                         "the only values the pinned controller schema lacks (Lane D adds them; PX-R8 S1 added no_cgroup_namespace)")
        schema["$defs"]["signalBound"]["properties"]["reason"]["enum"] = list(SIGNAL_BOUND_REASONS)      # (the union the controller side takes)
        groups = SimpleNamespace(mechanism="fallback", reason="not delegated", root=self.root, folder=lambda _job: None, parents=lambda: [])
        (self.root / job_group.UNQUALIFIED_NAME).write_text("unqualified\n")
        _ledger, guard = self.guard_with(groups=groups)
        Draft202012Validator({"$ref": "#/$defs/spaceGuardReport", "$defs": with_r9_fields(schema["$defs"])}).validate(guard.report())      # (PX-R9: the additive fields Lane D adds)

    def test_a_fallback_guard_without_the_marker_is_judged_all_the_same(self) -> None:
        """PX-R9 B1-b: the mechanism decides, not the marker file (which a failed write may not have left)."""
        groups = SimpleNamespace(mechanism="fallback", reason="x", root=self.root, folder=lambda _job: None, parents=lambda: [])
        _ledger, guard = self.guard_with(groups=groups)
        self.assertFalse(guard.signal_bound()["qualified"])
        _ledger, guard = self.guard_with(groups=SimpleNamespace(mechanism="cgroup", reason=None, root=self.root, folder=lambda _job: None, parents=lambda: []))
        self.assertTrue(guard.signal_bound()["qualified"])


# ---- S3: the planned stop
class FakeJob:
    def __init__(self, job_id: str, *, records: bool) -> None:
        self.job_id, self.state, self.records = job_id, "RUNNING", records
        self.stop_requested, self.shutdown_why, self.kinds = threading.Event(), None, []
        self.thread = threading.Thread(target=self._life, daemon=True)
        self.thread.start()

    def request_stop(self, kind: str) -> None:
        self.kinds.append(kind)
        self.stop_requested.set()

    def _life(self) -> None:
        self.stop_requested.wait(10)
        if self.records:
            time.sleep(0.05)
            self.state = "RECOVERABLE"      # (the partial work is handed over and the stop notice sent; the folder is kept until the controller releases it)
            time.sleep(30)


class PlannedStopTests(unittest.TestCase):
    def runner(self, jobs: list[FakeJob]) -> Any:
        fake = SimpleNamespace(draining=threading.Event(), drained=threading.Event(), stopping=threading.Event(), active_jobs=lambda: list(jobs))
        fake.stop = fake.stopping.set
        return fake

    def test_every_running_job_is_stopped_as_an_interrupt_and_its_end_recorded_before_the_loops_end(self) -> None:
        jobs = [FakeJob("job-a", records=True), FakeJob("job-b", records=True)]
        fake = self.runner(jobs)
        late = WorkerRunner.planned_stop(fake, bound=5.0)
        self.assertEqual([], late)
        self.assertEqual([["interrupt"], ["interrupt"]], [job.kinds for job in jobs])
        self.assertTrue(all(job.shutdown_why for job in jobs), "the stop notice says the worker service was stopped")
        self.assertEqual(["RECOVERABLE", "RECOVERABLE"], [job.state for job in jobs])
        self.assertTrue(fake.draining.is_set() and fake.drained.is_set() and fake.stopping.is_set())

    def test_a_job_whose_end_is_not_recorded_in_time_is_named_and_the_stop_still_ends(self) -> None:
        jobs = [FakeJob("job-slow", records=False)]
        fake = self.runner(jobs)
        started = time.monotonic()
        self.assertEqual(["job-slow"], WorkerRunner.planned_stop(fake, bound=0.3))
        self.assertLess(time.monotonic() - started, 3.0, "bounded")
        self.assertTrue(fake.stopping.is_set())
        self.assertNotIn("RUNNING", RECORDED_END_STATES)


# ---- S8: the stop notice's answer
class StopNoticeAnswerTests(R8World):
    def test_only_a_first_accept_or_the_duplicate_answer_counts(self) -> None:
        self.assertEqual((True, ""), stop_notice_answer(Reply(200, {"schema_version": "1.0", "stopped": True})))
        self.assertEqual((True, ""), stop_notice_answer(Reply(200, {"schema_version": "1.0", "stopped": True, "duplicate": True})))
        self.assertFalse(stop_notice_answer(Reply(200, {}))[0])
        answered, why = stop_notice_answer(Reply(409, {"error": {"code": "stop_conflict", "message": "a different stop notice was already recorded for this job"}}))
        self.assertFalse(answered)
        self.assertIn("409 stop_conflict", why)
        self.assertFalse(stop_notice_answer(None)[0])

    def seed_stop(self) -> None:
        self.kept_folder("job-run")
        kept = {"job-run": {"stopped_at": self.now[0], "phase": "stopped", "roots": {}, "proof": "the space guard stopped the agent", "reported": False}}
        store = StateStore(self.path(), helper=False)
        store.read()
        store.write(dict(empty_body(), boot_id=space_guard_module.boot_id(), kept=kept))

    def hand_over_kept(self, guard: Any, reply: Any) -> list[dict[str, Any]]:
        self.assertIn("job-run", guard.stopped_ids())      # (reconciled, as resume_jobs leaves it before any job thread runs)
        sent: list[dict[str, Any]] = []
        stopping = threading.Event()
        stopping.set()

        def post(path: str, body: dict[str, Any]) -> Any:
            sent.append({"path": path, **body})
            return reply
        job = SimpleNamespace(job_id="job-run", space_stop="the space guard stopped the agent", grant={}, kind="STEP", stop_requested=threading.Event(),
                              release_requested=threading.Event(), recover_requested=threading.Event(), last_ok=0.0, notes=[],
                              runner=SimpleNamespace(space_guard=guard, client=lambda: SimpleNamespace(post_json=post), single_job=False, stopping=stopping),
                              **{"_release_space": lambda: None, "_stop_cause": lambda *_args: None, "_call": lambda _what, action: action()})
        job.note = lambda state, text="": job.notes.append(state)
        JobExecution._hand_over_kept(job, "failed", "the space guard stopped the agent", proven=True, insufficient_space=True)      # noqa: SLF001
        return sent

    def test_a_non_identical_409_keeps_the_notice_pending_and_surfaces_it(self) -> None:
        self.seed_stop()
        _ledger, guard = self.guard_with()
        conflict = Reply(409, {"error": {"code": "stop_conflict", "message": "a different stop notice was already recorded for this job"}})
        sent = self.hand_over_kept(guard, conflict)
        self.assertEqual(1, len(sent))
        self.assertIsNotNone(guard.unreported_proof("job-run"), "pending: not marked reported")
        self.assertIn("job-run", guard.notices_pending())
        words = (guard.report() or {})["words"]
        self.assertIn("stop notice of job job-run", words)
        self.assertIn("PENDING", words)
        self.assertIn("409", words)
        _ledger, restarted = self.guard_with()
        self.assertEqual("the space guard stopped the agent", restarted.unreported_proof("job-run"), "a restart sends it again")
        sent = self.hand_over_kept(restarted, Reply(200, {"schema_version": "1.0", "stopped": True, "duplicate": True}))
        self.assertEqual(1, len(sent))
        self.assertIsNone(restarted.unreported_proof("job-run"), "the duplicate answer marks it reported")
        self.assertEqual({}, restarted.notices_pending())
        self.assertNotIn("PENDING", (restarted.report() or {}).get("words", ""))
        _ledger, third = self.guard_with()
        self.assertIsNone(third.unreported_proof("job-run"), "durable")

    def test_a_first_accept_marks_it_reported(self) -> None:
        self.seed_stop()
        _ledger, guard = self.guard_with()
        self.hand_over_kept(guard, Reply(200, {"schema_version": "1.0", "stopped": True}))
        self.assertIsNone(guard.unreported_proof("job-run"))
