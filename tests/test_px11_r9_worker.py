"""PX-R9 B1 on the worker: the S1 pre-execution refusal (and the opted-in run), the S7 remediation texts, the S6 command dedupe key (contract: results/px11-r9-contract.md)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand.worker import job_group
from forgecommand.worker import main as worker_main
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution, ProcessIdentityRefused
from forgecommand.worker.job_group import NO_CGROUP_NAMESPACE, NO_JOB_CGROUP, REMEDIATION, JobGroups, remediation
from forgecommand.worker.optin import ProcessGroupOptIn
from forgecommand.worker.runner import HANDLED_KEPT, NEXT_PATH, WorkerRunner
from tests.test_px11_r8_worker import R8World

MACHINE = "example-machine"
KEY = "sha256:" + "5c" * 32
# PX-R9 S7: the contract's exact texts, held here byte for byte (the controller's tests hold the same strings).
SETUP_TEXT = "run `forgecommand-worker setup` again on this machine, which installs the worker's unit with delegation"
NAMESPACE_TEXT = ("`forgecommand-worker setup` cannot fix this: the sandbox on this machine does not allow a cgroup namespace for the worker. Run the worker where it does, or have an "
                  "administrator allow this worker to run on process-group identity from the Admin page (the worker then stays unqualified)")


def grant(job_id: str = "job-r9", **changes: Any) -> dict[str, Any]:
    body = {"job_id": job_id, "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": "runner-r9", "attempt_id": "attempt-1", "lease_id": "lease-1", "packet_sha256": "a" * 64,
            "base_sha": "b" * 40, "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 10}], "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "local-model"}
    body.update(changes)
    return body


def fallback(root: Path, bound_reason: str = NO_JOB_CGROUP) -> SimpleNamespace:
    root.mkdir(parents=True, exist_ok=True)
    return SimpleNamespace(mechanism="fallback", reason="the worker's unit is not delegated", bound_reason=bound_reason, root=root, folder=lambda _job: None, parents=lambda: [],
                           create=lambda _job: None, trampoline=lambda _folder, command: command)


class Reply:
    def __init__(self, status: int, body: dict[str, Any] | None = None) -> None:
        self.status, self.body = status, body or {}

    def json(self) -> dict[str, Any]:
        return self.body

    def error(self) -> tuple[str, str]:
        return "", ""


class Controller:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def post_json(self, path: str, body: dict[str, Any], **_: Any) -> Reply:
        self.posts.append((path, body))
        return Reply(200, {})


class GateWorld(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.marker = self.root / "agent-ran"
        agent = self.root / "fake-agent"
        agent.write_text(f"#!/bin/sh\ntouch {self.marker}\n")
        agent.chmod(0o755)
        self.config = WorkerConfig(root=self.root / "worker", controller="worker.example.test:9443", machine_id=MACHINE, agent_executable=str(agent))
        self.runner = WorkerRunner(self.config, stop_guard_enabled=True)
        self.mono = [500.0]
        self.runner.process_group_optin = ProcessGroupOptIn(self.config.root, machine_id=lambda: MACHINE, fingerprint=lambda: KEY, monotonic=lambda: self.mono[0])
        self.controller = Controller()
        self.runner.client = lambda: self.controller

    def use_groups(self, groups: Any) -> None:
        if getattr(groups, "mechanism", None) == "fallback" and isinstance(groups, SimpleNamespace):
            (groups.root / job_group.UNQUALIFIED_NAME).write_text(f"unqualified: {groups.reason}\nbound_reason: {groups.bound_reason}\n")      # (as JobGroups writes it on a fallback)
        self.runner.job_groups = groups
        self.runner.space_guard.groups = groups

    def grant_optin(self, revision: int = 3, state: str = "granted") -> None:
        self.runner.process_group_optin.observe({"process_group_optin": {"version": 1, "machine_id": MACHINE, "key_fingerprint": KEY, "revision": revision, "state": state,
                                                                         "issued_at": 1_795_610_000, "by": "operator@admin"}})

    def execution(self, **changes: Any) -> JobExecution:
        job = JobExecution(self.runner, grant(**changes))
        with self.runner.ledger.transaction() as connection:
            connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,attempt_id,runner_id,base_sha,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (job.job_id, "STEP", "FETCHING", json.dumps(job.grant), "attempt-1", job.runner_id, "b" * 40, "now", "now"))
        return job

    def column(self, job_id: str = "job-r9") -> Any:
        return self.runner.ledger.query("SELECT process_group_optin_revision FROM jobs WHERE job_id=?", (job_id,))[0][0]

    def run_life(self, job: JobExecution) -> dict[str, Any]:
        """The job's whole life on this machine with the fetch already done: returns the stop notice the controller was sent."""
        with mock.patch.object(job, "_fetch", lambda: None):
            job.guarded()
        notices = [body for path, body in self.controller.posts if path.endswith("/stopped")]
        self.assertEqual(1, len(notices), self.controller.posts)
        return notices[0]


class RefusalTests(GateWorld):
    def test_no_job_cgroup_without_an_opt_in_is_refused_before_the_agent_starts(self) -> None:
        self.use_groups(fallback(self.root))
        job = self.execution()
        with self.assertRaises(ProcessIdentityRefused) as caught:
            job.prepare_and_start()
        self.assertEqual(SETUP_TEXT, str(caught.exception))
        self.assertFalse(self.marker.exists(), "the agent process never ran")
        self.assertIsNone(job.process)
        self.assertIsNone(self.column())

    def test_the_refusal_is_an_uncharged_release_whose_words_are_the_remediation(self) -> None:
        self.use_groups(fallback(self.root, NO_CGROUP_NAMESPACE))
        self.runner.process_group_optin.observe({"process_group_optin": None})      # (a controller that speaks the contract: it takes ``cause``)
        notice = self.run_life(self.execution())
        self.assertEqual({"proof": NAMESPACE_TEXT, "kind": "failed", "cause": "prerequisite"}, notice)
        self.assertFalse(self.marker.exists())

    def test_an_older_controller_is_told_a_plain_failure(self) -> None:
        self.use_groups(fallback(self.root))
        notice = self.run_life(self.execution())
        self.assertEqual({"proof": SETUP_TEXT, "kind": "failed"}, notice, "an older controller's schema takes no cause")

    def test_each_fail_closed_opt_in_refuses_the_step(self) -> None:
        cases = {
            "expired": lambda: (self.grant_optin(), self.mono.__setitem__(0, self.mono[0] + 900)),
            "revoked": lambda: (self.grant_optin(3), self.grant_optin(4, "revoked")),
            "another machine": lambda: self.runner.process_group_optin.observe({"process_group_optin": {"version": 1, "machine_id": "other", "key_fingerprint": KEY, "revision": 3,
                                                                                                        "state": "granted", "issued_at": 1_795_610_000, "by": "a"}}),
            "null": lambda: self.runner.process_group_optin.observe({"process_group_optin": None}),
        }
        for name, arrange in cases.items():
            with self.subTest(name):
                self.setUp()
                self.use_groups(fallback(self.root))
                arrange()
                with self.assertRaises(ProcessIdentityRefused):
                    self.execution().prepare_and_start()
                self.assertFalse(self.marker.exists())


class OptedInTests(GateWorld):
    def test_a_current_opt_in_lets_the_step_past_the_gate_records_the_revision_and_stays_unqualified(self) -> None:
        self.use_groups(fallback(self.root))
        self.grant_optin(3)
        job = self.execution()
        with self.assertRaises(Exception) as caught:      # (no packet on disk: the step fails after the gate, at the packet)
            job.prepare_and_start()
        self.assertNotIsInstance(caught.exception, ProcessIdentityRefused)
        self.assertEqual(3, self.column())
        report = self.runner.space_guard.report() or {}
        self.assertIs(False, report["signal_bound"]["qualified"])
        self.assertEqual({"state": "active", "revision": 3, "qualified": False}, report["process_group_optin"])

    def test_a_per_job_cgroup_worker_is_not_judged_and_reports_no_opt_in(self) -> None:
        self.use_groups(SimpleNamespace(mechanism="cgroup", bound_reason=NO_JOB_CGROUP, root=self.root, folder=lambda _job: None, parents=lambda: []))
        job = self.execution()
        with self.assertRaises(Exception) as caught:
            job.prepare_and_start()
        self.assertNotIsInstance(caught.exception, ProcessIdentityRefused)
        self.assertNotIn("process_group_optin", self.runner.space_guard.report() or {})


class JointStyleTests(GateWorld):
    """The refusal on a real fallback: an undelegated unit (the real service manager's answer) and a sandbox without a cgroup namespace."""

    def test_an_undelegated_unit_refuses_with_the_setup_text_and_reports_it(self) -> None:
        with mock.patch.object(job_group, "manager_answer", lambda _argv: (0, "no\n")):
            groups = JobGroups(self.root / "probe-root")
        if groups.parent is None or not (groups.parent / "cgroup.procs").exists() or "not delegated" not in (groups.reason or ""):
            self.skipTest(f"no delegation question for this test process ({groups.reason})")
        self.assertEqual(NO_JOB_CGROUP, groups.bound_reason)
        self.use_groups(groups)
        with self.assertRaises(ProcessIdentityRefused) as caught:
            self.execution().prepare_and_start()
        self.assertEqual(SETUP_TEXT, str(caught.exception))
        self.assertFalse(self.marker.exists())
        report = self.runner.space_guard.report() or {}
        self.assertEqual({"state": "none", "revision": None, "qualified": False}, report["process_group_optin"])
        self.assertEqual(SETUP_TEXT, report["signal_bound"]["remediation"])
        self.assertEqual(NO_JOB_CGROUP, job_group.marked_reason(groups.root))

    def test_a_sandbox_without_a_cgroup_namespace_refuses_with_its_own_text(self) -> None:
        with mock.patch.object(job_group, "namespace_problem", lambda _group: "the agent's sandbox cannot take a cgroup namespace on this machine (bwrap: denied)"):
            groups = JobGroups(self.root / "probe-root")
        if groups.bound_reason != NO_CGROUP_NAMESPACE:
            self.skipTest(f"no per-job cgroup for this test process ({groups.reason})")
        self.use_groups(groups)
        with self.assertRaises(ProcessIdentityRefused) as caught:
            self.execution().prepare_and_start()
        self.assertEqual(NAMESPACE_TEXT, str(caught.exception))
        self.assertFalse(self.marker.exists())
        self.assertEqual(NAMESPACE_TEXT, (self.runner.space_guard.report() or {})["signal_bound"]["remediation"])


class GateScopeTests(GateWorld):
    def test_a_step_on_a_multi_job_fallback_worker_with_the_space_ledger_is_refused(self) -> None:
        self.use_groups(fallback(self.root))
        job = self.execution()
        self.assertEqual("STEP", job.kind)
        self.assertIsNotNone(job._space_ledger())      # noqa: SLF001 - the gate's precondition: the space ledger is present
        with self.assertRaises(ProcessIdentityRefused):
            job.prepare_and_start()

    def test_a_single_job_pod_and_a_machine_test_are_not_judged(self) -> None:
        self.use_groups(fallback(self.root))
        self.runner.single_job = True
        job = self.execution()
        self.assertIsNone(job._space_ledger())      # noqa: SLF001
        job._process_identity_gate()      # noqa: SLF001 - returns: the pod's own cgroup is the one job's identity
        self.runner.single_job = False
        job = self.execution(job_id="job-test")
        job.kind = "TEST"
        job._process_identity_gate()      # noqa: SLF001 - a machine test runs no untrusted step

    def test_the_refusal_is_logged_as_a_warning_without_a_traceback(self) -> None:
        self.use_groups(fallback(self.root))
        with self.assertLogs("forgecommand.worker", level="WARNING") as logs:
            self.run_life(self.execution())
        refused = [record for record in logs.records if "refused before its agent started" in record.getMessage()]
        self.assertEqual(1, len(refused))
        self.assertEqual(("WARNING", None), (refused[0].levelname, refused[0].exc_info))


class MarkerFailureTests(GateWorld):
    def test_signal_bound_is_unqualified_when_the_marker_could_not_be_written(self) -> None:
        with mock.patch.object(job_group, "manager_answer", lambda _argv: (0, "no\n")), mock.patch("builtins.open", side_effect=self._failing_open()):
            groups = JobGroups(self.root / "probe-root")
        if groups.parent is None or not (groups.parent / "cgroup.procs").exists() or "not delegated" not in (groups.reason or ""):
            self.skipTest(f"no delegation question for this test process ({groups.reason})")
        self.assertIsNotNone(groups.marker_error)
        self.assertFalse(job_group.unqualified(groups.root))
        self.use_groups(groups)
        report = self.runner.space_guard.report() or {}
        self.assertEqual((False, NO_JOB_CGROUP, SETUP_TEXT), (report["signal_bound"]["qualified"], report["signal_bound"]["reason"], report["signal_bound"]["remediation"]))
        self.assertIn("marker could not be written", report["words"])
        self.assertEqual("none", report["process_group_optin"]["state"])

    def test_a_fallback_without_any_marker_is_unqualified_in_the_report(self) -> None:
        groups = fallback(self.root)
        self.runner.job_groups = groups
        self.runner.space_guard.groups = groups      # (no marker file written at all)
        bound = (self.runner.space_guard.report() or {})["signal_bound"]
        self.assertEqual((False, NO_JOB_CGROUP), (bound["qualified"], bound["reason"]))

    @staticmethod
    def _failing_open() -> Any:
        real = open

        def opener(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path).endswith(job_group.UNQUALIFIED_NAME):
                raise PermissionError("read-only")
            return real(path, *args, **kwargs)
        return opener


class AnswerTests(GateWorld):
    def test_a_poll_answer_carries_the_opt_in_to_the_worker(self) -> None:
        member = {"version": 1, "machine_id": MACHINE, "key_fingerprint": KEY, "revision": 6, "state": "granted", "issued_at": 1_795_610_000, "by": "operator@admin"}

        def post(path: str, _body: dict[str, Any], **_: Any) -> Reply:
            self.assertEqual(NEXT_PATH, path)
            self.runner.stopping.set()      # (one pass of the poll loop)
            return Reply(200, {"process_group_optin": member, "commands": []})
        self.controller.post_json = post
        self.runner._poll_loop()      # noqa: SLF001 - the poll call itself
        self.assertEqual(6, self.runner.process_group_optin.decide())


    def test_a_report_answer_carries_the_opt_in_to_the_worker(self) -> None:
        member = {"version": 1, "machine_id": MACHINE, "key_fingerprint": KEY, "revision": 4, "state": "granted", "issued_at": 1_795_610_000, "by": "operator@admin"}
        self.controller.post_json = lambda _path, _body, **_: Reply(200, {"process_group_optin": member})
        with mock.patch("forgecommand.worker.runner.run_self_test", lambda *_a, **_k: {}), mock.patch("forgecommand.worker.runner.build_report", lambda *_a, **_k: {}):
            self.runner.report_once()
            self.assertEqual(4, self.runner.process_group_optin.decide())
            self.controller.post_json = lambda _path, _body, **_: Reply(200, {"process_group_optin": dict(member, revision=5, state="revoked")})
            self.runner.report_once()
        self.assertIsNone(self.runner.process_group_optin.decide(), "the revoke in a report answer ends it at once")


class RemediationTests(R8World):
    def test_one_exact_text_per_fallback_reason(self) -> None:
        self.assertEqual({NO_JOB_CGROUP: SETUP_TEXT, NO_CGROUP_NAMESPACE: NAMESPACE_TEXT}, REMEDIATION)
        self.assertEqual(SETUP_TEXT.encode(), job_group.SETUP_AGAIN.encode())
        for value in REMEDIATION.values():
            self.assertLessEqual(len(value), 300)
        for other in (None, "cpu_below_minimum", "memory_below_minimum", "limits_unknown", 5):
            self.assertIsNone(remediation(other))

    def test_the_report_carries_the_remediation_and_null_for_other_reasons(self) -> None:
        (self.root / job_group.UNQUALIFIED_NAME).write_text("unqualified\n")
        _ledger, guard = self.guard_with(groups=fallback(self.root, NO_CGROUP_NAMESPACE))
        bound = (guard.report() or {})["signal_bound"]
        self.assertEqual((False, NO_CGROUP_NAMESPACE, NAMESPACE_TEXT), (bound["qualified"], bound["reason"], bound["remediation"]))
        _ledger, guard = self.guard_with(limits=lambda: {"qualified": False, "reason": "cpu_below_minimum", "cpus": 1.0, "memory_bytes": 1 << 33})
        bound = (guard.report() or {})["signal_bound"]
        self.assertEqual(("cpu_below_minimum", None), (bound["reason"], bound["remediation"]))
        _ledger, guard = self.guard_with()
        self.assertIsNone(guard.signal_bound()["remediation"])

    def test_the_cli_prints_the_text_word_for_word(self) -> None:
        for reason, text in ((NO_JOB_CGROUP, SETUP_TEXT), (NO_CGROUP_NAMESPACE, NAMESPACE_TEXT)):
            root = Path(tempfile.mkdtemp(prefix="fc-r9-cli-"))
            self.addCleanup(shutil.rmtree, root, True)
            (root / job_group.UNQUALIFIED_NAME).write_text(f"unqualified: x\nbound_reason: {reason}\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(0, worker_main.main(["--root", str(root), "status"]))
            self.assertIn(f"\n{text}\n", out.getvalue())
            self.assertIn(text.encode(), out.getvalue().encode())


class CommandKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.runner = WorkerRunner(WorkerConfig(root=Path(temp.name), controller="worker.example.test:9443", machine_id=MACHINE), stop_guard_enabled=True)
        self.ran: list[tuple[str, int]] = []
        self.done = threading.Event()

    def record(self, command: dict[str, Any]) -> None:
        self.ran.append((command["command"], command["command_id"]))

    def test_restart_service_n_and_release_retained_folder_n_are_two_commands(self) -> None:
        with mock.patch.object(self.runner, "_run_command", self.record), mock.patch("threading.Thread", lambda target, args, **_: SimpleNamespace(start=lambda: target(*args))):
            commands = [{"command_id": 5, "command": "restart-service", "service": "a"}, {"command_id": 5, "command": "release-retained-folder", "job_id": "j"}]
            self.runner.handle_commands(commands)
            self.runner.handle_commands(commands)      # (the controller repeats them until it has the results: each runs once)
            self.runner.handle_commands([{"command_id": 6, "command": None}, {"command_id": 7, "command": 7}, {"command_id": 8}])
        self.assertEqual([("restart-service", 5), ("release-retained-folder", 5)], self.ran)

    def test_the_handled_keys_keep_the_latest_256(self) -> None:
        with mock.patch.object(self.runner, "_run_command", self.record), mock.patch("threading.Thread", lambda target, args, **_: SimpleNamespace(start=lambda: target(*args))):
            self.runner.handle_commands([{"command_id": number, "command": "restart-service"} for number in range(HANDLED_KEPT + 10)])
            self.runner.handle_commands([{"command_id": HANDLED_KEPT + 9, "command": "restart-service"}, {"command_id": 0, "command": "restart-service"}])
        self.assertEqual(HANDLED_KEPT, len(self.runner._handled_commands))      # noqa: SLF001 - the bound itself
        self.assertEqual(("restart-service", 0), self.ran[-1], "the oldest key was dropped, the latest kept")
        self.assertEqual(HANDLED_KEPT + 11, len(self.ran))

    def test_results_of_the_two_are_kept_apart(self) -> None:
        self.runner.services = None
        with mock.patch.object(self.runner, "report_once", lambda: None):
            self.runner._run_command({"command_id": 5, "command": "restart-service"})      # noqa: SLF001 - the result store under its key
            self.runner._run_command({"command_id": 5, "command": "release-retained-folder", "job_id": "j"})      # noqa: SLF001
        self.assertEqual({("restart-service", 5), ("release-retained-folder", 5)}, set(self.runner._command_results))      # noqa: SLF001
        results = list(self.runner._command_results.items())      # noqa: SLF001
        self.assertEqual([("restart-service", 5), ("release-retained-folder", 5)], [(item["command"], item["command_id"]) for _key, item in results])
        self.assertEqual([key for key, _item in results], [(item["command"], item["command_id"]) for _key, item in results])


if __name__ == "__main__":
    unittest.main()
