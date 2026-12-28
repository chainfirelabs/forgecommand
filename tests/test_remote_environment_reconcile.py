"""RC-E2: a remote environment attempt is reconciled from the transferred result, and a lost machine stops the part for a person.

The fixture sends a real environment step to a fake machine (machine-b).  The tests check that the result the transfer stores is the one judged and no local
file is read, that a transfer that fails leaves the part waiting at RESULT_PENDING, that a machine which goes silent or stops the work itself ends the part in
a stop for a person with words that name the machine and the part (never a restart), that a repair can go to another machine with new staging and the same
binding rules, and that a step on this machine keeps its local path.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from forgecommand import environment_saga, remote_packet
from forgecommand.directory_grants import DirectoryGrantUnavailable
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.machines import MachineManifest, MachineRegistry
from forgecommand.remote_packet import ENV_PACKET, ENVIRONMENT_DROP, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_SEND
from forgecommand.states import TaskState
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.fake_machine_adapter import FakeRemoteMachineAdapter, FakeRemoteRepository, manifest_object

MACHINE = "machine-b"
OTHER = "machine-c"


def capability_of(machine: str) -> str:
    return f"omp-acp:endpoint-one@{machine}"


class StagingAdapter(FakeRemoteMachineAdapter):
    """The fake adapter, plus the staging step a shipping adapter has."""

    def __init__(self) -> None:
        super().__init__()
        self.staged: list[dict[str, Any]] = []
        self.staged_for: list[tuple[str, str]] = []

    def prepare_inputs(self, machine_id: str, *, packet: dict[str, Any], capability: Any) -> None:
        self.staged.append(json.loads(json.dumps(packet)))
        self.staged_for.append((machine_id, str(capability["capability_id"])))

    def receives_documents(self, machine_id: str) -> bool:
        return machine_id in (MACHINE, OTHER)


class RemoteEnvironmentReconcileTests(EnvironmentAdvanceFixture):
    def setUp(self) -> None:
        super().setUp()
        self.started = Mock(side_effect=AssertionError("a remote environment step never starts a local runner"))
        self.controller._start_acp_runtime = self.started

    def _enrol(self, machine: str) -> None:
        now = datetime.now(UTC)
        registry = MachineRegistry(self.controller.db)
        registry.import_manifest(MachineManifest.from_object(manifest_object(machine, display_name=machine)), actor="operator", reason="onboard")
        for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
            registry.record_observation(machine, category, "READY", observed_at=now - timedelta(minutes=1), stale_after=now + timedelta(minutes=30), actor="controller")
        self.controller.register_machine_capability(machine_id=machine, capability_id=capability_of(machine), endpoint_id="endpoint-one", runtime_adapter="omp-acp",
                                                    max_risk="HIGH", context_capacity=262144, slot_count=1)

    def _launched(self) -> tuple[str, StagingAdapter, Any]:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.adapter = StagingAdapter()
        self.controller.machine_adapter = self.adapter
        self._enrol(MACHINE)
        with self.controller.db.transaction() as connection:      # this machine's own capability is stale, so only the remote one can be chosen
            connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00' WHERE capability_id='omp-acp:endpoint-one'")
        self.controller.environment_advance(execution_id)
        self.assertEqual([MACHINE], [machine for machine, _ in self.adapter.launches])
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        return execution_id, self.adapter, attempt

    def _node(self, execution_id: str) -> Any:
        return self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND task_id IS NOT NULL", (execution_id,))[0]

    def _task_state(self, task_id: str) -> str:
        return str(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def _finished_on_machine(self, attempt: Any, *, status: str = "NO_CHANGE", fault: str | None = None) -> None:
        """The machine's runner exits with a result; one pass of the lease sweep moves the step to RESULT_PENDING."""
        runner_id = f"runner-{attempt['attempt_id']}"
        clone = FakeRemoteRepository(self.repo, Path(self.temp.name) / "remote-clone")
        template = json.loads(attempt["task_packet_json"])["result_template"]
        result = clone.result(None, template=template, changed=[], status=status, runner_id=runner_id, dispatch_id=str(attempt["dispatch_id"]))
        if fault is not None:
            result.fault, result.fault_artifact = fault, "packet"
        self.adapter.results[(MACHINE, runner_id)] = result
        self.adapter.runners[(MACHINE, runner_id)].state = "EXITED"
        outcome = self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(outcome["result_pending"]), outcome)
        self.assertEqual(TaskState.RESULT_PENDING, self._task_state(str(attempt["task_id"])))

    def _human_stops(self, execution_id: str) -> list[Any]:
        return self.controller.db.query("SELECT * FROM environment_execution_events WHERE execution_id=? AND event_type='HUMAN_APPROVAL_REQUIRED'", (execution_id,))

    # 1. the transferred result is the one judged
    def test_the_transferred_result_is_reconciled_with_no_local_result_file(self) -> None:
        execution_id, _adapter, attempt = self._launched()
        self._finished_on_machine(attempt)
        self.controller.transfer_result(str(attempt["attempt_id"]), actor="operator", reason="fetch the result")
        stored = self.controller.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],))[0]["result_packet_json"]
        self.assertTrue(stored, "the transfer stored the result packet")
        self.assertFalse(Path(attempt["result_path"]).exists(), "no local result file")
        with patch.object(self.controller, "ingest_result", side_effect=AssertionError("no local result file is read")), \
             patch.object(self.controller, "verify_attempt", return_value={"outcome": "CHECKING"}) as verify:
            response = self.controller._reconcile_environment_attempt(execution_id, self._node(execution_id), actor="controller", reason="reconcile")
        self.assertTrue(response["result_reconciled"])
        self.assertEqual("NO_CHANGE", response["result_status"])
        self.assertEqual("CHECKING", response["pending_gate"])
        verify.assert_called_once()

    def test_a_failed_transfer_leaves_the_part_waiting_at_result_pending(self) -> None:
        execution_id, adapter, attempt = self._launched()
        self._finished_on_machine(attempt, fault="drop")
        try:
            self.controller.transfer_result(str(attempt["attempt_id"]), actor="operator", reason="fetch the result")
        except Exception:  # noqa: BLE001 - a transfer that fails may refuse or report; either way nothing moves
            pass
        self.assertIsNone(self.controller.db.query("SELECT result_packet_json FROM attempts")[0]["result_packet_json"])
        with patch.object(self.controller, "ingest_result", side_effect=AssertionError("no local result file is read")):
            response = self.controller._reconcile_environment_attempt(execution_id, self._node(execution_id), actor="controller", reason="reconcile")
            self.controller.environment_advance(execution_id)
        self.assertFalse(response["result_reconciled"])
        self.assertEqual(TaskState.RESULT_PENDING, self._task_state(str(attempt["task_id"])))
        self.assertEqual([], self._human_stops(execution_id))
        self.assertEqual(1, len(adapter.launches))

    # 2 and 3. a lost machine stops the part for a person, never a restart
    def _assert_stopped_for_a_person(self, execution_id: str, attempt: Any, words: str) -> None:
        task_id, attempt_id = str(attempt["task_id"]), str(attempt["attempt_id"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self._task_state(task_id))
        stops = self._human_stops(execution_id)
        self.assertEqual([attempt_id], [row["attempt_id"] for row in stops])
        self.assertEqual(words, stops[0]["reason"])
        db = self.controller.db
        self.assertEqual(["RELEASED"], [row["state"] for row in db.query("SELECT state FROM capability_claims WHERE attempt_id=?", (attempt_id,))])
        self.assertEqual(["EXPIRED"], [row["state"] for row in db.query("SELECT state FROM leases WHERE attempt_id=?", (attempt_id,))])
        silent = db.query("SELECT details_json FROM audit_events WHERE event_type='MACHINE_SILENT' AND attempt_id=?", (attempt_id,))
        self.assertEqual(1, len(silent))
        details = json.loads(silent[0]["details_json"])
        self.assertEqual(("stop for a person", "released"), (details["policy"], details["claim"]))
        self.assertEqual("asked for when the machine returns; never applied", details["partial_work"])
        # nothing restarts it, now or on the next passes
        self.adapter.reconnect(MACHINE)
        self.controller.environment_advance(execution_id)
        self.controller.reconcile_remote_machines()
        self.controller.environment_advance(execution_id)
        self.assertEqual(1, len(self.adapter.launches))
        self.assertEqual(1, len(self.adapter.staged))
        self.assertEqual(1, len(db.query("SELECT attempt_id FROM attempts")))
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self._task_state(task_id))
        self.assertEqual([], db.query("SELECT 1 FROM environment_execution_events WHERE execution_id=? AND event_type IN ('REPAIR_GRANTED','ATTEMPT_BOUND') AND attempt_id<>?",
                                      (execution_id, attempt_id)))

    def test_a_machine_that_stops_answering_stops_the_part_for_a_person(self) -> None:
        execution_id, adapter, attempt = self._launched()
        node = self._node(execution_id)
        adapter.disconnect(MACHINE)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00' WHERE attempt_id=?", (attempt["attempt_id"],))
        first = self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(first["suspended"]), first)
        with patch("forgecommand.remote_dispatch.SILENT_MACHINE_SECONDS", -60):
            second = self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(second["silent"]), second)
        words = (f"The machine {MACHINE} stopped answering while it ran part {node['node_id']}. ForgeCommand has not restarted it. "
                 "Check the machine, then choose what to do.")
        self.assertEqual(words, environment_saga.machine_lost_words(MACHINE, str(node["node_id"]), fenced=False))
        self._assert_stopped_for_a_person(execution_id, attempt, words)

    def test_a_machine_that_stopped_the_work_itself_stops_the_part_for_a_person(self) -> None:
        execution_id, adapter, attempt = self._launched()
        node = self._node(execution_id)
        adapter.runners[(MACHINE, f"runner-{attempt['attempt_id']}")].state = "ABSENT"
        with patch.object(self.controller, "_job_stop_kind", return_value="fenced"):
            outcome = self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(outcome["silent"]), outcome)
        words = (f"The machine {MACHINE} stopped part {node['node_id']} by itself after it lost contact. ForgeCommand has not restarted it. "
                 "Check the machine, then choose what to do.")
        self.assertEqual(words, environment_saga.machine_lost_words(MACHINE, str(node["node_id"]), fenced=True))
        self._assert_stopped_for_a_person(execution_id, attempt, words)

    # 4. a repair may go to another machine; a local step keeps its path
    def test_a_repair_on_another_machine_gets_new_staging_and_the_same_binding_rules(self) -> None:
        execution_id, adapter, first = self._launched()
        node = self._node(execution_id)
        with self.controller.db.transaction() as connection:      # the first attempt's checks failed; its machine work is over
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (first["attempt_id"],))
            connection.execute("UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=?", (datetime.now(UTC).isoformat(timespec="seconds"), first["attempt_id"]))
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.REWORK, first["task_id"]))
        granted = self.controller._handle_environment_failure(execution_id, node, str(first["attempt_id"]), actor="controller", reason="checks failed",
                                                              failure_class="FAILED_DETERMINISTIC_CHECK", feedback={"kind": "verification_rework", "attempt_id": first["attempt_id"]})
        self.assertEqual("GRANTED", granted["repair"])
        now = datetime.now(UTC)
        MachineRegistry(self.controller.db).record_observation(MACHINE, "REACHABILITY", "NOT_READY", observed_at=now, stale_after=now + timedelta(minutes=30), actor="controller")
        self._enrol(OTHER)
        self.controller.environment_advance(execution_id)
        self.started.assert_not_called()
        self.assertEqual([(MACHINE, capability_of(MACHINE)), (OTHER, capability_of(OTHER))], adapter.staged_for)
        self.assertEqual([MACHINE, OTHER], [machine for machine, _ in adapter.launches])
        second = self.controller.db.query("SELECT * FROM attempts WHERE attempt_id<>?", (first["attempt_id"],))[0]
        sent = adapter.staged[1]
        self.assertEqual(second["attempt_id"], sent["attempt_id"])
        self.assertEqual(first["attempt_id"], sent["environment_repair_feedback"]["prior_attempt_id"])
        # the same rules: an allowlisted packet, stored as staged, bound by its digest, with the remote rows on the new machine
        allowed = set(ENVIRONMENT_SEND[ENV_PACKET]) | set(ENVIRONMENT_MANAGED_ONLY[ENV_PACKET]) | set(ENVIRONMENT_REWRITE[ENV_PACKET])
        self.assertLessEqual(set(sent), allowed | {"environment_description_note"})
        self.assertFalse(set(sent) & set(ENVIRONMENT_DROP[ENV_PACKET]))
        self.assertEqual(sent, json.loads(second["task_packet_json"]))
        bindings = self.controller.db.query("SELECT attempt_id,task_packet_digest FROM environment_attempt_bindings ORDER BY attempt_id")
        self.assertEqual({first["attempt_id"], second["attempt_id"]}, {row["attempt_id"] for row in bindings})
        digest = {row["attempt_id"]: row["task_packet_digest"] for row in bindings}[second["attempt_id"]]
        self.assertEqual(hashlib.sha256(canonical_json_bytes(sent)).hexdigest(), digest)
        worktree = self.controller.db.query("SELECT worktree_path,state FROM worktrees WHERE attempt_id=?", (second["attempt_id"],))[0]
        self.assertEqual((f"remote://{OTHER}/{second['attempt_id']}", "REMOTE"), (worktree["worktree_path"], worktree["state"]))
        for table in ("workers", "leases", "runtime_runs", "capability_claims"):
            rows = self.controller.db.query(f"SELECT machine_id FROM {table} WHERE {'worker_id' if table == 'workers' else 'attempt_id'}=?",
                                            (f"worker-{second['attempt_id']}" if table == "workers" else second["attempt_id"],))
            self.assertEqual([OTHER], [row["machine_id"] for row in rows], table)

    # 5. the claim refuses a machine that changed after it was chosen
    def _advance_with_change_after_selection(self, change: str) -> tuple[str, Any]:
        """Choose the remote machine, change it inside the claim transaction, and return what the claim does: the exception it raises, or the advance report."""
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.adapter = StagingAdapter()
        self.controller.machine_adapter = self.adapter
        self._enrol(MACHINE)
        with self.controller.db.transaction() as connection:      # this machine's own capability is stale, so only the remote one can be chosen
            connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00' WHERE capability_id='omp-acp:endpoint-one'")
        original = self.controller._evaluate_environment_on_connection

        def evaluate_then_change(connection: Any, **kwargs: Any) -> Any:
            decision = original(connection, **kwargs)
            self.assertEqual("AVAILABLE", decision["availability"], "the machine was chosen before the change")
            if change == "not_ready":
                connection.execute(
                    "INSERT INTO machine_readiness_observations(observation_id,machine_id,manifest_digest,category,outcome,observed_at,stale_after,evidence_json,payload_sha256,recorded_at,recorded_by) "
                    "SELECT 'late-' || observation_id,machine_id,manifest_digest,category,'NOT_READY',?,stale_after,evidence_json,'" + "a" * 64 + "',?,recorded_by "
                    "FROM machine_readiness_observations WHERE machine_id=? AND category='REACHABILITY' ORDER BY sequence_id DESC LIMIT 1",
                    (datetime.now(UTC).isoformat(timespec="seconds"), datetime.now(UTC).isoformat(timespec="seconds"), MACHINE))
            else:
                connection.execute("UPDATE worker_capabilities SET slot_count=0 WHERE capability_id=?", (capability_of(MACHINE),))
            return decision

        with patch.object(self.controller, "_evaluate_environment_on_connection", side_effect=evaluate_then_change):
            try:
                return execution_id, self.controller.environment_advance(execution_id)
            except Exception as exc:  # noqa: BLE001 - the test reads the refusal
                return execution_id, exc

    def _assert_nothing_handed_to_the_machine(self, execution_id: str) -> None:
        self._zero_ownership()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM attempts"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM leases"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM runtime_runs"))
        self.assertEqual([], self.adapter.staged, "nothing was staged on any machine")
        self.assertEqual([], self.adapter.launches, "nothing was launched on any machine")
        self.started.assert_not_called()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM environment_execution_events WHERE execution_id=? AND event_type IN ('NODE_RELEASED','ATTEMPT_BOUND')", (execution_id,)))

    def test_a_machine_that_goes_not_ready_after_it_was_chosen_is_refused_at_claim(self) -> None:
        execution_id, refusal = self._advance_with_change_after_selection("not_ready")
        self.assertRegex(str(refusal), "not eligible at claim time")
        self.assertIn(MACHINE, str(refusal))
        self._assert_nothing_handed_to_the_machine(execution_id)
        # The claim refusal rolls the whole step back; the part stays queued and is chosen again on a later pass.
        self.assertEqual(TaskState.QUEUED, self._task_state(str(self._node(execution_id)["task_id"])))

    def test_a_full_slot_at_claim_time_refuses_the_machine_with_the_capacity_words(self) -> None:
        execution_id, report = self._advance_with_change_after_selection("full_slot")
        # The advance loop turns the capacity refusal into a blocked report for the part instead of raising it.
        self.assertFalse(isinstance(report, Exception), report)
        self.assertEqual([["CAPABILITY_CAPACITY_EXHAUSTED"]], [item["blocked"] for item in report if "blocked" in item])
        self._assert_nothing_handed_to_the_machine(execution_id)
        self.assertEqual(TaskState.QUEUED, self._task_state(str(self._node(execution_id)["task_id"])))

    # 6. the two ways the hand over to the machine can fail
    def _ready_for_a_remote_step(self) -> str:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.adapter = StagingAdapter()
        self.controller.machine_adapter = self.adapter
        self._enrol(MACHINE)
        with self.controller.db.transaction() as connection:      # this machine's own capability is stale, so only the remote one can be chosen
            connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00' WHERE capability_id='omp-acp:endpoint-one'")
        return execution_id

    def test_a_launch_with_an_unknown_outcome_holds_the_lease_and_is_never_started_again(self) -> None:
        execution_id = self._ready_for_a_remote_step()
        launch = Mock(side_effect=OSError("the connection dropped"))
        self.adapter.launch = launch      # type: ignore[method-assign]
        with self.assertRaisesRegex(Exception, "could not be confirmed.*will not be started again"):
            self.controller.environment_advance(execution_id)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        self.assertEqual(1, launch.call_count)
        self.assertEqual(["SUSPENDED"], [row["state"] for row in self.controller.db.query("SELECT state FROM leases")])
        self.assertEqual(["ACTIVE"], [row["state"] for row in self.controller.db.query("SELECT state FROM capability_claims WHERE attempt_id=?", (attempt["attempt_id"],))])
        self.assertEqual(TaskState.RECONCILE_PENDING, self._task_state(str(attempt["task_id"])))
        self.started.assert_not_called()
        try:
            self.controller.environment_advance(execution_id)
        except Exception:  # noqa: BLE001 - the second pass may report or refuse; only what it started matters
            pass
        self.assertEqual(1, launch.call_count, "the second pass did not launch again")
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM attempts")))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM leases")))
        self.assertEqual([], self.adapter.launches)
        self.started.assert_not_called()

    def test_a_staging_refusal_ends_the_attempt_before_anything_starts_and_frees_the_machine(self) -> None:
        execution_id = self._ready_for_a_remote_step()
        launch = Mock(side_effect=AssertionError("nothing is launched when staging is refused"))
        self.adapter.launch = launch      # type: ignore[method-assign]
        self.adapter.prepare_inputs = Mock(side_effect=OSError("the machine refused the inputs"))      # type: ignore[method-assign]
        with self.assertRaisesRegex(OSError, "refused the inputs"):
            self.controller.environment_advance(execution_id)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        launch.assert_not_called()
        self.started.assert_not_called()
        self.assertEqual("DISPATCH_FAILED", attempt["status"])
        self.assertEqual(["RELEASED"], [row["state"] for row in self.controller.db.query("SELECT state FROM capability_claims WHERE attempt_id=?", (attempt["attempt_id"],))])
        self.assertEqual(["RELEASED"], [row["state"] for row in self.controller.db.query("SELECT state FROM leases")])
        runs = self.controller.db.query("SELECT state,pid,evidence_json FROM runtime_runs")
        self.assertEqual(["FAILED"], [row["state"] for row in runs])
        self.assertIsNone(runs[0]["pid"])
        self.assertTrue(json.loads(runs[0]["evidence_json"])["spawn_not_started"])
        self.assertEqual(TaskState.STALLED, self._task_state(str(attempt["task_id"])))

    # 7. a packet that carries a shared directory is refused on the remote path before anything is sent
    def _advance_with_grant_in_sent_packet(self, execution_id: str, grants: list[dict[str, str]] | None) -> Any:
        real = remote_packet.remote_environment_packet

        def with_grant(packet: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            sent = real(packet, **kwargs)
            return {**sent, "directory_grants": grants} if grants is not None else sent

        with patch.object(remote_packet, "remote_environment_packet", side_effect=with_grant):
            return self.controller.environment_advance(execution_id)

    def test_a_remote_packet_with_a_shared_directory_is_refused_before_anything_is_sent(self) -> None:
        execution_id = self._ready_for_a_remote_step()
        grant = [{"grant_id": "dg-0123456789abcdef", "path": "/srv/shared", "mount": "/grants/1"}]
        with self.assertRaisesRegex(DirectoryGrantUnavailable, "as an environment preview"):
            self._advance_with_grant_in_sent_packet(execution_id, grant)
        self._assert_nothing_handed_to_the_machine(execution_id)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM capability_claims"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM workers"))

    def test_the_same_remote_packet_without_a_shared_directory_is_sent(self) -> None:
        execution_id = self._ready_for_a_remote_step()
        self._advance_with_grant_in_sent_packet(execution_id, None)
        self.assertEqual(1, len(self.adapter.launches), "the step was launched on the machine")
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM attempts")))

    def test_a_step_on_this_machine_keeps_its_local_path_and_is_not_swept(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.adapter = StagingAdapter()
        self.controller.machine_adapter = self.adapter
        self.started.side_effect = lambda **kwargs: ("session-local", None)
        self.controller.environment_advance(execution_id)
        self.started.assert_called_once()
        self.assertEqual([], self.adapter.staged)
        task_id = str(self._node(execution_id)["task_id"])
        before = self._task_state(task_id)
        with patch("forgecommand.remote_dispatch.SILENT_MACHINE_SECONDS", -60):
            outcome = self.controller.reconcile_remote_machines()
        self.assertEqual(([], []), (outcome["silent"], outcome["suspended"]))
        self.assertEqual(before, self._task_state(task_id))
        self.assertEqual([], self._human_stops(execution_id))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_SILENT'"))
