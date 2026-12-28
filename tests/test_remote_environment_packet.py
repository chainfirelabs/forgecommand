"""RC-E1: an environment step can go to another machine, and only an allowlisted packet goes with it.

The fixture builds a real environment packet through ``_prepare_environment_root`` for member-one and sends it through the fake machine adapter.  The tests
check each of R73's 85 fields against the four environment tables, that nothing held next to the packet is sent, that the description goes only to a managed
machine, that an unclassified key stops the step before anything is staged or owned, and that the slot counts agree.  They also check selection of a remote
capability, the remote rows, reconciliation from the stored result packet with no local result file, and that the remote lease sweep and the result-transfer
context see the attempt.  A step on this machine keeps its local path.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from forgecommand import remote_packet
from forgecommand.directory_grants import DirectoryGrantUnavailable
from forgecommand.errors import ConductorError
from forgecommand.machines import MachineManifest, MachineRegistry
from forgecommand.remote_dispatch import remote_slots
from forgecommand.remote_packet import (ENV_CONTEXT, ENV_PACKET, ENV_REPAIR, ENV_RESULT_TEMPLATE, ENV_WORKER_CONFIGURATION, ENVIRONMENT_DESCRIPTION_NOTE,
                                        ENVIRONMENT_DROP, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_SEND, ORDINARY_PROHIBITED_ACTIONS,
                                        REMOTE_RESULT_PATH)
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.fake_machine_adapter import FakeRemoteMachineAdapter, manifest_object

MACHINE = "machine-two"
REMOTE_CAPABILITY = f"omp-acp:endpoint-one@{MACHINE}"
LEVELS = (ENV_PACKET, ENV_CONTEXT, ENV_REPAIR, ENV_RESULT_TEMPLATE, ENV_WORKER_CONFIGURATION)
CONTAINERS = {ENV_PACKET: {"environment_context", "environment_repair_feedback", "result_template"}, ENV_RESULT_TEMPLATE: {"worker_configuration"}}
CAPABILITY = {"model_identity": "example-provider/remote-model", "inference_endpoint_id": "endpoint-one", "inference_harness": "harness-remote",
              "served_model_id": "remote-served"}


class StagingAdapter(FakeRemoteMachineAdapter):
    """The fake adapter, plus the staging step and the managed answer the pull adapter gives."""

    def __init__(self, *, managed: bool) -> None:
        super().__init__()
        self.managed = managed
        self.staged: list[dict[str, Any]] = []
        self.staged_for: list[tuple[str, str]] = []

    def prepare_inputs(self, machine_id: str, *, packet: dict[str, Any], capability: Any) -> None:
        self.staged.append(json.loads(json.dumps(packet)))
        self.staged_for.append((machine_id, str(capability["capability_id"])))

    def receives_documents(self, machine_id: str) -> bool:
        return self.managed and machine_id == MACHINE


def every_key(level: str) -> set[str]:
    return set(ENVIRONMENT_SEND[level]) | set(ENVIRONMENT_MANAGED_ONLY[level]) | set(ENVIRONMENT_REWRITE[level]) | set(ENVIRONMENT_DROP[level])


def leaves(table: Any) -> int:
    return sum(len(set(table[level]) - CONTAINERS.get(level, set())) for level in LEVELS)


def strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in [str(key), *strings(item)]]
    if isinstance(value, list):
        return [text for item in value for text in strings(item)]
    return [str(value)]


class RemoteEnvironmentPacketTests(EnvironmentAdvanceFixture):
    def setUp(self) -> None:
        super().setUp()
        self.started = Mock(side_effect=AssertionError("a remote environment step never starts a local runner"))
        self.controller._start_acp_runtime = self.started
        self.sibling = Path(self.temp.name) / "member-two"
        self.sibling.mkdir()
        (self.sibling / "marker.txt").write_text("member-two marker line\n")

    def _remote(self, *, managed: bool = True) -> tuple[str, StagingAdapter]:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        now = datetime.now(UTC)
        registry = MachineRegistry(self.controller.db)
        registry.import_manifest(MachineManifest.from_object(manifest_object(MACHINE, display_name="Member two host")), actor="operator", reason="onboard")
        for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
            registry.record_observation(MACHINE, category, "READY", observed_at=now - timedelta(minutes=1), stale_after=now + timedelta(minutes=30), actor="controller")
        adapter = StagingAdapter(managed=managed)
        self.controller.machine_adapter = adapter
        self.controller.register_machine_capability(machine_id=MACHINE, capability_id=REMOTE_CAPABILITY, endpoint_id="endpoint-one", runtime_adapter="omp-acp",
                                                    max_risk="HIGH", context_capacity=262144, slot_count=1)
        with self.controller.db.transaction() as connection:      # this machine's own capability is stale, so only the remote one can be chosen
            connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00' WHERE capability_id='omp-acp:endpoint-one'")
        return execution_id, adapter

    def _node(self, execution_id: str) -> Any:
        return self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND task_id IS NOT NULL", (execution_id,))[0]

    def _advance_capturing(self, execution_id: str) -> dict[str, Any]:
        built: dict[str, Any] = {}
        real = remote_packet.remote_environment_packet

        def capture(packet: Any, **kwargs: Any) -> dict[str, Any]:
            built.update(json.loads(json.dumps(packet)))
            return real(packet, **kwargs)

        with patch.object(remote_packet, "remote_environment_packet", side_effect=capture):
            self.controller.environment_advance(execution_id)
        return built

    def test_the_tables_hold_r73s_85_fields_in_their_classes(self) -> None:
        self.assertEqual((78, 1, 5, 1), tuple(leaves(table) for table in (ENVIRONMENT_SEND, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_DROP)))
        for level in LEVELS:
            names = [key for table in (ENVIRONMENT_SEND, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_DROP) for key in table[level]]
            self.assertEqual(len(names), len(set(names)), f"{level}: a key is in two tables")
        self.assertEqual({"environment_description"}, set(ENVIRONMENT_MANAGED_ONLY[ENV_PACKET]))
        self.assertEqual({"result_path"}, set(ENVIRONMENT_REWRITE[ENV_PACKET]))
        self.assertEqual({"model_identity"}, set(ENVIRONMENT_REWRITE[ENV_RESULT_TEMPLATE]))
        self.assertEqual({"inference_endpoint_id", "inference_harness", "served_model_id"}, set(ENVIRONMENT_REWRITE[ENV_WORKER_CONFIGURATION]))
        self.assertEqual({"result_schema_path"}, set(ENVIRONMENT_DROP[ENV_PACKET]))

    def test_selection_reads_the_remote_capability_and_judges_its_machine(self) -> None:
        execution_id, _adapter = self._remote()
        node = self._node(execution_id)
        decision = self.controller.environment_eligibility(execution_id, str(node["node_id"]))
        self.assertEqual("AVAILABLE", decision["availability"], decision)
        self.assertEqual((MACHINE, REMOTE_CAPABILITY), (decision["selection"]["machine_id"], decision["selection"]["runtime_capability_id"]))
        now = datetime.now(UTC)
        MachineRegistry(self.controller.db).record_observation(MACHINE, "REACHABILITY", "NOT_READY", observed_at=now, stale_after=now + timedelta(minutes=30),
                                                               actor="controller")
        blocked = self.controller.environment_eligibility(execution_id, str(node["node_id"]))
        self.assertEqual("BLOCKED", blocked["availability"])
        self.assertIn("MACHINE_UNREACHABLE", blocked["reason_codes"])

    def test_a_remote_step_is_prepared_on_the_machine_with_the_allowlisted_packet(self) -> None:
        execution_id, adapter = self._remote()
        built = self._advance_capturing(execution_id)
        self.started.assert_not_called()
        self.assertEqual([(MACHINE, REMOTE_CAPABILITY)], adapter.staged_for)
        self.assertEqual([MACHINE], [machine for machine, _ in adapter.launches])
        sent = adapter.staged[0]
        # every key the saga produced is classified, and the sent keys are exactly the tables' allowed keys for this packet
        self.assertLessEqual(set(built), every_key(ENV_PACKET))
        self.assertEqual(set(built) - set(ENVIRONMENT_DROP[ENV_PACKET]), set(sent))
        self.assertEqual(set(ENVIRONMENT_SEND[ENV_CONTEXT]), set(sent["environment_context"]))
        self.assertEqual(every_key(ENV_RESULT_TEMPLATE), set(sent["result_template"]))
        self.assertEqual(every_key(ENV_WORKER_CONFIGURATION), set(sent["result_template"]["worker_configuration"]))
        # class (c) rewrites and the ordinary prohibited list
        self.assertEqual(REMOTE_RESULT_PATH, sent["result_path"])
        capability = self.controller.db.query("SELECT model_identity FROM worker_capabilities WHERE capability_id=?", (REMOTE_CAPABILITY,))[0]
        self.assertEqual(capability["model_identity"], sent["result_template"]["model_identity"])
        self.assertEqual("endpoint-one", sent["result_template"]["worker_configuration"]["inference_endpoint_id"])
        self.assertEqual(list(ORDINARY_PROHIBITED_ACTIONS), sent["prohibited_actions"])
        self.assertEqual("c" * 64, sent["result_template"]["worker_configuration"]["agent_tool"]["sha256"])
        # nothing held next to the packet is sent
        settings = self.controller.settings
        forbidden = [str(self.controller_root), str(settings.worktrees_dir), str(settings.runtime_dir), str(settings.results_dir), "http://127.0.0.1:8001",
                     str(self.sibling), "member-two marker line", "control.sock", "inf.sock"]
        for text in strings(sent):
            for item in forbidden:
                self.assertNotIn(item, text)
        self.assertNotIn("token", json.dumps(sent))
        self.assertEqual({"example/forgecommand"}, {sent["repository_id"], sent["environment_context"]["repository_id"]})
        # the stored record is what the worker was given, and its digest is the staged bytes'
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        self.assertEqual(sent, json.loads(attempt["task_packet_json"]))
        binding = self.controller.db.query("SELECT task_packet_digest FROM environment_attempt_bindings")[0]
        from forgecommand.environment_contracts import canonical_json_bytes
        import hashlib
        self.assertEqual(hashlib.sha256(canonical_json_bytes(sent)).hexdigest(), binding["task_packet_digest"])
        # the remote rows
        worktree = self.controller.db.query("SELECT worktree_path,state FROM worktrees")[0]
        self.assertEqual((f"remote://{MACHINE}/{attempt['attempt_id']}", "REMOTE"), (worktree["worktree_path"], worktree["state"]))
        for table in ("workers", "leases", "runtime_runs", "capability_claims"):
            self.assertEqual([MACHINE], [row["machine_id"] for row in self.controller.db.query(f"SELECT machine_id FROM {table}")], table)
        self.assertEqual([], list(settings.worktrees_dir.glob("*/*/*")), "no local worktree")
        # slots: the packet has no plan context, so the remote path's count falls back to 1, the same as the environment claim
        self.assertNotIn("plan_context", sent)
        self.assertEqual(1, remote_slots(sent))
        self.assertEqual([1], [row["slots"] for row in self.controller.db.query("SELECT slots FROM capability_claims")])

    def test_a_real_two_member_plan_stages_only_its_own_member(self) -> None:
        # RC-E2 (5b): a real two-member plan; the root member goes to the machine and its staged bundle names that member and no other.
        execution_id, successor_repo, root_node, successor_node, successor_id = self._queued_two_repository_execution()
        self.controller._start_acp_runtime = self.started      # (the two-member fixture reloads the controller)
        self._activate_eligible_fleet()
        now = datetime.now(UTC)
        registry = MachineRegistry(self.controller.db)
        registry.import_manifest(MachineManifest.from_object(manifest_object(MACHINE, display_name="Member two host")), actor="operator", reason="onboard")
        for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
            registry.record_observation(MACHINE, category, "READY", observed_at=now - timedelta(minutes=1), stale_after=now + timedelta(minutes=30), actor="controller")
        adapter = StagingAdapter(managed=False)
        self.controller.machine_adapter = adapter
        self.controller.register_machine_capability(machine_id=MACHINE, capability_id=REMOTE_CAPABILITY, endpoint_id="endpoint-one", runtime_adapter="omp-acp",
                                                    max_risk="HIGH", context_capacity=262144, slot_count=1)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00' WHERE capability_id='omp-acp:endpoint-one'")
        self.controller.environment_advance(execution_id)
        self.started.assert_not_called()
        self.assertEqual(1, len(adapter.staged), "only the released root member is staged")
        sent = adapter.staged[0]
        members = {sent["environment_context"]["member_id"]}
        self.assertEqual({"forgecommand"}, members)
        self.assertEqual(root_node, sent["environment_context"]["node_id"])
        self.assertEqual({"example/forgecommand"}, {sent["repository_id"], sent["environment_context"]["repository_id"]})
        text = json.dumps(sent)
        for item in ("forgecommand-successor", successor_id, successor_node, str(successor_repo), str(self.repo), str(self.controller_root)):
            self.assertNotIn(item, text)

    def test_a_machine_that_is_not_managed_gets_the_note_in_place_of_the_description(self) -> None:
        execution_id, adapter = self._remote(managed=False)
        built = self._advance_capturing(execution_id)
        packet = {**built, "environment_description": "Both members share a brief.",
                  "environment_repair_feedback": {"prior_attempt_id": "attempt-one", "evidence_digest": "d" * 64}}
        self.assertEqual(85, len([text for text in _leaf_keys(packet)]))
        unmanaged = remote_packet.remote_environment_packet(packet, managed=False, capability=CAPABILITY)
        self.assertNotIn("environment_description", unmanaged)
        self.assertEqual(ENVIRONMENT_DESCRIPTION_NOTE, unmanaged["environment_description_note"])
        managed = remote_packet.remote_environment_packet(packet, managed=True, capability=CAPABILITY)
        self.assertEqual("Both members share a brief.", managed["environment_description"])
        self.assertNotIn("environment_description_note", managed)
        self.assertEqual(packet["environment_repair_feedback"], managed["environment_repair_feedback"])
        self.assertEqual(("harness-remote", "remote-served"), (managed["result_template"]["worker_configuration"]["inference_harness"],
                                                              managed["result_template"]["worker_configuration"]["served_model_id"]))
        self.assertEqual(1, len(adapter.staged))

    def test_an_unclassified_key_stops_the_step_and_stages_nothing(self) -> None:
        execution_id, adapter = self._remote()
        real = remote_packet.remote_environment_packet
        with patch.object(remote_packet, "remote_environment_packet", side_effect=lambda packet, **kwargs: real({**packet, "unlisted_field": 1}, **kwargs)):
            with self.assertRaisesRegex(ConductorError, "unlisted_field"):
                self.controller.environment_advance(execution_id)
        self.assertEqual(([], []), (adapter.staged, adapter.launches))
        self._zero_ownership()
        with self.assertRaisesRegex(ConductorError, "unlisted_field"):
            remote_packet.remote_environment_packet({"result_template": {"worker_configuration": {"unlisted_field": 1}}}, managed=True, capability=CAPABILITY)

    def test_a_remote_environment_packet_that_carries_a_directory_grant_is_refused_before_anything_is_created(self) -> None:
        execution_id, adapter = self._remote()
        real = remote_packet.remote_environment_packet
        grant = {"grant_id": "dg-0123456789abcdef", "path": "/srv/example-shared", "mount": "/grants/1"}
        with patch.object(remote_packet, "remote_environment_packet", side_effect=lambda packet, **kwargs: {**real(packet, **kwargs), "directory_grants": [grant]}):
            with self.assertRaisesRegex(DirectoryGrantUnavailable, "environment preview"):
                self.controller.environment_advance(execution_id)
        self.assertEqual(([], []), (adapter.staged, adapter.launches))
        self._zero_ownership()
        self.started.assert_not_called()

    def test_a_remote_attempt_reconciles_from_the_stored_result_packet_with_no_local_file(self) -> None:
        execution_id, _adapter = self._remote()
        self.controller.environment_advance(execution_id)
        node = self._node(execution_id)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        self.assertFalse(Path(attempt["result_path"]).exists())
        Path(attempt["result_path"]).parent.mkdir(parents=True, exist_ok=True)
        Path(attempt["result_path"]).write_text("{}")      # a stray local file is never read for a remote attempt
        with patch.object(self.controller, "ingest_result", side_effect=AssertionError("no local result file is read")):
            waiting = self.controller._reconcile_environment_attempt(execution_id, node, actor="controller", reason="reconcile")
        self.assertFalse(waiting["result_reconciled"])
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps({"schema_version": "1.0"}), attempt["attempt_id"]))
        with patch.object(self.controller, "ingest_result", side_effect=AssertionError("no local result file is read")):
            with self.assertRaises(Exception) as caught:      # the stored packet is the one judged (this one is incomplete, so it is refused)
                self.controller._reconcile_environment_attempt(execution_id, node, actor="controller", reason="reconcile")
        self.assertNotIsInstance(caught.exception, AssertionError)

    def test_the_lease_sweep_and_the_result_transfer_see_a_remote_environment_attempt(self) -> None:
        execution_id, _adapter = self._remote()
        self.controller.environment_advance(execution_id)
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        self.assertEqual([attempt_id], [row["attempt_id"] for row in self.controller._active_remote_rows()])
        context = self.controller._transfer_context(attempt_id)
        self.assertEqual((MACHINE, MACHINE), (context["lease_machine"], context["runtime_machine"]))

    def test_a_step_on_this_machine_keeps_its_local_path(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.controller.machine_adapter = StagingAdapter(managed=True)
        self.started.side_effect = lambda **kwargs: ("session-local", None)
        self.controller.environment_advance(execution_id)
        self.started.assert_called_once()
        self.assertEqual([], self.controller.machine_adapter.staged)
        worktree = self.controller.db.query("SELECT worktree_path,state FROM worktrees")[0]
        self.assertEqual("ACTIVE", worktree["state"])
        self.assertFalse(worktree["worktree_path"].startswith("remote://"))
        packet = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts")[0]["task_packet_json"])
        self.assertIn("result_schema_path", packet)
        self.assertNotIn("machine_id", self.controller.environment_eligibility(execution_id, str(self._node(execution_id)["node_id"]))["selection"] or {})


def _leaf_keys(packet: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key, value in packet.items():
        if key in {"environment_context", "environment_repair_feedback", "result_template"}:
            for inner, item in value.items():
                if inner == "worker_configuration":
                    found.extend(f"{key}.{inner}.{name}" for name in item)
                else:
                    found.append(f"{key}.{inner}")
        else:
            found.append(key)
    return found
