"""Final integrated validation, deterministic portion (no live services, network, Docker, or real providers).

Each scenario composes existing interfaces end to end.  Product code is never
patched to make a scenario pass; the only doubles are the ones the existing
suites use (fake machine adapter, pane layer, legacy reviewer router).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import backups, cli, operator_commands as oc, retention
from forgecommand.benchmark_harness import BenchmarkHarness
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, utc_now
from forgecommand.operator_state import classify_task
from forgecommand.diagnose import MAX_BUNDLE_BYTES
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.intents import IntentAuthenticationError, IntentForbidden, IntentInvalid, OperatorTokens
from forgecommand.service import make_handler
from forgecommand.states import TaskState
from tests.adapter_world import ADAPTERS, REPO, AdapterWorld, allowlist_entry, module_sha256
from tests.fake_machine_adapter import manifest_object
from tests.final_validation_world import FinalWorld, NetworkGuard, run_cli
from tests.schema_downgrade import drop_schema31_objects, SCHEMA71_72_TABLES
from tests.test_machine_dispatch import REPOSITORY
from tests import fast_fixtures, policy_helpers


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# End-to-end module: scripts/run_tests_parallel.py selects or skips these with --only-slow / --skip-slow.
SLOW_END_TO_END = True


class DistributedControl(FinalWorld):
    """Scenario 1: local + remote-a + remote-b, from onboarding to a human-gated serial integration."""

    def distributed_flow(self) -> dict[str, Any]:
        controller = self.controller
        self.build_topology()
        evidence: dict[str, Any] = {}

        # -- onboard: manifests imported and readiness observed for both remotes
        imported = {row["machine_id"] for row in controller.db.query("SELECT machine_id FROM machine_manifest_imports")}
        self.assertEqual({"remote-a", "remote-b"}, imported)
        for machine in self.MACHINES:
            categories = {row["category"] for row in controller.db.query("SELECT category FROM machine_readiness_observations WHERE machine_id=?", (machine,))}
            self.assertEqual({"REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"}, categories, machine)

        # -- capability/eligibility: a task that needs the overlay network is ineligible on remote-b with one named reason
        probe_task = self.plan_task("eligibility-probe")
        self.constrain(probe_task, network_zones=["vpn-overlay"])
        exclusions = self.eligibility(probe_task)
        self.assertEqual(("network_zone_denied",), exclusions["remote-runner@remote-b"])
        self.assertNotIn("remote-runner@remote-a", exclusions)
        evidence["ineligible"] = exclusions["remote-runner@remote-b"]
        controller.cancel_task(probe_task)

        # -- leases and capacity: a pool of one slot per machine
        self.set_capacity_policy({"pool_id": "per-machine", "selector": {}, "group_by": ["machine"], "limit": 1, "unit": "slots", "on_unknown": "refuse"})

        # -- dispatch to local and both remotes; each is machine-specific
        local_task, local_receipt = self.dispatch_on("local", "work-local")
        a_task, a_receipt = self.dispatch_on("remote-a", "work-a")
        b_task, b_receipt = self.dispatch_on("remote-b", "work-b")
        self.assertEqual(["local", "remote-a", "remote-b"], self.claim_machines())
        self.assertEqual({("remote-a", a_receipt["dispatch_id"]), ("remote-b", b_receipt["dispatch_id"])}, set(self.adapter.launches))
        self.assertEqual(3, len(controller.db.query("SELECT 1 FROM leases WHERE state='ACTIVE'")))
        self.assertEqual({"RUNNING"}, {row["state"] for row in controller.db.query("SELECT state FROM tasks WHERE task_id IN (?,?,?)", (local_task, a_task, b_task))})
        for group in controller.capacity_report()["pools"][0]["groups"]:
            self.assertEqual((1, 1, 0), (group["used"], group["limit"], group["available"]), group)

        # -- the per-machine pool refuses a second task on a full machine, explicitly (no silent queueing, no ownership)
        self.prefer("remote-a")
        extra = self.plan_task("work-a-extra")
        self.prefer("remote-a")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:per-machine"):
            controller.dispatch_task(extra)
        self.assertEqual(3, len(self.claims()))
        self.assertEqual(2, len(self.adapter.launches))
        controller.cancel_task(extra)

        # -- remote-a disconnects: contact lost holds capacity, never fails the work
        self.adapter.disconnect("remote-a")
        self.expire_machine("remote-a")
        outcome = controller.reconcile_remote_machines()
        self.assertEqual(1, len(outcome["suspended"]), outcome)
        self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks WHERE task_id=?", (a_task,))["state"])
        self.assertEqual("SUSPENDED", self.one("SELECT state FROM leases WHERE machine_id='remote-a'")["state"])
        self.assertEqual(3, len(self.claims()), "a suspended remote lease keeps its capacity")
        self.assertEqual("RUNNING", self.one("SELECT state FROM tasks WHERE task_id=?", (b_task,))["state"])
        code, status, _stderr = run_cli(self.root, "status")
        self.assertEqual(0, code)
        item = next(item for item in status["operator"]["items"] if item["subject"] == f"task:{a_task}")
        self.assertEqual("WAITING", item["state"])
        self.assertTrue(item["reason"] and item["next_action"].startswith("forgecommand "), item)
        self.assertTrue(item["auto_recoverable"])
        self.assertEqual(1, status["operator"]["counts"]["WAITING"])
        evidence["disconnected_operator_item"] = {key: item[key] for key in ("state", "reason", "next_action")}

        # -- reconnect and reconcile: the same work resumes; nothing is redispatched
        self.adapter.reconnect("remote-a")
        outcome = controller.reconcile_remote_machines()
        self.assertEqual(["remote-a"], [label.rsplit(":", 1)[1] for label in outcome["resumed"] if label.endswith(":remote-a")], outcome)
        self.assertEqual([], outcome["suspended"] + outcome["stalled"] + outcome["pending"])
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks WHERE task_id=?", (a_task,))["state"])
        self.assertEqual(2, len(self.adapter.launches))
        self.assertEqual(1, len(controller.db.query("SELECT 1 FROM attempts WHERE task_id=?", (a_task,))))

        # -- the remote worker finishes; the controller learns only through the adapter and collects through quarantine
        result = self.finish_remote("remote-a", a_receipt, {"feature.txt": "distributed change\n"})
        outcome = controller.reconcile_remote_machines()
        self.assertEqual(1, len(outcome["result_pending"]), outcome)
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks WHERE task_id=?", (a_task,))["state"])
        transferred = controller.transfer_result(a_receipt["attempt_id"], actor="operator", reason="final validation transfer")
        self.assertEqual("VERIFIED", transferred["outcome"], transferred)
        transfer = self.one("SELECT * FROM result_transfers WHERE attempt_id=?", (a_receipt["attempt_id"],))
        self.assertEqual(("remote-a", result.manifest.candidate_sha), (transfer["machine_id"], transfer["remote_candidate_sha"]))
        self.assertNotEqual(transfer["remote_candidate_sha"], transfer["local_candidate_sha"], "the controller owns its own candidate")
        self.assertEqual(["local", "remote-b"], self.claim_machines(), "verified transfer released remote-a's slot")

        # -- verification, then review under a review policy mode (reviewer is a mock with arbitrary provider/model names)
        self.policy_mode("SAME_MODEL_INDEPENDENT")
        router = self.mock_reviewer()
        verified = controller.verify_attempt(a_receipt["attempt_id"])
        self.assertEqual("AUTOMATED_REVIEW", verified["outcome"], verified)
        reviewed = controller.run_automated_review(a_receipt["attempt_id"])
        self.assertEqual("PASS", reviewed["outcome"], reviewed)
        decision = self.one("SELECT mode,decision,independence_basis FROM review_decisions WHERE attempt_id=?", (a_receipt["attempt_id"],))
        self.assertEqual(("SAME_MODEL_INDEPENDENT", "PASS", "SESSION_DISTINCT"), tuple(decision))
        router.legacy.assert_called_once()
        self.assertEqual(transfer["local_candidate_sha"], router.legacy.call_args.args[0].candidate_sha)
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.one("SELECT state FROM tasks WHERE task_id=?", (a_task,))["state"])

        # -- serial integration stops at human approval (SHADOW: simulated, real branch untouched)
        main_before = self.git_out("rev-parse", "main")
        integrated = controller.integrate_task(a_task)
        self.assertEqual("SIMULATED", integrated["outcome"], integrated)
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.one("SELECT state FROM tasks WHERE task_id=?", (a_task,))["state"])
        self.assertEqual(main_before, self.git_out("rev-parse", "main"))
        evidence["integration_sha"] = integrated["integration_sha"]

        # -- approve through the intent service as the local principal
        service, principal = self.intent_service()
        approved = service.submit(principal, service.new_envelope("task.approve", a_task, {"reason": "final validation approval"}, precondition_digest=service.precondition_digest("task.approve", a_task)))
        self.assertEqual("SUCCEEDED", approved["outcome"], approved)
        approvals = controller.db.query("SELECT actor,details_json FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=?", (a_task,))
        self.assertEqual(1, len(approvals))
        self.assertEqual(principal.principal_id, approvals[0]["actor"])
        self.assertEqual("human", principal.kind)
        self.assertTrue(json.loads(approvals[0]["details_json"])["state_unchanged"], "SHADOW records the approval; it never publishes or moves the branch")
        evidence["approval_actor"] = approvals[0]["actor"]

        # -- gc plan: with every class enabled, nothing that is the only copy is deletable
        policy_path = self.root / "config" / "retention-policy.json"
        policy = json.loads(policy_path.read_text())
        for name, body in policy["classes"].items():
            body["enabled"] = True
            body["min_age_days"] = 1
        policy_path.write_text(json.dumps(policy))
        young = retention.plan_gc(controller.settings)
        self.assertEqual([], young["delete"], young)
        # Even a year later, with the age gate open, no unfinished work or unreferenced result is deletable.
        plan = retention.plan_gc(controller.settings, now=datetime.now(UTC) + timedelta(days=400))
        self.assertEqual([], plan["delete"], plan)
        self.assertTrue(plan["kept_reasons"], "the plan explains why everything is kept")
        evidence["gc_kept"] = len(plan["kept_reasons"])
        # Final counts.
        self.assertEqual(3, controller.db.query("SELECT COUNT(*) FROM tasks WHERE state<>'CANCELED'")[0][0])
        self.assertEqual(2, len(self.claims()))
        return evidence

    def test_distributed_control_end_to_end(self) -> None:
        evidence = self.distributed_flow()
        print("\n[scenario 1] distributed control evidence:", json.dumps(evidence, sort_keys=True))

    def test_offline_the_same_flow_makes_no_network_attempt(self) -> None:
        """Scenario 9: the whole distributed flow under a guard that fails any inet connect or name resolution."""
        with NetworkGuard() as guard:
            self.distributed_flow()
        self.assertEqual([], guard.attempts)


class ControllerExplainability(FinalWorld):
    """Scenario 2: durable state alone answers the twelve questions for one integrated task (no transcripts consulted)."""

    def test_durable_state_explains_one_integrated_task(self) -> None:
        self.build_topology()
        flow = self.integrate_remote("remote-a", "explain")
        task_id, receipt = flow["task_id"], flow["receipt"]
        code, trace, _ = run_cli(self.root, "trace", task_id)
        self.assertEqual(0, code)
        self.assertTrue(trace["read_only"])
        db = self.controller.db
        answers: dict[str, str] = {}

        # 1 what happened: an ordered, correlated audit chain ending in a simulated integration
        events = [event["event_type"] for event in trace["audit_events"]]
        for expected in ("TASK_CREATED", "ATTEMPT_CREATED", "CAPABILITY_CAPACITY_ACQUIRED", "WORKER_STARTED", "REMOTE_RECONCILED",
                         "RESULT_TRANSFER_VERIFIED", "REVIEW_DECISION_RECORDED", "INTEGRATION_SIMULATED"):
            self.assertIn(expected, events)
        milestones = [events.index(name) for name in ("TASK_CREATED", "CAPABILITY_CAPACITY_ACQUIRED", "WORKER_STARTED", "RESULT_TRANSFER_VERIFIED",
                                                      "REVIEW_DECISION_RECORDED", "INTEGRATION_SIMULATED")]
        self.assertEqual(sorted(milestones), milestones, "the chain is in causal order")
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", trace["task"]["state"])
        self.assertEqual("NEEDS_OPERATOR_ACTION", trace["operator_state"]["state"])
        answers["what happened"] = f"{len(events)} audit events, task now {trace['task']['state']}"

        # 2 which task
        self.assertEqual((task_id, "example/forgecommand", "LOW"), (trace["task"]["task_id"], trace["task"]["repository_id"], trace["task"]["risk_class"]))
        answers["which task"] = trace["task"]["task_id"]

        # 3 which machine: trace chain, the lease, and the transfer agree
        self.assertEqual(["remote-a"], trace["chain"]["machines"])
        self.assertEqual("remote-a", db.query("SELECT machine_id FROM leases WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual("remote-a", trace["result_transfers"][0]["machine_id"])
        answers["which machine"] = "remote-a"

        # 4-5 which runtime and provider/model: the dimension vector stored on the claim at admission
        claim = db.query("SELECT capability_id,dimension_vector_json FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        dimensions = json.loads(claim["dimension_vector_json"])["dimensions"]
        runtime_run = db.query("SELECT runtime_kind,machine_id,session_id FROM runtime_runs WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual("omp-acp", dimensions["runtime"])
        self.assertEqual("omp-acp", runtime_run["runtime_kind"])
        self.assertTrue(dimensions["provider"] and dimensions["model"], dimensions)
        answers["which runtime"] = f"{dimensions['runtime']} (session {runtime_run['session_id']})"
        answers["which provider/model"] = f"{dimensions['provider']} / {dimensions['model']}"

        # 6 why selected: the planned requirement, the assigned capability, the machine's trust/network posture, and the policy digest
        attempt = db.query("SELECT task_packet_json,result_packet_json,verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        packet = json.loads(attempt["task_packet_json"])
        self.assertEqual(claim["capability_id"], packet["assigned_capability_id"])
        requirement = packet["plan_context"]["capability_requirement"]
        self.assertEqual(("implementation", ["read", "edit", "write", "bash"]), (requirement["model_role"], requirement["required_tools"]))
        self.assertEqual(("managed", "vpn-overlay"), (dimensions["trust_zone"], dimensions["network_zone"]))
        self.assertEqual(1, len(trace["chain"]["effective_policy_digests"]))
        answers["why selected"] = f"{packet['assigned_capability_id']} met {requirement['model_role']} requirement; policy {trace['chain']['effective_policy_digests'][0][:12]}"

        # 7 what changed: files and the controller-owned candidate, against the recorded base
        transfer = trace["result_transfers"][0]
        changed = json.loads(attempt["result_packet_json"])["changed_files"]
        self.assertEqual(["feature.txt"], changed)
        local_candidate = transfer["local_candidate_sha"]
        self.assertEqual(["feature.txt"], self.git_out("diff", "--name-only", trace["attempts"][0]["base_sha"], local_candidate).splitlines())
        self.assertNotEqual(transfer["remote_candidate_sha"], local_candidate)
        answers["what changed"] = f"{changed} candidate {local_candidate[:12]} (remote {transfer['remote_candidate_sha'][:12]})"

        # 8 how verified
        verification = json.loads(attempt["verification_json"])
        self.assertEqual("VERIFIED", verification["status"])
        self.assertEqual(local_candidate, verification["candidate_sha"])
        answers["how verified"] = f"controller verification {verification['status']} on {verification['candidate_sha'][:12]}; checks recorded: {len(verification['checks'])}"

        # 9 how reviewed
        review = trace["review_decisions"][0]
        self.assertEqual(("SAME_MODEL_INDEPENDENT", "SESSION_DISTINCT", "PASS"), (review["mode"], review["independence_basis"], review["decision"]))
        reviewer = db.query("SELECT reviewer_model_identity,executor_model_identity FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual("orbit-reviewer-9", reviewer["reviewer_model_identity"])
        self.assertEqual(dimensions["model"], reviewer["executor_model_identity"])
        answers["how reviewed"] = f"{review['mode']} / {review['independence_basis']} -> {review['decision']} by {reviewer['reviewer_model_identity']}"

        # 10 how it entered Git: an integration SHA that exists in the repository; the real branch did not move (SHADOW)
        job = trace["integration_jobs"][0]
        self.assertEqual("SIMULATED", job["status"])
        self.assertEqual("commit", self.git_out("cat-file", "-t", job["integration_sha"]))
        self.assertNotEqual(self.git_out("rev-parse", "main"), job["integration_sha"])
        self.assertFalse(json.loads(db.query("SELECT verification_json FROM integration_jobs WHERE integration_job_id=?", (job["integration_job_id"],))[0][0])["real_branch_mutated"])
        answers["how it entered Git"] = f"integration {job['integration_sha'][:12]} ({job['status']}), real branch untouched"

        # 11 whether published: no publication intent exists, and the rollout mode forbids remote writes
        self.assertEqual([], trace["publication_intents"])
        self.assertEqual("SHADOW", self.controller.settings.rollout_mode)
        with self.assertRaises(ConductorError):
            self.controller.remote_action("publish", task_id)
        answers["whether published"] = "no; SHADOW, zero publication intents"

        # 12 what evidence remains: quarantine ref, transfer files, candidate worktree, the attempt, and the audit rows
        ref = f"refs/forgecommand/quarantine/{receipt['attempt_id']}"
        self.assertEqual(transfer["remote_candidate_sha"], self.git_out("rev-parse", ref))
        directory = Path(self.controller.settings.results_dir).parent / "result-transfers" / transfer["transfer_id"]
        self.assertEqual(["bundle", "packet.json"], sorted(item.name for item in directory.iterdir()))
        self.assertTrue(Path(db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0][0]).is_dir())
        self.assertFalse(trace["audit_events_truncated"])
        self.assertFalse([key for key in trace if "transcript" in key])
        answers["what evidence remains"] = "quarantine ref, bundle+packet files, candidate worktree, attempt and audit rows"
        self.assertEqual(12, len(answers))
        print("\n[scenario 2] explainability (durable state only):")
        for question, answer in answers.items():
            print(f"  {question}: {answer}")


class SimulatedRuntime:
    """A deterministic fake runtime: every admitted task runs for a fixed simulated duration; nothing sleeps."""

    def __init__(self, seconds: int = 60) -> None:
        self.seconds = seconds
        self.now = 0
        self.running: list[tuple[int, str]] = []

    def start(self, attempt_id: str) -> None:
        self.running.append((self.now + self.seconds, attempt_id))

    def finish_next(self) -> str:
        self.running.sort()
        finish, attempt_id = self.running.pop(0)
        self.now = finish
        return attempt_id


class CapacityDiscoveryBenchmark(FinalWorld):
    """Scenario 4: candidate concurrency 1..48 limited only by configured capacity; refusals are explicit, never silent caps."""

    LEVELS = (1, 2, 4, 8, 16, 24, 48)
    CAPABILITY = "remote-runner@remote-a"

    def drive(self, attempts: list[str], level: int) -> dict[str, Any]:
        """Submit ``level`` ready attempts at once to the real claim path, then run them to completion on the fake runtime."""
        controller, runtime = self.controller, SimulatedRuntime()
        pending, refused_first_pass, reasons = list(attempts[:level]), 0, set()
        admitted_first_pass, peak = 0, 0
        first_pass = True
        while pending or runtime.running:
            still_pending = []
            for attempt_id in pending:
                task_id = self.one("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt_id,))["task_id"]
                try:
                    controller._acquire_capability_claim(capability_id=self.CAPABILITY, task_id=task_id, attempt_id=attempt_id, slots=1)
                    runtime.start(attempt_id)
                    if first_pass:
                        admitted_first_pass += 1
                except ConductorError as refusal:
                    reasons.add(next(code for code in ("capacity_pool_exhausted", "machine_capacity_exhausted") if code in str(refusal)))
                    still_pending.append(attempt_id)
                    if first_pass:
                        refused_first_pass += 1
                    else:  # a later pass freed exactly one slot: the first refusal means capacity is full again
                        still_pending.extend(pending[pending.index(attempt_id) + 1:])
                        break
            first_pass = False
            peak = max(peak, len(self.claims()))
            self.assertEqual(len(runtime.running), len(self.claims()), "claims and running work agree")
            pending = still_pending
            if runtime.running:
                done = runtime.finish_next()
                self.assertTrue(controller._release_capability_claim(done, reason="simulated runtime finished"))
        self.assertEqual([], self.claims(), "every claim was released")
        return {"level": level, "admitted": admitted_first_pass, "refused": refused_first_pass, "reasons": sorted(reasons),
                "wall_s": runtime.now, "accepted": level, "peak": peak}

    def test_capacity_levels_are_limited_only_by_configuration(self) -> None:
        self.onboard("remote-a", configured_concurrency=64)
        self.controller.refresh_capabilities()
        attempts = []
        for index in range(max(self.LEVELS)):
            self.prefer("remote-a")
            task_id = self.plan_task(f"capacity-{index:02d}")
            attempts.append(self.controller.create_attempt(task_id)["attempt_id"])
        table: list[tuple[str, dict[str, Any]]] = []

        def sweep(label: str, expected_limit: int, refusal_marker: str, levels: tuple[int, ...] = self.LEVELS) -> None:
            for level in levels:
                row = self.drive(attempts, level)
                capped = min(level, expected_limit)
                # Admission equals the configured capacity exactly: nothing above it is admitted, nothing below it is withheld.
                self.assertEqual(capped, row["admitted"], (label, row))
                self.assertEqual(level - capped, row["refused"], (label, row))
                self.assertEqual(capped, row["peak"], (label, row))
                if level > expected_limit:
                    self.assertTrue(row["reasons"] and all(refusal_marker in reason for reason in row["reasons"]), (label, row))
                else:
                    self.assertEqual([], row["reasons"], (label, row))
                waves = -(-level // capped)
                self.assertEqual(waves * 60, row["wall_s"], (label, row))
                table.append((label, row))

        # Only the pool limits (data in config/capacity-policy.json); the larger limits are probed at the levels that matter.
        for limit, levels in ((8, self.LEVELS), (24, (16, 24, 48)), (64, (24, 48))):
            self.set_capacity_policy({"pool_id": "fleet-slots", "selector": {"global": ["all"]}, "group_by": [], "limit": limit, "unit": "slots", "on_unknown": "refuse"},
                                     policy_id=f"discovery-{limit}")
            sweep(f"pool limit {limit}", limit, "capacity_pool_exhausted", levels)
        # Raising the configured limit raises the admitted concurrency (monotonic), with no product ceiling at 48.
        admitted_at_top = [row["admitted"] for label, row in table if row["level"] == 48]
        self.assertEqual([8, 24, 48], admitted_at_top)
        # Remove the pool; the machine's own manifest concurrency is then the configured capacity.
        self.set_capacity_policy(policy_id="no-pools")
        self.onboard("remote-a", capability=False, configured_concurrency=12)
        sweep("machine concurrency 12", 12, "machine_capacity_exhausted", (16, 48))
        self.assertEqual(7 + 3 + 2 + 2, len(table))
        print("\n[scenario 4] capacity discovery (simulated wall-clock; 60 s per task; accepted = all submitted tasks complete):")
        print(f"  {'configured capacity':<24}{'level':>6}{'admitted':>9}{'refused':>8}{'wall s':>8}{'tasks/min':>10}  refusal")
        for label, row in table:
            print(f"  {label:<24}{row['level']:>6}{row['admitted']:>9}{row['refused']:>8}{row['wall_s']:>8}{row['accepted'] * 60 / row['wall_s']:>10.1f}  {','.join(row['reasons']) or '-'}")


def digest_of(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


# A planner that is already enabled, and a replacement from a different provider with a different model name.
REPLACEMENT_ADAPTERS = {
    "orbit": ADAPTERS["orbit"],
    "quill": ("quill-planner-v1", "capability-two", "endpoint-two", "qualification-two", "zeta-labs", "quill-2", "quill-build-1",
              "planner", "zeta-quill-cli", "QUILL", "zeta-quill-v1"),
}
GUARDED_AUTHORITY_TABLES = ("adapter_enablement_events", "fleet_manifests", "fleet_activation_events", "fleet_override_events", "qualification_records",
                            "qualification_events", "worker_capabilities", "capability_claims", "assistant_adapter_profiles", "adapter_conformance_intents",
                            "adapter_conformance_events", "policy_profiles", "review_decisions")


class AgentRuntimeReplacement(AdapterWorld):
    """Scenario 3: configure -> probe -> validate -> benchmark -> compare -> enable through the operator-confirmed lifecycle."""

    adapters = REPLACEMENT_ADAPTERS

    def rows(self, table: str) -> list[tuple]:
        return [tuple(row) for row in self.db.query(f"SELECT * FROM {table} ORDER BY rowid")]

    def test_a_replacement_runtime_is_adopted_without_changing_controller_code(self) -> None:
        controller_source = hashlib.sha256((REPO / "src" / "forgecommand" / "controller.py").read_bytes()).hexdigest()
        with patch("forgecommand.controller.Controller.__init__", side_effect=AssertionError("replacement must not need a Controller")):
            # The incumbent planner is in service.
            self.prove("orbit")
            self.enable("orbit")
            incumbent = self.lifecycle.select("planner")
            self.assertEqual(("orbit-planner-v1", "acme-cloud", "orbit-7"), (incumbent.adapter_id, *(incumbent.profile.envelope.payload[k] for k in ("provider", "model"))))

            # configure: register the candidate (allowlisted module, arbitrary provider/model names).
            registered = self.lifecycle.register(self.profile_object("quill"), profile_type="assistant", actor="operator-one", reason="candidate planner")
            self.assertEqual(("quill-planner-v1", "zeta-quill-v1", True), (registered["adapter_id"], registered["implementation_id"], registered["registered"]))
            # probe: read-only readiness; nothing written, nothing invoked.
            before_probe = self.rows("adapter_enablement_events")
            probe = self.lifecycle.probe("quill-planner-v1")
            self.assertEqual((True, True, "NONE"), (probe["fleet_binding"]["ok"], probe["compiled"], probe["state"]))
            self.assertEqual(before_probe, self.rows("adapter_enablement_events"))
            self.assertEqual("orbit-planner-v1", self.lifecycle.select("planner").adapter_id, "a registered candidate is not selectable")
            # validate: registry conformance against the real implementation.
            plan = self.lifecycle.conformance_plan("quill-planner-v1", conformance_id="conformance-quill", mode="registry")
            conformance = self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="candidate planner")
            self.assertEqual("CONFORMANT", conformance["status"])

            # benchmark: subject + task set + trials for both; compare on the identical task set and scorer.
            guarded_before = {table: self.rows(table) for table in GUARDED_AUTHORITY_TABLES}
            self.assertTrue(guarded_before["adapter_enablement_events"] and guarded_before["fleet_activation_events"], "the guard is not vacuous")
            harness = BenchmarkHarness(self.db)
            for key in ("orbit", "quill"):
                harness.record_subject(subject_id=f"{key}-subject", profile_type="ASSISTANT", adapter_id=self.adapters[key][0], version="1.0", actor="operator-one", reason="benchmark")
            tasks = [digest_of(f"task-{index}") for index in range(4)]
            harness.record_task_set(task_set_id="planner-set", task_digests=tasks, scorer_id="exact-output", scorer_version="1", actor="operator-one", reason="benchmark")
            measurements = {"orbit": [(True, 400), (True, 380), (False, 420), (True, 410)], "quill": [(True, 300), (True, 320), (True, 310), (True, 290)]}
            for key, observed in measurements.items():
                for index, (accepted, millis) in enumerate(observed):
                    harness.record_trial(trial_id=f"{key}-{index}", subject_id=f"{key}-subject", task_set_id="planner-set", task_digest=tasks[index], run_id="run-1",
                                         outcome="SUCCESS" if accepted else "FAILURE", accepted=accepted, wall_clock_ms=millis, retries=0,
                                         failure_class=None if accepted else "FAILED_DETERMINISTIC_CHECK", actor="operator-one", reason="benchmark")
            comparison = harness.compare(["orbit-subject", "quill-subject"], task_set_id="planner-set")
            incumbent_row, candidate_row = comparison["subjects"]
            self.assertEqual((0.75, 1.0), (incumbent_row["acceptance"]["rate"], candidate_row["acceptance"]["rate"]))
            self.assertLess(candidate_row["wall_clock_ms"]["mean"], incumbent_row["wall_clock_ms"]["mean"])
            self.assertIsNone(candidate_row["tokens_input"]["sum"], "unreported usage is unknown, never zero")
            # The benchmark wrote no enablement, Fleet, qualification, capability, or policy state.
            self.assertEqual(guarded_before, {table: self.rows(table) for table in GUARDED_AUTHORITY_TABLES})
            self.assertEqual("orbit-planner-v1", self.lifecycle.select("planner").adapter_id)

            # enable through the operator-confirmed, digest-bound lifecycle (the only door), then retire the incumbent.
            enabled = self.enable("quill")
            self.assertEqual("ENABLED", enabled["event_type"])
            events = self.db.query("SELECT adapter_id,event_type,actor FROM adapter_enablement_events ORDER BY sequence_id")
            self.assertEqual([("orbit-planner-v1", "ENABLED", "operator-one"), ("quill-planner-v1", "ENABLED", "operator-one")], [tuple(row) for row in events])
            self.lifecycle.disable("orbit-planner-v1", actor="operator-one", reason="replaced by quill-planner-v1 after benchmark comparison")
            selected = self.lifecycle.select("planner")
            self.assertEqual(("quill-planner-v1", "zeta-quill-v1", "zeta-labs", "quill-2"),
                             (selected.adapter_id, selected.implementation_id, selected.profile.envelope.payload["provider"], selected.profile.envelope.payload["model"]))
        self.assertEqual(controller_source, hashlib.sha256((REPO / "src" / "forgecommand" / "controller.py").read_bytes()).hexdigest())
        print("\n[scenario 3] replacement: incumbent acceptance %.2f mean %.0f ms -> candidate acceptance %.2f mean %.0f ms; selected %s"
              % (incumbent_row["acceptance"]["rate"], incumbent_row["wall_clock_ms"]["mean"], candidate_row["acceptance"]["rate"], candidate_row["wall_clock_ms"]["mean"], selected.adapter_id))


class NewDeployment(FinalWorld):
    """Scenario 5: a brand-new deployment on a scratch root, from initialization to understandable first work."""

    def test_new_deployment_to_first_understandable_work(self) -> None:
        fresh = Path(self.temp.name) / "fresh-root"
        fast_fixtures.copy_config(REPO / "config", fresh / "config")
        registry_path = fresh / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        (fresh / "config" / "adapters.json").write_text(json.dumps({"schema_version": "1.0", "implementations": [
            allowlist_entry(ADAPTERS["orbit"][10], ADAPTERS["orbit"][8], ADAPTERS["orbit"][9])]}))
        self.assertFalse((fresh / ".runtime").exists())

        # install -> initialize: a fresh root needs no digest; the plan says so, and apply creates the database.
        code, plan, _ = run_cli(fresh, "upgrade", "plan")
        self.assertEqual((0, "FRESH_INSTALL"), (code, plan["status"]))
        code, applied, _ = run_cli(fresh, "upgrade", "apply")
        self.assertEqual((0, "INITIALIZED"), (code, applied["status"]), applied)
        # health --probe: one plain line, exit 0.
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(fresh), "health", "--probe"])
        self.assertEqual(0, code)
        self.assertEqual(f"ok: schema {CURRENT_SCHEMA_VERSION}, integrity quick_check passed, rollout SHADOW", out.getvalue().strip())

        # configure runtime: register -> probe -> conformance -> enable, every step digest-bound and read back through the CLI.
        helper = AdapterWorld("run_cli")
        helper.root, helper.settings = fresh, Settings.from_root(fresh)
        helper.db = Database(helper.settings.database)
        helper.build_fleet()
        profile = fresh / "orbit-profile.json"
        profile.write_text(json.dumps(helper.profile_object("orbit")))
        common = ["--actor", "operator-one", "--reason", "initial deployment"]
        registered = run_cli(fresh, "adapter", "register", str(profile), *common)
        self.assertEqual(0, registered[0], registered)
        code, probe, _ = run_cli(fresh, "adapter", "probe", "orbit-planner-v1")
        self.assertEqual((0, True, "NONE"), (code, probe["fleet_binding"]["ok"], probe["state"]))
        code, conformance_plan, _ = run_cli(fresh, "adapter", "conformance", "orbit-planner-v1", "--conformance-id", "first-run", "--plan")
        code, ran, _ = run_cli(fresh, "adapter", "conformance", "orbit-planner-v1", "--conformance-id", "first-run", "--confirm", conformance_plan["payload_sha256"], *common)
        self.assertEqual((0, "CONFORMANT"), (code, ran["status"]))
        code, enable_plan, _ = run_cli(fresh, "adapter", "enable", "orbit-planner-v1", "--plan")
        self.assertEqual(0, run_cli(fresh, "adapter", "enable", "orbit-planner-v1", "--confirm", enable_plan["payload_sha256"], *common)[0])
        self.assertEqual("ENABLED", run_cli(fresh, "adapter", "status", "orbit-planner-v1")[1]["adapters"][0]["state"])

        # add/validate a machine: validation touches nothing, import grants no work, observed readiness makes it eligible.
        manifest = fresh / "remote-a.json"
        manifest.write_text(json.dumps(manifest_object("remote-a", network_zone="vpn-overlay")))
        code, validated, _ = run_cli(fresh, "machine", "validate", "--manifest", str(manifest))
        self.assertEqual((0, "VALID"), (code, validated["status"]))
        code, imported, _ = run_cli(fresh, "machine", "import", "--manifest", str(manifest), *common)
        self.assertEqual(0, code, imported)
        code, machines, _ = run_cli(fresh, "machine", "list")
        self.assertEqual(0, code)
        self.assertIn("remote-a", json.dumps(machines))
        self.root = fresh
        self.controller = self._open()
        self.controller.machine_adapter = self.adapter
        self.assertEqual(4, len(self.controller.refresh_machine_readiness("remote-a")["observations"]))
        self.controller.register_machine_capability(machine_id="remote-a", capability_id="remote-runner@remote-a", endpoint_id="local-primary", runtime_adapter="omp-acp")
        code, readiness, _ = run_cli(fresh, "machine", "readiness", "--machine-id", "remote-a", "--json")
        self.assertEqual(0, code)
        for line in readiness["lines"]:
            self.assertTrue(line["message"] and line["remediation"], line)

        # run initial work on the local runtime (fake pane layer): submit, dispatch, then read it back in plain language.
        self.controller.add_task(task_id="first-work", repository_id=REPOSITORY, objective="first bounded change", risk_class="LOW")
        self.controller.refresh_capabilities()
        self.controller.refresh_ready()
        self.prefer("local")
        receipt = self.controller.dispatch_task("first-work")
        self.assertEqual(("local", "RUNNING"), (self.one("SELECT machine_id FROM leases WHERE task_id='first-work'")["machine_id"], self.one("SELECT state FROM tasks WHERE task_id='first-work'")["state"]))
        self.assertEqual("first-work", receipt["task_id"])

        # understand the result: status, trace, and doctor all give a reason and a concrete next step.
        code, status, stderr = run_cli(fresh, "status")
        self.assertEqual((0, True), (code, status["read_only"]))
        self.assertEqual(CURRENT_SCHEMA_VERSION, status["database_schema_version"])
        self.assertEqual("ok", status["database_integrity"])
        self.assertEqual({"RUNNING": 1}, status["tasks"])
        for item in status["operator"]["items"]:
            self.assertTrue(item["reason"] and item["next_action"].startswith("forgecommand "), item)
        code, trace, _ = run_cli(fresh, "trace", "first-work")
        self.assertEqual(0, code)
        self.assertEqual("HEALTHY", trace["operator_state"]["state"])
        self.assertTrue(trace["operator_state"]["reason"] and trace["operator_state"]["next_action"], trace["operator_state"])
        self.assertIn("TASK_CREATED", [event["event_type"] for event in trace["audit_events"]])
        code, doctor, _ = run_cli(fresh, "doctor", "--json")
        self.assertIn(code, (0, 1))
        for check in doctor["checks"]:
            self.assertTrue(check["reason"], check)
            if check["status"] != "HEALTHY":
                self.assertTrue(check["remediation"], check)
        print("\n[scenario 5] new deployment: init=%s health=ok adapter=ENABLED machine=remote-a first-work=%s operator=%s"
              % (applied["status"], "RUNNING", status["operator"]["state"]))


def assert_plain(case: unittest.TestCase, text: str, *must_mention: str) -> None:
    """A diagnosis a person can act on: non-empty, no traceback or internal frames, and it names the concrete thing to do."""
    case.assertTrue(text and text.strip(), "empty diagnosis")
    for forbidden in ("Traceback", "File \"", "sqlite3.", "KeyError", "AttributeError", "TypeError"):
        case.assertNotIn(forbidden, text)
    for phrase in must_mention:
        case.assertIn(phrase.lower(), text.lower())


class Troubleshooting(FinalWorld):
    """Scenario 6: representative failures, each diagnosed in plain language with a concrete next action."""

    def test_unreachable_machine(self) -> None:
        self.build_topology()
        self.adapter.disconnect("remote-a")
        with self.assertRaises(ConductorError) as caught:
            self.controller.refresh_machine_readiness("remote-a")
        assert_plain(self, str(caught.exception), "remote-a", "could not be contacted")
        # Once the machine reports itself unreachable, the readiness view explains it and says what to do.
        self.adapter.reconnect("remote-a")
        self.adapter.readiness_outcomes["remote-a"] = "NOT_READY"
        self.controller.refresh_machine_readiness("remote-a")
        code, report, _ = run_cli(self.root, "machine", "readiness", "--machine-id", "remote-a", "--json")
        self.assertEqual(0, code)
        not_ready = [line for line in report["lines"] if line["status"] == "not ready"]
        self.assertTrue(not_ready, report)
        for line in not_ready:
            assert_plain(self, line["message"] + " " + line["remediation"])
            self.assertNotEqual("No action needed.", line["remediation"])
        # Work that was running there waits and then asks for a person, with a command, never silently restarting.
        task_id, receipt = self.dispatch_on("remote-b", "troubleshoot-unreachable")
        self.adapter.disconnect("remote-b")
        self.expire_machine("remote-b")
        self.controller.reconcile_remote_machines()
        row = self.one("SELECT state,updated_at FROM tasks WHERE task_id=?", (task_id,))
        self.assertEqual("RECONCILE_PENDING", row["state"])
        waiting = classify_task(task_id, row["state"], row["updated_at"])
        later = classify_task(task_id, row["state"], row["updated_at"], now=datetime.now(UTC) + timedelta(hours=1))
        self.assertEqual(("WAITING", "NEEDS_OPERATOR_ACTION"), (waiting["state"], later["state"]))
        for item in (waiting, later):
            assert_plain(self, item["reason"] + " " + item["next_action"], "forgecommand")

    def test_missing_runtime_adapter(self) -> None:
        # A machine that declares no usable runtime is excluded with a named reason, never guessed at.
        with self.assertRaises(ConductorError) as refused:
            self.onboard("remote-a", runtime_adapter_ids=["some-other-runtime"])
        assert_plain(self, str(refused.exception), "remote-a", "does not declare runtime adapter")
        self.onboard("remote-a")
        # A newer manifest version drops the runtime.  (Re-importing the *earlier* identical manifest would be ignored as a duplicate.)
        self.onboard("remote-a", capability=False, runtime_adapter_ids=["some-other-runtime"], display_name="Remote A without omp-acp")
        self.onboard("remote-b")
        self.controller.refresh_capabilities()
        task_id = self.plan_task("needs-omp-acp")
        self.assertEqual(("runtime_adapter_missing",), self.eligibility(task_id)["remote-runner@remote-a"])
        # With no installed remote adapter at all, dispatch refuses before starting anything and says why.
        self.controller.machine_adapter = None
        self.prefer("remote-b")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(task_id)
        assert_plain(self, str(caught.exception), "no installed remote runtime adapter", "nothing was started")
        self.assertEqual([], self.claims())
        code, report, _ = run_cli(self.root, "machine", "readiness", "--machine-id", "remote-b", "--json")
        adapter_line = next(line for line in report["lines"] if line["category"] == "runtime adapter")
        self.assertEqual("not ready", adapter_line["status"])
        assert_plain(self, adapter_line["message"] + " " + adapter_line["remediation"], "install")

    def test_bad_configuration_is_refused_with_the_command_to_fix_it(self) -> None:
        self.onboard("remote-a")
        # An invalid capacity file is refused when it is imported, and never stored: new claims go on under the pools already in force.
        bad = self.root / "bad-capacity.json"
        bad.write_text(json.dumps({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "bad",
                                   "pools": [{"pool_id": "p", "selector": {}, "group_by": [], "limit": -3, "unit": "slots", "on_unknown": "refuse"}]}))
        code, refused, _ = run_cli(self.root, "policy", "import", str(bad), "--yes")
        self.assertEqual(1, code)
        assert_plain(self, refused["error"]["message"], "would not be valid", "never stored", "nothing was changed")
        code, status, _ = run_cli(self.root, "status")
        self.assertEqual([], [item for item in status["operator"]["items"] if item["subject"] == "health:capacity_policy"], "the pools in force are valid, so Status has nothing to say about them")
        self.dispatch_on("remote-a", "still-dispatched")
        # An unknown key in a repository policy profile that was imported as it was (a file from before the upgrade) is refused rather than ignored, where it is used.
        profile = self.controller._repository_policy_profile(REPOSITORY)
        policy_helpers.change_policies(self.controller.db, lambda body: body["profiles"][profile].__setitem__("workers_can_push_typo", True), strict=False)
        code, refused, _ = run_cli(self.root, "policy", "explain", "--repository", REPOSITORY)
        self.assertEqual(1, code)
        assert_plain(self, refused["error"]["message"], "workers_can_push_typo", "forgecommand policy import policies.json", "no new work is claimed")
        code, listing, _ = run_cli(self.root, "policy", "show")
        invalid = [item for item in listing["policy_profiles"] if item["status"] == "INVALID"]
        self.assertEqual([profile], [item["policy_profile"] for item in invalid])
        assert_plain(self, invalid[0]["reason"], "unknown key")

    def test_capacity_exhaustion_says_what_is_full_and_how_to_raise_it(self) -> None:
        self.onboard("remote-a")
        self.set_capacity_policy({"pool_id": "one-slot", "selector": {}, "group_by": [], "limit": 1, "unit": "slots", "on_unknown": "refuse"})
        self.dispatch_on("remote-a", "occupant")
        waiting = self.plan_task("waiting-for-capacity")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(waiting)
        assert_plain(self, str(caught.exception), "capacity_pool_exhausted:one-slot", "1 of 1", "raise the limit")
        code, shown, _ = run_cli(self.root, "capacity", "show")
        self.assertEqual("VALID", shown["state"])
        group = shown["pools"][0]["groups"][0]
        self.assertEqual((1, 1, 0), (group["used"], group["limit"], group["available"]))
        # The refused task stays safely READY: nothing was claimed, started, or lost.
        row = self.one("SELECT state FROM tasks WHERE task_id=?", (waiting,))
        self.assertEqual("READY", row["state"])
        item = classify_task(waiting, row["state"], utc_now())
        assert_plain(self, item["reason"] + " " + item["next_action"], "forgecommand")


class ProviderAuthenticationFailure(AdapterWorld):
    """Scenario 6 (provider auth): a provider that rejects its credentials is recorded by class, never by its error text."""

    adapters = {"denied": ("denied-assistant-v1", "capability-one", "endpoint-one", "qualification-one", "acme-cloud", "orbit-7", "orbit-build-1",
                           "planner", "denied-auth-cli", "DENIED", "denied-auth-v1")}

    def write_allowlist(self, entries: list[dict[str, object]]) -> None:
        # The pinned module is this scenario's own mock, not the shared one the base class would name.
        entry = allowlist_entry("denied-auth-v1", "denied-auth-cli", "DENIED", module="tests.final_validation_adapters",
                                sha=module_sha256(REPO / "tests" / "final_validation_adapters.py"))
        super().write_allowlist([entry])

    def test_auth_failure_is_classified_diagnosed_and_leaks_nothing(self) -> None:
        from forgecommand.adapter_ledger import AdapterEvidenceLedger
        from forgecommand.assistant_invocations import AssistantInvocationRunner
        from forgecommand.failures import FailureClass, RetryAction, RetryPolicy
        from tests.final_validation_adapters import AUTH_CANARY
        from tests.test_adapter_lifecycle import intent_for

        self.prove("denied")
        self.enable("denied")
        selection = self.lifecycle.select("planner")
        registry = self.lifecycle.registry
        runner = AssistantInvocationRunner(AdapterEvidenceLedger(self.db, registry), registry=registry, profile_registry=registry)
        request = {"fixture": "auth-denied"}
        result = runner.run(profile=selection.profile, intent=intent_for(selection.profile, request, kind="PLANNER", key="auth"), request=request,
                            actor="operator-one", reason="provider rejected the credential")
        self.assertEqual(("FAILED", FailureClass.AUTHENTICATION_UNAVAILABLE.value), (result.event_type, result.failure_class))
        # The durable record carries the class only: not the provider's message, and not the key it echoed.
        for path in (self.settings.database,):
            self.assertNotIn(AUTH_CANARY.encode(), Path(path).read_bytes())
        # The existing retry policy turns that class into a plain decision that needs a person, never a silent retry loop.
        decision = RetryPolicy(json.loads((REPO / "config" / "retry-policy.json").read_text())).decide(
            result.failure_class, prior_retry_count=0, risk_class="LOW", now=datetime.now(UTC))
        self.assertEqual((RetryAction.APPROVAL_REQUIRED, True), (decision.action, decision.approval_required))
        assert_plain(self, decision.reason, "operator approval")


class ProductDefectRegressions(FinalWorld):
    """Defects found by this validation, with the minimal fixes in src/forgecommand pinned by regression tests."""

    def test_cancelling_a_task_whose_dispatch_was_refused_before_launch(self) -> None:
        # Found by scenario 1: a capacity refusal leaves a CREATED attempt with no lease/worker/worktree/runner;
        # cancel_task used to raise TypeError on the missing worktree path and strand the task in CANCEL_REQUESTED.
        self.onboard("remote-a")
        self.set_capacity_policy({"pool_id": "closed", "selector": {}, "group_by": [], "limit": 0, "unit": "slots", "on_unknown": "refuse"})
        task_id = self.plan_task("refused-then-cancelled")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:closed"):
            self.controller.dispatch_task(task_id)
        self.assertEqual("CREATED", self.one("SELECT status FROM attempts WHERE task_id=?", (task_id,))["status"])
        result = self.controller.cancel_task(task_id)
        self.assertEqual((TaskState.CANCELED, False), (result["state"], result["worktree_preserved"]))
        self.assertEqual("CANCELED", self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])
        self.assertEqual("CANCELED", self.one("SELECT status FROM attempts WHERE task_id=?", (task_id,))["status"])
        self.assertEqual([], self.claims() + self.claims("RELEASED"))
        self.assertTrue(self.controller.cancel_task(task_id)["idempotent_replay"])

    def test_repeated_readiness_observation_in_the_same_second_is_idempotent(self) -> None:
        # Found by scenario 6: identical evidence recorded twice in one second raised a raw sqlite3.IntegrityError.
        self.onboard("remote-a")
        for _ in range(3):  # a rapid operator refresh never surfaces a database error
            self.assertEqual(4, len(self.controller.refresh_machine_readiness("remote-a")["observations"]))
        moment = datetime.now(UTC).replace(microsecond=0)
        arguments = dict(observed_at=moment, stale_after=moment + timedelta(minutes=5), evidence={"fake": True}, actor="controller")
        first = self.controller.machines.record_observation("remote-a", "REACHABILITY", "NOT_READY", **arguments)
        again = self.controller.machines.record_observation("remote-a", "REACHABILITY", "NOT_READY", **arguments)
        self.assertEqual((False, True, first["observation_id"]), (first["idempotent"], again["idempotent"], again["observation_id"]))
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM machine_readiness_observations WHERE observed_at=? AND outcome='NOT_READY'", (moment.isoformat(timespec="seconds"),))[0][0])
        # An identical observation that is no longer the latest is refused plainly rather than silently kept as "latest".
        self.controller.machines.record_observation("remote-a", "REACHABILITY", "READY", **{**arguments, "evidence": {"fake": True, "n": 1}})
        with self.assertRaisesRegex(ConductorError, "no longer the latest"):
            self.controller.machines.record_observation("remote-a", "REACHABILITY", "NOT_READY", **arguments)


def snapshot_rows(path: Path) -> dict[str, tuple[tuple[str, ...], list[tuple]]]:
    """Every table's column names and rows, read straight from the SQLite file (read-only)."""
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
        tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        result = {}
        for table in tables:
            columns = tuple(row[1] for row in connection.execute(f"PRAGMA table_info({table})"))
            rows = connection.execute(f"SELECT {','.join(columns)} FROM {table}").fetchall()
            result[table] = (columns, sorted(rows, key=repr))
        return result


class UpgradeFromPriorState(FinalWorld):
    """Scenario 7: a schema-30 file shaped like the installed one (real work history) upgrades with every prior row intact."""

    def test_schema_30_state_upgrades_preserving_rows_and_ledgers(self) -> None:
        controller = self.controller
        self.build_topology()
        self.integrate_remote("remote-a", "history")                    # attempts, results, review, simulated integration, audit chain
        controller.add_task(task_id="local-running", repository_id=REPOSITORY, objective="local history", risk_class="LOW")
        controller.add_task(task_id="local-queued", repository_id=REPOSITORY, objective="queued history", risk_class="LOW")
        controller.refresh_capabilities(); controller.refresh_ready(); self.prefer("local")
        controller.dispatch_task("local-running")
        service, principal = self.intent_service()
        self.assertEqual("SUCCEEDED", service.submit(principal, service.new_envelope("repository.pause", REPOSITORY))["outcome"])
        database = Path(controller.settings.database)
        with closing(sqlite3.connect(database)) as connection:       # a genuine older file: remove exactly what every schema after30 added
            drop_schema31_objects(connection)
            connection.execute("PRAGMA user_version=30")
            for key in ("paused", "workers_drain"):
                connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,'true','now') ON CONFLICT(key) DO UPDATE SET value='true'", (key,))
            connection.commit()
        before = snapshot_rows(database)
        counts = {table: len(rows) for table, (_columns, rows) in before.items()}
        for table, minimum in (("tasks", 3), ("attempts", 2), ("leases", 2), ("workers", 2), ("worktrees", 2), ("integration_jobs", 1), ("audit_events", 30), ("repositories", 1)):
            self.assertGreaterEqual(counts[table], minimum, table)
        for table in ("machine_manifest_imports", "result_transfers", "review_decisions", "controller_intents", "upgrade_records", "runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES):
            self.assertNotIn(table, before, f"{table} must not exist in a schema-30 file")

        code, plan, _ = run_cli(self.root, "upgrade", "plan")
        self.assertEqual((0, 30, CURRENT_SCHEMA_VERSION, "UPGRADE_REQUIRED"), (code, plan["current_schema"], plan["target_schema"], plan["status"]))
        code, refused, _ = run_cli(self.root, "upgrade", "apply", "--confirm", "0" * 64)
        self.assertEqual(4, code)  # exit 4 = confirmation required (FR-37 table)
        assert_plain(self, refused["error"]["message"], "confirmation is required")
        self.assertEqual(before, snapshot_rows(database), "a refused upgrade changes nothing")
        code, applied, _ = run_cli(self.root, "upgrade", "apply", "--confirm", plan["plan_digest"])
        self.assertEqual((0, "APPLIED", 30, CURRENT_SCHEMA_VERSION), (code, applied["status"], applied["from_schema"], applied["to_schema"]), applied)

        after = snapshot_rows(database)
        for table, (columns, rows) in before.items():
            self.assertIn(table, after, table)
            kept = [tuple(row) for row in sorted(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True).execute(f"SELECT {','.join(columns)} FROM {table}").fetchall(), key=repr)]
            if table == "audit_events":  # append-only: the upgrade adds its own row; no prior row may change or vanish
                self.assertEqual(set(rows), set(kept) & set(rows), "audit_events: every prior row survives unchanged")
                self.assertEqual(len(rows) + 1, len(kept))
            else:
                self.assertEqual(rows, kept, f"{table}: every prior row survives unchanged")
        for table in ("runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES):
            self.assertEqual([], after[table][1], f"{table}: upgrading historical work invents no question or cloud authority")
        self.assertEqual({"upgrade_records": 1, "backup_records": 1}, {name: len(after[name][1]) for name in ("upgrade_records", "backup_records")})
        self.assertEqual(CURRENT_SCHEMA_VERSION, sqlite3.connect(database).execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual("ok", sqlite3.connect(database).execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual([], sqlite3.connect(database).execute("PRAGMA foreign_key_check").fetchall())
        # The safety backup taken before migrating verifies and is schema 30.
        code, verified, _ = run_cli(self.root, "backup", "verify", applied["backup"])
        self.assertEqual((0, True, 30), (code, verified["verified"], verified["schema_version"]))
        # Ledgers are intact and the new immutability guarantees now cover the old audit history.
        with self.assertRaises(sqlite3.DatabaseError):
            with closing(sqlite3.connect(database)) as connection:
                connection.execute("UPDATE audit_events SET reason='rewritten' WHERE audit_id=1")
        self.assertEqual(counts["audit_events"] + 1, len(after["audit_events"][1]), "only the upgrade's own audit row was appended")
        # status and the controller itself work on the upgraded file.
        code, status, _ = run_cli(self.root, "status")
        self.assertEqual((0, CURRENT_SCHEMA_VERSION, "ok"), (code, status["database_schema_version"], status["database_integrity"]))
        self.assertEqual(counts["tasks"], sum(status["tasks"].values()))
        reopened = Controller.from_root(self.root)
        self.assertTrue(reopened._metadata_flag("paused"))
        self.assertEqual(counts["tasks"], reopened.db.query("SELECT COUNT(*) FROM tasks")[0][0])
        print(f"\n[scenario 7] schema 30 -> {CURRENT_SCHEMA_VERSION}: %d tables, %d rows preserved byte-for-byte; audit %d -> %d" % (
            len(before), sum(counts.values()), counts["audit_events"], len(after["audit_events"][1])))


class BackupRestoreDrill(FinalWorld):
    """Scenario 8: backup -> verify -> total loss -> restore into a new root -> reconcile -> healthy -> work proceeds."""

    def test_backup_loss_restore_reconcile_and_resume(self) -> None:
        controller = self.controller
        self.build_topology()
        self.integrate_remote("remote-a", "drill")
        controller.add_task(task_id="drill-local", repository_id=REPOSITORY, objective="running when the host was lost", risk_class="LOW")
        controller.refresh_capabilities(); controller.refresh_ready(); self.prefer("local")
        controller.dispatch_task("drill-local")
        original_tasks = {row["task_id"]: row["state"] for row in controller.db.query("SELECT task_id,state FROM tasks")}
        original_audit = controller.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        offsite = Path(self.temp.name) / "offsite"

        code, created, _ = run_cli(self.root, "backup", "create", "--dest", str(offsite), "--include-config")
        self.assertEqual(0, code, created)
        code, verified, _ = run_cli(self.root, "backup", "verify", created["backup"])
        self.assertEqual((0, True, CURRENT_SCHEMA_VERSION), (code, verified["verified"], verified["schema_version"]))

        shutil.rmtree(self.root)                                      # simulated total loss of the controller host's state
        self.assertFalse(self.root.exists())
        replacement = Path(self.temp.name) / "replacement-root"
        # The lost host's backup key is gone with it, so the backup cannot be authenticated here: the operator supplies the
        # manifest SHA-256 recorded at backup time (FR-15; M7-DATA DATA-04: it proves every file, the database SHA-256 proves only the database), and without it nothing is restored.
        code, plan, _ = run_cli(replacement, "restore", "plan", "--from", created["backup"], "--into", str(replacement), "--expected-sha256", created["manifest_sha256"])
        self.assertEqual((0, True, False), (code, plan["starts_emergency_stopped"], plan["will_migrate"]), plan)
        self.assertFalse(plan["authentication"]["authenticated"])
        self.assertIn("authenticated", plan["authentication_warning"])
        self.assertTrue(plan["next"])
        code, wrong, _ = run_cli(replacement, "restore", "apply", "--from", created["backup"], "--into", str(replacement), "--confirm", "0" * 64, "--expected-sha256", created["manifest_sha256"])
        self.assertEqual(4, code)  # exit 4 = confirmation required (FR-37 table)
        self.assertFalse(replacement.exists(), "a refused restore creates nothing")
        code, unproven, _ = run_cli(replacement, "restore", "apply", "--from", created["backup"], "--into", str(replacement), "--confirm", plan["plan_digest"])
        self.assertEqual(4, code, unproven)
        self.assertFalse(replacement.exists(), "an unauthenticated restore without the operator's SHA-256 creates nothing")
        code, restored, _ = run_cli(replacement, "restore", "apply", "--from", created["backup"], "--into", str(replacement), "--confirm", plan["plan_digest"], "--expected-sha256", created["manifest_sha256"])
        self.assertEqual((0, True), (code, restored["emergency_stop"]), restored)

        # healthy: the probe, status, and the preserved history agree with the original.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(0, cli.main(["--root", str(replacement), "health", "--probe"]))
        self.assertTrue(out.getvalue().startswith(f"ok: schema {CURRENT_SCHEMA_VERSION}"))
        code, status, _ = run_cli(replacement, "status")
        self.assertEqual((0, True), (code, status["emergency_stop"]))
        stop_item = next(item for item in status["operator"]["items"] if item["subject"] == "health:emergency_stop")
        self.assertEqual(("BLOCKED", f"forgecommand clear-emergency-stop {oc.reason_argument('clear')}"), (stop_item["state"], stop_item["next_action"]))
        self.root = replacement
        restored_controller = self._open()
        restored_controller.machine_adapter = self.adapter
        self.controller = restored_controller
        self.assertEqual(original_tasks, {row["task_id"]: row["state"] for row in restored_controller.db.query("SELECT task_id,state FROM tasks")})
        # reconcile: recovery runs against the empty replacement host without error and never invents work or acceptance.
        outcome = restored_controller.recover()
        self.assertIsInstance(outcome, dict)
        self.assertEqual([], restored_controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('TASK_ACCEPTED','ATTEMPT_ACCEPTED')"))
        self.assertTrue(restored_controller.db.query("SELECT 1 FROM audit_events WHERE event_type='RESTORE_APPLIED'"))
        self.assertGreaterEqual(restored_controller.db.query("SELECT COUNT(*) FROM audit_events")[0][0], original_audit)
        # emergency stop blocks new work until a person clears it through an intent.
        restored_controller.add_task(task_id="after-restore", repository_id=REPOSITORY, objective="first work on the replacement", risk_class="LOW")
        restored_controller.refresh_capabilities(); restored_controller.refresh_ready()
        with self.assertRaises(ConductorError):
            restored_controller.dispatch_task("after-restore")
        self.assertIn(restored_controller.db.query("SELECT state FROM tasks WHERE task_id='after-restore'")[0]["state"], ("QUEUED", "READY"))
        self.assertEqual([], restored_controller.db.query("SELECT 1 FROM leases WHERE task_id='after-restore'"))
        service, principal = self.intent_service()
        cleared = service.submit(principal, service.new_envelope("controller.clear_emergency_stop", "controller", {"reason": "restore verified against the backup manifest"}, precondition_digest=service.precondition_digest("controller.clear_emergency_stop", "controller")))
        self.assertEqual("SUCCEEDED", cleared["outcome"], cleared)
        self.assertFalse(restored_controller._metadata_flag("emergency_stop"))
        restored_controller.refresh_ready()
        receipt = restored_controller.dispatch_task("after-restore")
        self.assertEqual("RUNNING", restored_controller.db.query("SELECT state FROM tasks WHERE task_id='after-restore'")[0]["state"])
        self.assertTrue(str(receipt["worktree_path"]).startswith(str(replacement)), "new work lives in the replacement root")
        code, status, _ = run_cli(replacement, "status")
        self.assertEqual((0, False), (code, status["emergency_stop"]))
        print("\n[scenario 8] backup -> verify -> loss -> restore -> recover -> stop cleared -> new work RUNNING (%d tasks preserved)" % len(original_tasks))


class SecuritySweep(FinalWorld):
    """Scenario 10: the simplified workflows above never bypass authentication, authorization, policy, or secret protection."""

    CANARIES = ("CANARY-CONFIG-SECRET-4417", "CANARY-OBJECTIVE-PROMPT-8820", "CANARY-AUDIT-REASON-1936", "CANARY-ENV-VALUE-6071")

    def test_automation_token_cannot_approve_or_publish(self) -> None:
        self.controller.add_task(task_id="sec-task", repository_id=REPOSITORY, objective="guarded work", risk_class="LOW")
        service, _local = self.intent_service()
        tokens = OperatorTokens(self.controller.db)
        issued = tokens.issue(principal_id="ci-robot", kind="automation", scopes=["task:review", "publication:approve", "read"], expires_in_seconds=600, actor="admin")
        robot = tokens.authenticate("Bearer " + issued["token"])
        for envelope in (service.new_envelope("task.approve", "sec-task", {"reason": "automation approving itself"}),
                         service.new_envelope("publication.approve_local", "a" * 64, {"plan": {"plan_digest": "a" * 64}, "confirm": "a" * 64, "reason": "automation publishing"}),
                         service.new_envelope("publication.attest", "intent-1", {"attestation": "pushed", "reason": "automation attesting"})):
            with self.subTest(envelope["intent_type"]), self.assertRaisesRegex(IntentForbidden, "human"):
                service.submit(robot, envelope)
        with self.assertRaises(IntentInvalid):
            service.submit(robot, service.new_envelope("publish", "sec-task"))   # there is no publish intent at all
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('TASK_APPROVED','PUBLICATION_APPROVED')"))
        self.assertEqual("QUEUED", self.one("SELECT state FROM tasks WHERE task_id='sec-task'")["state"])
        self.assertGreaterEqual(len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='INTENT_REFUSED'")), 3, "every refusal is itself audited")
        # An expired or revoked token authenticates as nothing.
        tokens.revoke(issued["token_id"], actor="admin", reason="drill")
        with self.assertRaises(IntentAuthenticationError):
            tokens.authenticate("Bearer " + issued["token"])

    def test_loopback_api_refuses_every_write(self) -> None:
        handler_type = make_handler(str(self.controller.db.path))
        before = (self.controller.db.query("SELECT COUNT(*) FROM audit_events")[0][0], self.controller.db.query("SELECT COUNT(*) FROM tasks")[0][0])
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"):
            handler = object.__new__(handler_type)
            handler.path = "/api/v1/intents"
            handler.wfile = io.BytesIO()
            response: dict[str, Any] = {"status": None, "headers": {}}
            handler.send_response = lambda status, response=response: response.update(status=status)
            handler.send_header = lambda name, value, response=response: response["headers"].update({name: value})
            handler.end_headers = lambda: None
            getattr(handler, f"do_{method}")()
            self.assertEqual(405, response["status"], method)
            self.assertEqual("GET, HEAD", response["headers"]["Allow"], method)
        self.assertEqual(before, (self.controller.db.query("SELECT COUNT(*) FROM audit_events")[0][0], self.controller.db.query("SELECT COUNT(*) FROM tasks")[0][0]))

    def test_gc_refuses_without_the_plan_digest_and_restore_refuses_a_non_empty_target(self) -> None:
        settings = self.controller.settings
        for confirm in (None, "", "0" * 64):
            with self.subTest(confirm=confirm), self.assertRaises(ConfigurationError) as caught:
                retention.apply_gc(settings, confirm=confirm)
            assert_plain(self, str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM cleanup_ledger"), "a refused gc records and deletes nothing")
        created = backups.create_backup(settings, include_config=True, dest_dir=Path(self.temp.name) / "sec-backups")
        occupied = Path(self.temp.name) / "occupied"
        occupied.mkdir()
        (occupied / "keep.txt").write_text("existing operator data")
        with self.assertRaisesRegex(ConfigurationError, "not empty"):
            backups.restore_plan(created["backup"], occupied)
        with self.assertRaises(ConfigurationError):
            backups.restore_apply(created["backup"], occupied, confirm="0" * 64)
        self.assertEqual(["keep.txt"], sorted(item.name for item in occupied.iterdir()), "the occupied target was not touched")

    def test_shadow_mode_blocks_every_remote_action(self) -> None:
        self.assertEqual("SHADOW", self.controller.settings.rollout_mode)
        for action in ("publish", "push", "merge", "force-push"):
            with self.subTest(action), self.assertRaisesRegex(ConductorError, "disabled in SHADOW mode"):
                self.controller.remote_action(action, "any-task")
        service, _principal = self.intent_service()
        self.assertTrue(all(not name.startswith(("remote", "publish.")) and name != "publish" for name in service.specs))

    def test_diagnostic_bundle_leaks_no_canary_from_the_scenario_data(self) -> None:
        self.build_topology()
        flow = self.integrate_remote("remote-a", "canary-flow")
        config = self.root / "config" / "controller.json"
        body = json.loads(config.read_text())
        body["api_token"] = self.CANARIES[0]
        config.write_text(json.dumps(body))
        self.controller.add_task(task_id="canary-task", repository_id=REPOSITORY, objective=self.CANARIES[1], risk_class="LOW")
        with self.controller.db.transaction() as connection:
            self.controller.db.audit(connection, actor="drill", event_type="CANARY_EVENT", reason=self.CANARIES[2], controller_version="v", policy_version="p",
                                     task_id=flow["task_id"], details={"note": self.CANARIES[2], "password": "hunter2-canary"})
        tokens = OperatorTokens(self.controller.db)
        token = tokens.issue(principal_id="canary-user", kind="human", scopes=["read"], expires_in_seconds=600, actor="admin")["token"]
        out = Path(self.temp.name) / "bundle.tar"
        with patch.dict(os.environ, {"FORGECOMMAND_CANARY": self.CANARIES[3]}):
            code, result, _ = run_cli(self.root, "diagnose", "bundle", "--out", str(out))
        self.assertEqual(0, code, result)
        data = out.read_bytes()
        for canary in (*self.CANARIES, token, "hunter2-canary"):
            self.assertNotIn(canary.encode(), data, canary)
        with tarfile.open(out) as archive:
            for member in archive.getmembers():
                self.assertNotIn(token.encode(), archive.extractfile(member).read(), member.name)
        self.assertLessEqual(len(data), MAX_BUNDLE_BYTES)
        self.assertEqual(0o600, out.stat().st_mode & 0o777)


class OperatorStateRegressions(FinalWorld):
    """Operator-state repairs found by this validation: machine readiness rollup and visible capacity refusals."""

    def items(self) -> dict[str, dict]:
        code, status, _ = run_cli(self.root, "status")
        self.assertEqual(0, code)
        return {item["subject"]: item for item in status["operator"]["items"]}

    def test_machine_health_follows_fresh_readiness(self) -> None:
        self.assertNotIn("health:machines", self.items(), "local-only installs are unchanged")
        self.build_topology()
        self.assertNotIn("health:machines", self.items(), "fresh READY remotes are healthy, not permanently degraded")
        past = datetime.now(UTC) - timedelta(hours=2)
        for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
            self.controller.machines.record_observation("remote-b", category, "READY", observed_at=past, stale_after=past + timedelta(minutes=5), actor="controller")
        item = self.items()["health:machines"]
        self.assertEqual("DEGRADED", item["state"])
        self.assertIn("remote-b", item["reason"])
        self.assertNotIn("remote-a", item["reason"])
        self.assertEqual("forgecommand machine readiness --machine-id remote-b", item["next_action"])
        self.adapter.readiness_outcomes["remote-b"] = "NOT_READY"
        self.controller.refresh_machine_readiness("remote-b")
        item = self.items()["health:machines"]
        self.assertEqual(("DEGRADED", True), (item["state"], "not ready" in item["reason"] and "remote-b" in item["reason"]))
        recovered = datetime.now(UTC) - timedelta(seconds=30)
        for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
            self.controller.machines.record_observation("remote-b", category, "READY", observed_at=recovered, stale_after=recovered + timedelta(minutes=5), actor="controller")
        self.assertNotIn("health:machines", self.items())

    def test_a_capacity_refused_ready_task_says_why(self) -> None:
        self.onboard("remote-a", configured_concurrency=1)
        self.set_capacity_policy({"pool_id": "one-slot", "selector": {"global": ["all"]}, "group_by": [], "limit": 1, "unit": "slots", "on_unknown": "refuse"})
        self.dispatch_on("remote-a", "occupant")
        waiting = self.plan_task("refused-by-pool")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:one-slot"):
            self.controller.dispatch_task(waiting)
        events = self.controller.db.query("SELECT outcome_class,details_json,attempt_id FROM audit_events WHERE event_type='DISPATCH_REFUSED_CAPACITY' AND task_id=?", (waiting,))
        self.assertEqual(1, len(events))
        self.assertEqual(("DEFERRED", {"code": "capacity_pool_exhausted", "pool": "one-slot"}), (events[0]["outcome_class"], json.loads(events[0]["details_json"])))
        item = self.items()[f"task:{waiting}"]
        self.assertEqual(("BLOCKED", "forgecommand capacity show"), (item["state"], item["next_action"]))
        self.assertIn("one-slot", item["reason"])
        # The machine ceiling is named the same way (selection normally routes around a full machine, so exercise the recorder directly).
        self.controller._record_capacity_refusal(waiting, "machine 'remote-a' cannot take this work (machine_capacity_exhausted); dispatch refused")
        item = self.items()[f"task:{waiting}"]
        self.assertEqual("BLOCKED", item["state"])
        self.assertIn("remote-a", item["reason"])
        # A later successful claim supersedes the refusal: capacity frees, the task runs, and nothing stale is shown.
        self.controller._release_capability_claim(self.claims()[0]["attempt_id"], reason="occupant finished")
        self.controller.dispatch_task(waiting)
        self.assertNotIn(f"task:{waiting}", {key for key, value in self.items().items() if value["state"] == "BLOCKED"})

    LIVE_SELECTION = "no eligible capability for planned task {task}: omp-acp:local-runner: capacity_exhausted; remote-runner@remote-a: machine_capacity_exhausted,stale"

    def test_selection_time_capacity_exhaustion_is_recorded_once_and_blocks(self) -> None:
        task = self.plan_task("selection-capacity")
        message = self.LIVE_SELECTION.format(task=task)
        for _ in range(3):  # the serve loop retries every tick; the audit trail records the refusal once
            self.controller._record_capacity_refusal(task, message)
        events = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='DISPATCH_REFUSED_CAPACITY' AND task_id=?", (task,))
        self.assertEqual([{"code": "capacity_exhausted", "capability": "omp-acp:local-runner"}], [json.loads(row["details_json"]) for row in events])
        item = self.items()[f"task:{task}"]
        self.assertEqual(("BLOCKED", "forgecommand capacity show"), (item["state"], item["next_action"]))
        self.assertIn("'local-runner'", item["reason"])   # ECO-D-252: an operator line names the endpoint, never the adapter prefix
        self.assertNotIn("omp-acp:", item["reason"])

    def test_serve_dispatch_records_a_persistent_refusal_once_per_reason(self) -> None:
        task = self.plan_task("never-dispatchable")
        reason = "ACP dispatch requires an explicit immutable plan read scope token=sk-ant-api03-" + "A" * 40
        with patch.object(self.controller, "dispatch_task", side_effect=ConductorError(reason)):
            for _ in range(3):
                receipts = self.controller.dispatch_ready()
        self.assertIn(("DISPATCH_FAILED", task), [(item["state"], item["task_id"]) for item in receipts])
        events = self.controller.db.query("SELECT details_json,outcome_class,reason FROM audit_events WHERE event_type='DISPATCH_DEFERRED' AND task_id=?", (task,))
        self.assertEqual(1, len(events), "identical refusals are not re-recorded")
        body = json.loads(events[0]["details_json"])
        self.assertEqual("dispatch_refused", body["code"])
        self.assertIn("explicit immutable plan read scope", body["reason"])
        self.assertNotIn("sk-ant-api03", events[0]["details_json"])
        self.assertLessEqual(len(body["reason"]), 300)
        self.assertEqual("DEFERRED", events[0]["outcome_class"])
        item = self.items()[f"task:{task}"]
        self.assertEqual(("NEEDS_OPERATOR_ACTION", f"forgecommand task show {task}"), (item["state"], item["next_action"]))
        self.assertIn("explicit immutable plan read scope", item["reason"])
        with patch.object(self.controller, "dispatch_task", side_effect=ConductorError("a different refusal")):
            self.controller.dispatch_ready()
        self.assertEqual(2, self.controller.db.query("SELECT COUNT(*) n FROM audit_events WHERE event_type='DISPATCH_DEFERRED' AND task_id=?", (task,))[0]["n"])

    def test_classify_task_names_a_deferral_and_prefers_capacity(self) -> None:
        deferral = {"code": "dispatch_refused", "reason": "ACP dispatch requires an explicit immutable plan read scope"}
        item = classify_task("t1", "READY", dispatch_deferral=deferral)
        self.assertEqual(("NEEDS_OPERATOR_ACTION", "forgecommand task show t1"), (item["state"], item["next_action"]))
        self.assertIn("read scope", item["reason"])
        both = classify_task("t1", "READY", capacity_refusal={"code": "capacity_exhausted", "capability": "c1"}, dispatch_deferral=deferral)
        self.assertEqual("BLOCKED", both["state"])


if __name__ == "__main__":
    unittest.main()
