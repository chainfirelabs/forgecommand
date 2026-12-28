"""RC-E3 proof: each part of an environment runs on a second machine through the real worker.

The result comes home through the transfer and is judged from what the transfer stored.
A qualified stand-in reviewer passes each part, and the part then waits for a person.
A part whose check fails is repaired as a new attempt on another machine.
Each test prints what it saw at each step as one RC-E3-RECORD line.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from forgecommand import model_change
from forgecommand.controller import Controller
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.environment_preview import authority_export, inspect, preview
from forgecommand.remote_packet import ENV_PACKET, ENVIRONMENT_DROP, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_SEND
from forgecommand.worker.config import WorkerConfig, load_config
from forgecommand.worker.runner import WorkerRunner
from tests.check_sandbox_double import passthrough_check_argv
from tests.environment_advance_fixture import CATALOG, CATALOG_DIGEST, MODEL_IDENTITY, SERVED_MODEL_ID, EnvironmentAdvanceFixture
from tests.test_machine_dispatch import REPOSITORY
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
FIRST = "machine-b"
SECOND = "machine-c"
SUCCESSOR = "example/forgecommand-successor"
RECORD: dict[str, list[dict[str, Any]]] = {}
NO_RESULT_FILE = AssertionError("no local result file is read")


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)


class EnvironmentWorld(E2EWorld):
    """The real-worker world, opened with a controller that has an environment Fleet's endpoint, two repositories and their checks."""

    activate_eligible_fleet = vars(EnvironmentAdvanceFixture)["_activate_eligible_fleet"]      # (the environment tests' Fleet activation, borrowed as is)

    def _open(self) -> Controller:
        self.controller_root = self.root
        controller_path = self.root / "config" / "controller.json"
        body = json.loads(controller_path.read_text())
        endpoint = {
            "endpoint_id": "endpoint-one", "url": "http://127.0.0.1:8001", "harness": "harness-one", "model_identity": MODEL_IDENTITY,
            "served_model_id": SERVED_MODEL_ID, "model_roles": ["implementation"], "context_capacity": 262144, "supports_developer_role": True,
            "supports_multiple_system_messages": True, "max_output_tokens": 4096, "slots": 1, "capability_tier": "terra", "cost_rank": 1,
            "max_risk": "HIGH", "optional": True, "provider": "example-provider", "build": "build-1", "catalog_digest": CATALOG_DIGEST,
            "config_digest": "b" * 64, "harness_digest": "b" * 64, "resource_profile": "local",
        }
        # (the stand-in reviewer is written to the file too, the same as the Fleet fixture's in-memory one, so a settings reload keeps its tier)
        review = dict(endpoint, endpoint_id="endpoint-review", model_identity="example-provider/reviewer", served_model_id="reviewer", model_roles=["review"],
                      capability_tier="sol", cost_rank=2, build="review-build", resource_profile="review-local")
        body["inference_primary_endpoint_id"] = "endpoint-one"
        body["inference_endpoints"] = {"schema_version": "1.2", "endpoints": [endpoint, review]}
        controller_path.write_text(json.dumps(body))
        self.successor_repo = Path(self.temp.name) / "successor-repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.successor_repo)], check=True)
        git(self.successor_repo, "config", "user.name", "Test")
        git(self.successor_repo, "config", "user.email", "test@example.invalid")
        for repository, value in ((self.repo, "root"), (self.successor_repo, "successor")):
            (repository / "src").mkdir(exist_ok=True)
            (repository / "src" / "fixture.py").write_text(f"value = {value!r}\n")
            git(repository, "add", "src/fixture.py")
            git(repository, "commit", "-qm", f"{value} fixture")
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        second = json.loads(json.dumps(registry["repositories"][REPOSITORY]))
        second.update({"local_checkout": str(self.successor_repo), "default_branch": "main"})
        second["environment"] = {"member_id": "forgecommand-successor", "scopes": ["forgecommand-successor/src/**"], "checks": ["forgecommand-successor/controller"]}
        registry["repositories"][REPOSITORY]["environment"] = {"member_id": "forgecommand", "scopes": ["forgecommand/src/**"], "checks": ["forgecommand/controller"]}
        registry["repositories"][SUCCESSOR] = second
        registry_path.write_text(json.dumps(registry))
        policies_path = self.root / "config" / "policies.json"
        policies = json.loads(policies_path.read_text())
        for name in (REPOSITORY, SUCCESSOR):
            policies["check_catalog"]["checks"][f"{name}/controller"] = {"argv": ["/usr/bin/python3", "-m", "compileall", "src"], "repository": name}
        policies_path.write_text(json.dumps(policies))
        controller = super()._open()
        # (the machine fixture swaps in the pane transport for its routing tests; the environment reviewer's capability is named by the shipped ACP one)
        controller.settings = replace(controller.settings, omp_execution_transport="acp")
        controller.end_check_seams = model_change.Seams(fetch=lambda *args, **kwargs: CATALOG)
        return controller

    def worker_config(self) -> WorkerConfig:
        """The worker serves the one model the environment's Fleet qualified."""
        config = super().worker_config()
        return replace(config, endpoints=(replace(config.endpoints[0], model_identity=MODEL_IDENTITY),))

    def setUp(self) -> None:
        super().setUp()
        self.failing_checks = False

        def argv(command: str, worktree: Path) -> list[str]:
            return passthrough_check_argv("exit 1" if self.failing_checks else command, worktree)
        check_patch = patch("forgecommand.verification.check_argv_factory", argv)
        check_patch.start()
        self.addCleanup(check_patch.stop)
        self.controller.environment_review_runner = Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})

    # ---- machines
    def bring_up(self, machine: str) -> None:
        """Enrol, approve and start one more worker with its own state folder, and wait until its machine test job has passed."""
        self.worker_root = Path(self.temp.name) / f"worker-state-{machine}"
        self.enroll_worker(machine)
        self.controller.approve_machine(machine, actor="operator", admin=True, trust_zone="managed", repositories=[REPOSITORY, SUCCESSOR], concurrency=1)
        runner = WorkerRunner(load_config(self.worker_root), quick_self_test=True)
        thread = threading.Thread(target=runner.run_forever, daemon=True)
        thread.start()

        def stop() -> None:
            runner.stop()
            for job in list(runner.jobs.values()):
                job.release_requested.set()
            thread.join(timeout=30)
            for job in list(runner.jobs.values()):
                job.stop_requested.set()
                job.thread.join(timeout=10)
        self.addCleanup(stop)
        self.wait(lambda: self.controller.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (machine,))[0]["state"] == "APPROVED", message=f"the test job of {machine}")

    def set_machine(self, machine: str, *, available: bool) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET availability=?,dispatchable=? WHERE machine_id=?", ("AVAILABLE" if available else "UNAVAILABLE", int(available), machine))

    def wait(self, until, *, seconds: float = 150.0, message: str, execution_id: str | None = None, launch: bool = True) -> None:
        """The controller's machine work, one pass at a time, without the tick's local capability refresh (nothing serves the stand-in endpoints)."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.controller.reconcile_worker_machines()
            self.controller.reconcile_remote_machines()
            self.controller.advance_verifications()
            self.controller.advance_environment_checks()
            if execution_id is not None:
                self.controller.environment_advance(execution_id, _allow_launch=launch)
            if until():
                return
            time.sleep(0.4)
        self.fail(f"timed out waiting for {message}")

    # ---- the environment
    def start_environment(self, machines: tuple[str, ...]) -> tuple[str, list[Any]]:
        """Queue a two part environment, bring the machines up, activate the Fleet, and leave only the first machine for the parts."""
        authority = self.controller.environment_authority_export()
        authority_path = Path(self.temp.name) / "authority.json"
        authority_path.write_text(json.dumps(authority))
        _entries, policy, _digest = authority_export(authority)
        policy_path = Path(self.temp.name) / "environment-policy.json"
        policy_path.write_text(json.dumps(policy))
        prepared = preview(inspect([self.repo, self.successor_repo], registry_path=authority_path, policy_path=policy_path), policy_path=policy_path)
        self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="prepare")
        saga_id = self.controller.db.query("SELECT saga_id FROM environment_sagas")[0]["saga_id"]
        execution_id = self.controller.execute_environment_saga(saga_id, actor="operator", reason="execute")["execution_id"]
        for machine in machines:
            self.bring_up(machine)       # (approving a machine reloads the settings, so the Fleet is activated after it)
        self.activate_eligible_fleet(reviewer=True, agent_tool=self.qualified_tool(), unchecked_dispatch_grade=True)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE capability_id='omp-acp:endpoint-one'")
        for machine in machines[1:]:
            self.set_machine(machine, available=False)
        parts = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND task_id IS NOT NULL ORDER BY node_id", (execution_id,))
        self.assertEqual(2, len(parts))
        return execution_id, parts

    def task(self, task_id: str) -> str:
        return str(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def events(self, execution_id: str, event_type: str) -> list[Any]:
        return self.controller.db.query("SELECT * FROM environment_execution_events WHERE execution_id=? AND event_type=? ORDER BY rowid", (execution_id, event_type))

    def seen(self, label: str, task_id: str) -> dict[str, Any]:
        """What the controller holds for each attempt of one part right now; nothing secret is read."""
        db = self.controller.db
        row: dict[str, Any] = {"task_state": self.task(task_id), "attempts": []}
        for attempt in db.query("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,)):
            verification = json.loads(attempt["verification_json"]) if attempt["verification_json"] else {}
            row["attempts"].append({
                "attempt_number": attempt["attempt_number"],
                "verification": verification.get("status"),
                "capability": [(claim["capability_id"], claim["state"]) for claim in db.query("SELECT capability_id,state FROM capability_claims WHERE attempt_id=?", (attempt["attempt_id"],))],
                "job": [(job["machine_id"], job["kind"], job["state"]) for job in db.query("SELECT machine_id,kind,state FROM worker_jobs WHERE attempt_id=?", (attempt["attempt_id"],))],
                "transfer": [item["state"] for item in db.query("SELECT state FROM result_transfers WHERE attempt_id=?", (attempt["attempt_id"],))],
                "review": [(item["capability_id"], item["decision"]) for item in db.query("SELECT capability_id,decision FROM environment_review_invocations WHERE attempt_id=?", (attempt["attempt_id"],))],
                "result_stored": bool(attempt["result_packet_json"]),
                "local_result_file": Path(attempt["result_path"]).exists(),
            })
        RECORD.setdefault(label, []).append(row)
        return row


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class EnvironmentProofTests(EnvironmentWorld):
    def assert_part_done_on(self, execution_id: str, part: Any, machine: str, label: str) -> dict[str, Any]:
        """One part ran once on ``machine``, came home through the transfer, passed review and waits for a person."""
        db = self.controller.db
        seen = self.seen(label, part["task_id"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", seen["task_state"])
        final = seen["attempts"][-1]
        self.assertEqual([(machine, "STEP", "FINISHED")], final["job"])
        self.assertEqual([(f"omp-acp:endpoint-one@{machine}", "RELEASED")], final["capability"])
        self.assertEqual(["VERIFIED"], final["transfer"])
        self.assertEqual("VERIFIED", final["verification"])
        self.assertTrue(final["result_stored"], "the transfer stored the result")
        self.assertFalse(final["local_result_file"], "no local result file")
        attempt = db.query("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number DESC", (part["task_id"],))[0]
        # (the transfer re-created the candidate in a controller-owned worktree, which the checks verified)
        state, path = tuple(db.query("SELECT state,worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0])
        self.assertEqual("VERIFIED", state)
        self.assertTrue(Path(path).is_relative_to(self.root), path)
        self.assertEqual(["PASSED"], [row["decision"] for row in db.query("SELECT decision FROM environment_review_invocations WHERE attempt_id=?", (attempt["attempt_id"],))])
        self.assertEqual([attempt["attempt_id"]], [row["attempt_id"] for row in db.query("SELECT attempt_id FROM environment_execution_events WHERE execution_id=? AND node_id=? AND event_type='NODE_VERIFIED_CHANGED'", (execution_id, part["node_id"]))])
        return seen

    def test_a_two_part_environment_runs_each_part_on_a_second_machine_and_judges_the_stored_transfer(self) -> None:
        execution_id, parts = self.start_environment((FIRST,))
        with patch.object(self.controller, "ingest_result", side_effect=NO_RESULT_FILE):
            self.wait(lambda: all(self.task(part["task_id"]) == "HUMAN_APPROVAL_REQUIRED" for part in parts), message="both parts to wait for a person", execution_id=execution_id)
        for index, part in enumerate(parts, 1):
            seen = self.assert_part_done_on(execution_id, part, FIRST, f"A part {index}")
            self.assertEqual(1, len(seen["attempts"]))
            staged = {row["name"] for row in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id IN (SELECT job_id FROM worker_jobs WHERE task_id=?)", (part["task_id"],))}
            self.assertLessEqual({"packet", "bundle"}, staged, "the part was sent to the machine as inputs")
        self.assertEqual(2, len(self.events(execution_id, "REVIEW_PASSED")))
        self.assertEqual(2, len(self.events(execution_id, "NODE_VERIFIED_CHANGED")))
        self.assertEqual(2, len(self.events(execution_id, "HUMAN_APPROVAL_REQUIRED")))
        # the end state holds: one more pass appends nothing, and the ledger still reads
        before = [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events WHERE execution_id=? ORDER BY rowid", (execution_id,))]
        self.controller.environment_advance(execution_id, _allow_launch=False)
        self.assertEqual(before, [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events WHERE execution_id=? ORDER BY rowid", (execution_id,))])
        RECORD["A ledger"] = [{"state": status["state"], "parts": sorted(part["state"] for part in status["nodes"])} for status in (self.controller.environment_execution_status(execution_id),)]
        print("RC-E3-RECORD", json.dumps(RECORD, sort_keys=True, default=str))

    def test_a_part_that_fails_its_check_is_repaired_on_another_machine(self) -> None:
        execution_id, parts = self.start_environment((FIRST, SECOND))
        part = parts[0]
        self.controller.environment_advance(execution_id)
        self.assertEqual([FIRST], [row["machine_id"] for row in self.controller.db.query("SELECT machine_id FROM worker_jobs WHERE kind='STEP'")])
        self.failing_checks = True
        db = self.controller.db
        with patch.object(self.controller, "ingest_result", side_effect=NO_RESULT_FILE):
            self.wait(lambda: bool(self.events(execution_id, "REPAIR_GRANTED")), message="the repair to be granted", execution_id=execution_id, launch=False)
            failed = self.seen("B first attempt failed", part["task_id"])
            self.assertEqual(1, len(failed["attempts"]))
            self.assertEqual([(FIRST, "STEP", "FINISHED")], failed["attempts"][0]["job"])
            self.assertEqual(["VERIFIED"], failed["attempts"][0]["transfer"], "its result came home before the check failed it")
            self.set_machine(FIRST, available=False)      # the repair has to go to the other machine
            self.set_machine(SECOND, available=True)
            self.failing_checks = False
            self.wait(lambda: all(self.task(item["task_id"]) == "HUMAN_APPROVAL_REQUIRED" for item in parts), message="both parts to wait for a person", execution_id=execution_id)
        repaired = self.assert_part_done_on(execution_id, part, SECOND, "B repaired part")
        self.assertEqual(2, len(repaired["attempts"]))
        first, second = db.query("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number", (part["task_id"],))
        self.assertEqual([(FIRST, "STEP", "FINISHED")], repaired["attempts"][0]["job"])
        self.assertNotEqual(first["attempt_id"], second["attempt_id"])
        # new staging for the new attempt, and the same binding rules
        staged = db.query("SELECT job_id,machine_id FROM worker_jobs WHERE task_id=? ORDER BY offered_at", (part["task_id"],))
        self.assertEqual([FIRST, SECOND], [row["machine_id"] for row in staged])
        self.assertNotEqual(staged[0]["job_id"], staged[1]["job_id"])
        sent = json.loads(second["task_packet_json"])
        self.assertEqual(second["attempt_id"], sent["attempt_id"])
        self.assertEqual(first["attempt_id"], sent["environment_repair_feedback"]["prior_attempt_id"])
        allowed = set(ENVIRONMENT_SEND[ENV_PACKET]) | set(ENVIRONMENT_MANAGED_ONLY[ENV_PACKET]) | set(ENVIRONMENT_REWRITE[ENV_PACKET])
        self.assertLessEqual(set(sent), allowed | {"environment_description_note"})
        self.assertFalse(set(sent) & set(ENVIRONMENT_DROP[ENV_PACKET]))
        bindings = {row["attempt_id"]: row["task_packet_digest"] for row in db.query("SELECT attempt_id,task_packet_digest FROM environment_attempt_bindings WHERE task_id=?", (part["task_id"],))}
        self.assertEqual({first["attempt_id"], second["attempt_id"]}, set(bindings))
        self.assertEqual(hashlib.sha256(canonical_json_bytes(sent)).hexdigest(), bindings[second["attempt_id"]])
        for table in ("workers", "leases", "runtime_runs", "capability_claims"):
            rows = db.query(f"SELECT machine_id FROM {table} WHERE {'worker_id' if table == 'workers' else 'attempt_id'}=?", (f"worker-{second['attempt_id']}" if table == "workers" else second["attempt_id"],))
            self.assertEqual([SECOND], [row["machine_id"] for row in rows], table)
        self.assertEqual(1, len(self.events(execution_id, "REPAIR_GRANTED")))
        other = self.seen("B other part", parts[1]["task_id"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", other["task_state"])
        print("RC-E3-RECORD", json.dumps(RECORD, sort_keys=True, default=str))
