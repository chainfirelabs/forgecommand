"""FC-21.4 (D-065, request B3): who produced the work, and when.

The result's ``producers`` lists one entry per attempt of the job's tasks, the planner and each reviewer decision, **as the controller recorded them**.  These tests write the records the controller
would have written (workers, leases, worktrees, attempts, an objective plan, review decisions) into a throwaway controller and read them back through the real result route: every identity comes from a
record, a value that was never recorded is ``null``, and nothing is inferred.  The job's ``started_at`` is the first attempt's start and ``completed_at`` is set when the job is final.  Identities
here are neutral placeholders (``example-model-1``, ``example-runtime``).
"""
from __future__ import annotations

import json
import sqlite3
import unittest

from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
from tests import fast_fixtures
from tests.test_external_jobs import JobWorld

START_1, END_1 = "2026-10-20T09:00:00+00:00", "2026-10-20T09:02:00+00:00"
START_2, END_2 = "2026-10-20T09:03:00+00:00", "2026-10-20T09:08:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProducersWorld(JobWorld):
    def raw(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys=OFF")
        return connection

    def worker(self, worker_id: str, *, model: str = "example-model-1", kind: str = "example-runtime", configuration: dict | None = None, machine: str | None = None) -> None:
        connection = self.raw()
        columns = "worker_id,runtime_kind,model_identity,configuration_json,state,created_at" + (",machine_id" if machine else "")
        values: tuple = (worker_id, kind, model, json.dumps(configuration or {}), "RUNNING", START_1, *((machine,) if machine else ()))
        connection.execute(f"INSERT INTO workers({columns}) VALUES({','.join('?' for _ in values)})", values)
        connection.commit()

    def tie(self, attempt_id: str, worker_id: str, *, lease: bool, machine: str | None = None) -> None:
        """The worker of an attempt, through its worktree (and through a lease too when ``lease``, which also names the machine)."""
        connection = self.raw()
        task_id = connection.execute("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()[0]
        connection.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (f"wt-{attempt_id}", "example/forgecommand", task_id, attempt_id, f"agent/{attempt_id}", "a" * 40, f"/nowhere/{attempt_id}", worker_id, "VERIFIED", START_1))
        if lease:
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state,machine_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (f"lease-{attempt_id}", worker_id, task_id, attempt_id, f"wt-{attempt_id}", START_1, END_2, START_1, "RELEASED", machine or "local"))
        connection.commit()

    def decision(self, attempt_id: str, task_id: str, *, mode: str = "CROSS_MODEL", model: str | None = "example-model-2", provider: str | None = "example-provider", adapter: str | None = "example-runtime",
                 machine: str | None = None, verdict: str = "PASS", created: str = END_2) -> None:
        fields = ("decision_id", "plan_id", "task_id", "attempt_id", "policy_id", "policy_digest", "rule_id", "mode", "independence_basis", "reviewer_capability_id", "reviewer_endpoint_id",
                  "reviewer_url_digest", "reviewer_adapter_id", "reviewer_adapter_digest", "reviewer_provider", "reviewer_served_model_id", "reviewer_machine_id", "reviewer_session_id",
                  "executor_session_id", "executor_identity_digest", "reviewer_identity_digest", "request_digest", "output_digest", "evidence_digest", "decision", "failure_class", "escalated", "human_gated")
        body = {name: None for name in fields}
        gated = mode in {"DETERMINISTIC_ONLY", "NO_MODEL_REVIEW"}
        body.update(decision_id=f"rd-{attempt_id}", plan_id="plan", task_id=task_id, attempt_id=attempt_id, policy_id="policy", policy_digest="b" * 64, rule_id="rule", mode=mode,
                    independence_basis="NOT_APPLICABLE" if gated else "LEGACY_IDENTITY", reviewer_adapter_id=None if gated else adapter, reviewer_provider=None if gated else provider,
                    reviewer_served_model_id=None if gated else model, reviewer_machine_id=machine, request_digest="c" * 64, evidence_digest="d" * 64, decision="ESCALATE" if gated else verdict,
                    escalated=1 if gated else 0, human_gated=1 if gated else 0, findings=[], created_at=created)
        columns = [*fields, "created_at"]
        connection = self.raw()
        connection.execute(f"INSERT INTO review_decisions(payload_sha256,payload_json,findings_json,{','.join(columns)}) VALUES(?,?,?,{','.join('?' for _ in columns)})",
                           (payload_sha256(body), canonical_json_bytes(body).decode("utf-8"), "[]", *(body[name] for name in columns)))
        connection.commit()

    def running_job(self) -> tuple[str, str]:
        job_id = self.job()
        (task_id,) = self.tasks(job_id)
        return job_id, task_id

    @staticmethod
    def of(packet: dict, role: str) -> list[dict]:
        return [item for item in packet["producers"] if item["role"] == role]


class AttemptTests(ProducersWorld):
    def test_every_attempt_is_listed_with_the_identity_and_times_the_controller_recorded(self) -> None:
        job_id, task_id = self.running_job()
        first = self.record_attempt(job_id, "a" * 40, None, [], number=1, status="FAILED", started_at=START_1, completed_at=END_1, verified=False)
        second = self.record_attempt(job_id, "a" * 40, None, [], number=2, status="VERIFIED", started_at=START_2, completed_at=END_2, verified=False)
        self.worker("worker-one", model="example-model-1", configuration={"runtime_version": "1.2.3"})
        self.worker("worker-two", model="example-model-3", kind="example-runtime-b", machine="machine-b")
        self.tie(first, "worker-one", lease=False)
        self.tie(second, "worker-two", lease=True, machine="machine-lease")
        entries = self.of(self.result(job_id), "implementation")
        self.assertEqual([(1, first, "worker-one", "example-runtime", "example-model-1", "1.2.3", "local", START_1, END_1, "FAILED"),
                          (2, second, "worker-two", "example-runtime-b", "example-model-3", None, "machine-lease", START_2, END_2, "VERIFIED")],
                         [(item["attempt_number"], item["attempt_id"], item["worker_id"], item["runtime_kind"], item["model_identity"], item["runtime_version"], item["machine_id"], item["started_at"],
                           item["completed_at"], item["outcome"]) for item in entries])
        self.assertEqual({task_id}, {item["task_id"] for item in entries})
        self.assertTrue(all(item["provider"] is None for item in entries))

    def test_an_attempt_whose_identity_was_not_recorded_shows_null_and_nothing_is_guessed(self) -> None:
        job_id, _task = self.running_job()
        bare = self.record_attempt(job_id, "a" * 40, None, [], status="CREATED", started_at=None, completed_at=None, verified=False)      # (no worker, lease or worktree at all)
        (entry,) = self.of(self.result(job_id), "implementation")
        self.assertEqual(bare, entry["attempt_id"])
        for name in ("worker_id", "runtime_kind", "model_identity", "provider", "runtime_version", "machine_id", "started_at", "completed_at"):
            self.assertIsNone(entry[name], name)
        self.assertEqual("CREATED", entry["outcome"])

    def test_a_worker_whose_model_was_recorded_as_unknown_or_blank_shows_null(self) -> None:
        job_id, _task = self.running_job()
        attempt = self.record_attempt(job_id, "a" * 40, None, [], status="RUNNING", verified=False)
        self.worker("worker-blank", model="unknown", configuration={"runtime_version": "  "})
        self.tie(attempt, "worker-blank", lease=False)
        (entry,) = self.of(self.result(job_id), "implementation")
        self.assertEqual(("worker-blank", "example-runtime", None, None), (entry["worker_id"], entry["runtime_kind"], entry["model_identity"], entry["runtime_version"]))

    def test_a_job_with_no_attempt_yet_lists_no_attempt_and_no_start(self) -> None:
        job_id, _task = self.running_job()
        packet = self.result(job_id)
        self.assertEqual([], self.of(packet, "implementation"))
        self.assertEqual((None, None), (packet["started_at"], packet["completed_at"]))

    def test_the_role_is_the_one_the_plan_recorded(self) -> None:
        job_id, task_id = self.running_job()
        self.record_attempt(job_id, "a" * 40, None, [], verified=False)
        self.assertEqual(["implementation"], [item["role"] for item in self.of(self.result(job_id), "implementation")])
        connection = self.raw()
        connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps({"model_role": "documentation"}), task_id))
        connection.commit()
        self.assertEqual(["documentation"], [item["role"] for item in self.result(job_id)["producers"] if item["attempt_id"]])


class PlannerAndReviewerTests(ProducersWorld):
    def test_the_planner_is_listed_from_the_plan_the_controller_saved(self) -> None:
        job_id, _task = self.running_job()
        (planner,) = self.of(self.result(job_id), "planning")
        self.assertEqual("test-planner/1", planner["model_identity"])      # the plan's own planner identity, as recorded
        self.assertTrue(all(planner[name] is None for name in ("task_id", "attempt_id", "attempt_number", "worker_id", "runtime_kind", "started_at", "completed_at")))

    def test_a_reviewer_is_listed_with_the_provider_and_model_it_recorded_and_a_review_that_used_no_model_shows_null(self) -> None:
        job_id, task_id = self.running_job()
        first = self.record_attempt(job_id, "a" * 40, None, [], number=1, verified=False)
        second = self.record_attempt(job_id, "a" * 40, None, [], number=2, verified=False)
        self.decision(first, task_id, model="example-model-2", provider="example-provider", adapter="example-runtime", machine="machine-r", verdict="REWORK")
        self.decision(second, task_id, mode="NO_MODEL_REVIEW", created="2026-10-20T09:09:00+00:00")
        reviews = self.of(self.result(job_id), "review")
        self.assertEqual([("example-model-2", "example-provider", "example-runtime", "machine-r", "REWORK", first), (None, None, None, None, "ESCALATE", second)],
                         [(item["model_identity"], item["provider"], item["runtime_kind"], item["machine_id"], item["outcome"], item["attempt_id"]) for item in reviews])
        self.assertTrue(all(item["worker_id"] is None and item["started_at"] is None for item in reviews))

    def test_the_planner_and_reviewer_entries_do_not_replace_the_attempts(self) -> None:
        job_id, task_id = self.running_job()
        attempt = self.record_attempt(job_id, "a" * 40, None, [], verified=False)
        self.decision(attempt, task_id)
        roles = sorted(item["role"] for item in self.result(job_id)["producers"])
        self.assertEqual(["implementation", "planning", "review"], roles)


class TimingTests(ProducersWorld):
    def test_the_job_starts_with_its_first_attempt_and_completes_when_it_is_final(self) -> None:
        job_id, _task = self.running_job()
        self.record_attempt(job_id, "a" * 40, None, [], number=1, started_at=START_1, completed_at=END_1, status="FAILED", verified=False)
        self.record_attempt(job_id, "a" * 40, None, [], number=2, started_at=START_2, completed_at=None, status="RUNNING", verified=False)
        for shown in (self.status(job_id), self.result(job_id)):
            self.assertEqual((START_1, None), (shown["started_at"], shown["completed_at"]))      # (running: the first attempt's start, not complete)
        self.finish(job_id)
        done = self.status(job_id)
        self.assertEqual("SUCCEEDED", done["status"])
        self.assertEqual(START_1, done["started_at"])
        self.assertEqual(done["updated_at"], done["completed_at"])
        packet = self.result(job_id)
        self.assertEqual((done["started_at"], done["completed_at"]), (packet["started_at"], packet["completed_at"]))

    def test_a_job_that_is_stopping_is_not_complete_until_its_tasks_have_stopped(self) -> None:
        job_id, _task = self.running_job()
        self.record_attempt(job_id, "a" * 40, None, [], started_at=START_1, completed_at=None, status="RUNNING", verified=False)
        outcome = self.service.submit(self.robot, self.service.new_envelope("job.cancel", job_id, {}))
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        for task_id in self.tasks(job_id):
            self.set_state(task_id, "CANCEL_REQUESTED")
        self.assertIsNone(self.status(job_id)["completed_at"])
        for task_id in self.tasks(job_id):
            self.set_state(task_id, "CANCELED")
        shown = self.status(job_id)
        self.assertEqual(("CANCELLED", START_1), (shown["status"], shown["started_at"]))
        self.assertIsNotNone(shown["completed_at"])


if __name__ == "__main__":
    unittest.main()
