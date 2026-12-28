"""Shared world for the FC-27.2 tests (no tests of its own): a real controller on a throwaway root, one registered repository, a local stand-in for the assessment service
(``tests.fixtures.fake_testsecurity``, 127.0.0.1 only), one enabled assessment connection that names a stored key bound to ``localhost``, and helpers that take a task with assessment steps to a
verified candidate through the controller's own code (the worker is the test itself: it commits a file in the attempt's working copy and the controller ingests, verifies and moves it on).

Nothing here reaches a real service, the live controller database, a runtime or the network beyond 127.0.0.1.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

from forgecommand.assessment_runs import AssessmentRunService
from forgecommand.contracts import TaskBrief
from forgecommand.orchestration import PlanSpec
from forgecommand.packets import atomic_write_json
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.settings_store import ASSESSMENTS, SettingsStore
from forgecommand.states import TaskState
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE, TARGET_TWO, FakeTestSecurity
from tests.test_controller import ControllerTests

REPOSITORY = "example/forgecommand"
CONNECTION = "assess-one"
PROFILE = "quick-scan"
CONFIG = {"tool_configs": [{"tool_id": fake.TOOL_ONE, "config": {"scan_timeout_minutes": 5}}]}


class Clock:
    """A clock a test moves by hand (it starts at the real time, because a person's retry stamps its event with the real time)."""

    def __init__(self) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def policy_with_gate(controller: Any, gate: dict[str, Any] | None) -> None:
    """Write the gate into the repository's policy profile (test data preparation: the profile is data in the policy body and its stored projection)."""
    profile = controller._repository_policy_profile(REPOSITORY)
    body = controller.policy_body
    if gate is None:
        body["profiles"][profile].pop("assessment_gate", None)
    else:
        body["profiles"][profile]["assessment_gate"] = gate
    with controller.db.transaction() as connection:
        connection.execute("UPDATE policy_profiles SET body_json=? WHERE policy_id=?", (json.dumps(body["profiles"][profile], sort_keys=True), profile))


class AssessmentWorld:
    """Mixin for a ``unittest.TestCase``: call ``build_world()`` from ``setUp``."""

    def build_world(self, **service_options: Any) -> None:
        self.controller_tests = ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.controller_tests.setUp()
        self.addCleanup(self.controller_tests.tearDown)
        self.controller = self.controller_tests.controller
        self.db = self.controller.db
        self.settings = self.controller.settings
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.clock = Clock()
        self.server = FakeTestSecurity(severity_counts={"HIGH": 1, "LOW": 1})
        self.addCleanup(self.server.stop)
        self.keys = self.controller.job_routes().keys()
        self.keys.add("ts-key", source="encrypted", hosts=["localhost"], value=KEY, actor="alex", entered_via="command-line", presence="workstation")
        self.store = SettingsStore(self.db)
        self.register_connection()
        options = dict(poll_seconds=0.0, client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]}, clock=self.clock, start_thread=lambda call: call())
        options.update(service_options)
        self.service = AssessmentRunService(lambda: self.controller, **options)
        self.controller._assessment_runs = self.service

    # ---- settings
    def entry(self, **over: Any) -> dict[str, Any]:
        return {"id": CONNECTION, "name": "Assessment one", "owner": "local:uid:0", "scope": "deployment", "url": self.server.url(host="localhost"), "auth_key": "ts-key",
                "targets": [TARGET_ONE, TARGET_TWO], "profiles": [{"name": PROFILE, "config": CONFIG}, {"name": "deep-scan", "config": {"tool_configs": [{"tool_id": fake.TOOL_TWO, "config": {}}]}}],
                "status": "enabled", **over}

    def register_connection(self, **over: Any) -> None:
        record = self.store.current()
        entry = self.entry(**over)
        others = [item for item in record.assessment_connections if item["id"] != entry["id"]]
        self.store.change({ASSESSMENTS: [*others, entry]}, based_on=record.version, actor="Alex", reason="a test", may_remove_lock=False)

    def set_connection_status(self, status: str) -> None:
        self.register_connection(status=status)

    # ---- plans and attempts
    def plan_spec(self, brief: TaskBrief, assessments: list[dict[str, str]] | None, *, path: str = "feature.txt") -> PlanSpec:
        node: dict[str, Any] = {
            "node_id": "change", "task_type": "implementation", "title": "change one bounded file", "objective": brief.goal, "dependencies": [], "read_scope": [path], "write_scope": [path],
            "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": [], "required_inputs": ["brief"],
            "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "bounded candidate"}]}
        if assessments is not None:
            node["assessments"] = assessments
        return PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "example-planner", "brief_digest": brief.digest, "repository_id": brief.repository_id, "nodes": [node]})

    def submit(self, assessments: list[dict[str, str]] | None, *, task_id: str = "assess-change", path: str = "feature.txt") -> dict[str, Any]:
        """Confirm a one-node plan (with these steps) and dispatch its task; returns the dispatch receipt (with ``task_id`` and ``attempt_id``)."""
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())
        brief = TaskBrief.legacy(task_id=task_id, repository_id=REPOSITORY, objective="change one bounded file", write_scope=[path], checks=[], created_at=datetime.now(UTC).isoformat(),
                                 submitter_identity="example-planner")
        submitted = self.controller.submit_objective(
            brief, risk_class="LOW", plan_spec=self.plan_spec(brief, assessments, path=path),
            structured_invocation={"request_digest": "a" * 64, "output_digest": "b" * 64, "mode": "LOCAL_ONLY", "planner_identity": "example-planner", "model_identity": "example-model", "fallback_from": None})
        self.plan_id = submitted["plan_id"]
        task = self.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (self.plan_id,))[0]["task_id"]
        self.task_id = task
        return self.dispatch(task)

    def dispatch(self, task_id: str) -> dict[str, Any]:
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        return self.controller.dispatch_task(task_id)

    def verified(self, receipt: dict[str, Any], *, path: str = "feature.txt", content: str = "VALUE = 1\n", ready: bool = True) -> str:
        """The worker commits a file, the controller ingests and verifies the result; with ``ready`` the task is then moved on to READY_FOR_INTEGRATION (the review step is not under test).  Returns the candidate sha."""
        file_path, packet, _worktree, sha = self.controller_tests.commit_candidate(receipt, path, content)
        atomic_write_json(file_path, packet)
        self.controller.ingest_result(file_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        assert outcome["outcome"] in {"AUTOMATED_REVIEW", "READY_FOR_INTEGRATION"}, outcome
        if ready and self.state(receipt["task_id"]) != TaskState.READY_FOR_INTEGRATION:
            # The attempt's own PASS review is recorded (test data), since integration takes a reviewed change only with a review of that attempt (REL-01).
            with self.db.transaction() as connection:
                plan_id = connection.execute("SELECT plan_id FROM plan_nodes WHERE task_id=?", (receipt["task_id"],)).fetchone()[0]
                base = connection.execute("SELECT base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)).fetchone()[0]
                connection.execute("INSERT INTO automated_reviews(review_id,schema_version,plan_id,task_id,attempt_id,base_sha,candidate_sha,executor_model_identity,request_digest,decision,status,created_at) "
                                   "VALUES(?,'1.0',?,?,?,?,?,'x','d','PASS','PASS','2026-10-22T09:00:00+00:00')",
                                   (f"review-{receipt['attempt_id']}", plan_id, receipt["task_id"], receipt["attempt_id"], base, sha))
            self.controller.transition(receipt["task_id"], TaskState.READY_FOR_INTEGRATION, actor="controller", reason="a test moves the verified change on")
        return sha

    def state(self, task_id: str | None = None) -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id or self.task_id,))[0]["state"]

    # ---- the service
    def cycle(self, times: int = 1) -> None:
        """One maintenance round of the assessment phase (run inline), ``times`` times."""
        from forgecommand.service import apply_assessment_gate
        for _ in range(times):
            self.service.run_pending(background=False)
            apply_assessment_gate(self.controller)

    def events(self, task_id: str | None = None, attempt_id: str | None = None) -> list[Any]:
        sql, params = "SELECT * FROM assessment_run_events WHERE task_id=?", [task_id or self.task_id]
        if attempt_id:
            sql, params = sql + " AND attempt_id=?", [*params, attempt_id]
        return self.db.query(sql + " ORDER BY event_id", tuple(params))

    def event_names(self, task_id: str | None = None, attempt_id: str | None = None, position: int | None = None) -> list[str]:
        return [row["event"] for row in self.events(task_id, attempt_id) if position is None or row["position"] == position]

    def run_to_end(self, limit: int = 12) -> None:
        for _ in range(limit):
            self.cycle()
            if not self.service.pending():
                return
        raise AssertionError("the assessment steps did not finish in time")

    STEP = {"connection": CONNECTION, "profile": PROFILE, "target": TARGET_ONE}
