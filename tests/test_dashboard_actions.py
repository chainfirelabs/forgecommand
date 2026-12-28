"""Stage 16 (D-022): actions and plain-English work from the dashboard, through the authenticated API.

Service-level: every action goes over HTTP with a token that holds the ``dashboard-actions`` scopes, exactly as the dashboard
sends it (precondition read, then one POST), against a throwaway controller root.  The submit -> plan -> confirm -> dispatch
path runs through the same ``RunService`` the command line uses, with a deterministic planner.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import re
import subprocess
import stat
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import attention, render
from forgecommand.cli import main
from forgecommand.contracts import TaskBrief
from forgecommand.errors import ConductorError
from forgecommand.intents import (
    ACTIONS_PER_MINUTE, DASHBOARD_ACTIONS, IntentService, MAX_NETWORK_BODY_BYTES, SCOPES, TOKEN_PRESETS,
)
from forgecommand.orchestration import PlanSpec
from forgecommand.run import PreparedRun, RunService
from forgecommand.service import CONTENT_SECURITY_POLICY
from forgecommand.structured_agents import Clarification, PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredAgentUnavailable, StructuredPlan
from forgecommand import work_plans
from tests.script_rules import page_script
from tests import fast_fixtures, job_world
from tests.job_world import PairPlannerRouter as PlannerRouter
from tests.intent_world import REPOSITORY
from tests.test_intent_transports import TransportWorld, call
from tests.composed_pages import page_text

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
ACTION_SCOPES = TOKEN_PRESETS["dashboard-actions"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StepClock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class ActionWorld(TransportWorld):
    def setUp(self) -> None:
        super().setUp()
        self.codex, self.local_planner = Mock(), Mock()
        self.codex.complete.side_effect = self.plan_for
        self.local_planner.complete.side_effect = self.plan_for   # a request for a project that does not exist yet is planned locally (it cannot have been granted cloud access)
        self.mono = StepClock()
        self.run_service = RunService(self.controller, router=PlannerRouter(self.codex, self.local_planner))
        self.service = IntentService(
            self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, monotonic=self.mono,
            run_service_provider=lambda: self.run_service, start_thread=lambda work: work(),
        )
        self.dispatched: list[str] = []
        self.controller.dispatch_task = lambda task_id: self.dispatched.append(task_id) or {"task_id": task_id, "state": "RUNNING"}
        self.phone, _ = self.token_principal("phone", "human", *ACTION_SCOPES)
        self.port = self.api()

    # ---- the fake planner
    def plan_for(self, request: object) -> StructuredPlan:
        body = TaskBrief.legacy(
            task_id="dash-plan", repository_id=request.repository_id, objective=request.prompt, write_scope=["docs/**"],
            checks=["python3 -m unittest discover -s tests"], created_at=request.created_at, submitter_identity="planner",
        ).to_object()
        body["context_sources"] = [f"git:{request.base_sha}"]
        brief = TaskBrief.from_object(body)
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "test-planner/1", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER,
            "repository_id": request.repository_id,
            "nodes": [{"node_id": "change", "task_type": "implementation", "title": "Update the docs", "objective": request.prompt, "dependencies": [],
                       "read_scope": ["docs/**"], "write_scope": ["docs/**"], "required_tools": ["read", "edit", "write", "bash"],
                       "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": ["python3 -m unittest discover -s tests"],
                       "required_inputs": ["brief"], "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}]}],
        })
        return StructuredPlan(brief, spec)

    # ---- HTTP helpers, as the dashboard sends them
    def get(self, path: str, token: str | None = None, **headers: str) -> tuple[int, dict, dict]:
        merged = {**self.bearer(token if token is not None else self.phone), **headers} if token != "" else dict(headers)
        status, response_headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=merged)
        return status, response_headers, body

    def post(self, envelope: dict, token: str | None = None, **headers: str) -> tuple[int, dict, dict]:
        merged = {**self.bearer(token if token is not None else self.phone), **headers} if token != "" else dict(headers)
        return self.api_post(self.port, None, envelope, **merged)

    def act(self, intent: str, target: str, params: dict | None = None, token: str | None = None, **headers: str) -> tuple[int, dict, dict]:
        query = f"/api/v1/intents/precondition?type={intent}&target={target}"
        status, _h, reading = self.get(query, token)
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope(intent, target, params or {}, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=reading["precondition_digest"])
        return self.post(envelope, token, **headers)

    def submit_work(self, text: str = "Tidy the docs", token: str | None = None, **params: object) -> dict:
        status, _h, body = self.act("work.submit", "work", {"request": text, **params}, token)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def plan(self, plan_id: str, token: str | None = None) -> dict:
        status, _h, body = self.get(f"/api/v1/work-plans/{plan_id}", token)
        self.assertEqual(200, status, body)
        return body["plan"]

    def wait_for(self, plan_id: str, *statuses: str, timeout: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            plan = self.plan(plan_id)
            if plan["status"] in statuses or time.monotonic() > deadline:
                return plan
            time.sleep(0.05)

    def counts(self) -> tuple[int, int, int]:
        return tuple(self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("tasks", "objective_plans", "run_intents"))  # type: ignore[return-value]

    def set_state(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))


class SessionTests(ActionWorld):
    def test_the_session_names_the_scopes_and_actions_and_never_the_token(self) -> None:
        status, headers, body = self.get("/api/v1/session")
        self.assertEqual(200, status)
        self.assertEqual("phone", body["principal_id"])
        self.assertEqual(sorted(ACTION_SCOPES), body["scopes"])
        self.assertEqual(sorted(DASHBOARD_ACTIONS - {"runtime.declare_ended", "publication.attest", "publication.verify", "publication.approve_local", "adapter.enable", "adapter.disable", "plan.release_high_risk", "adapter.restart"}), body["actions"])      # (R23-HIGH-RISK-HOLD 3b: the plan release is an administrator's, so this account-less token is not offered it; P9-01 B: an admin change, offered to an administrator account only, never to this account-less token; PX-1b: the two publication intents need the publication:approve scope, which a token issued with the dashboard-actions preset does not hold; PX-1f: the two adapter intents need adapter:lifecycle and an administrator session, so a token is not offered them)
        self.assertIn("docs.sync", body["actions"])      # (FC-40.1c4a: the Docs page offers Sync to this session)
        self.assertNotIn(self.phone, json.dumps(body))
        self.assertNotIn(self.phone.split(".")[1], json.dumps(body))
        self.assertNotIn("fct1", json.dumps(body))
        self.assertEqual("no-store", headers["cache-control"])

    def test_a_read_only_token_sees_no_actions_and_an_automation_token_no_human_decisions(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        robot, _ = self.token_principal("robot", "automation", "read", *ACTION_SCOPES)
        self.assertNotIn("docs.sync", self.get("/api/v1/session", reader)[2]["actions"])      # (FC-40.1c4a: a reader is never offered Sync)
        self.assertEqual(["ui.layout.reset", "ui.layout.save"], self.get("/api/v1/session", reader)[2]["actions"])      # (FC-22.2: only where this person put the nodes of the Agent Map, which changes no work; nothing else)
        offered = self.get("/api/v1/session", robot)[2]["actions"]
        self.assertNotIn("task.approve", offered)
        self.assertNotIn("work.submit", offered)
        self.assertNotIn("controller.clear_emergency_stop", offered)
        self.assertIn("task.cancel", offered)
        self.assertNotIn("ui.layout.save", offered)      # (FC-22.2: a saved layout is a person's own, so an automation session is not offered either layout action)
        self.assertNotIn("ui.layout.reset", offered)

    def test_the_session_needs_a_token_with_the_read_scope(self) -> None:
        self.assertEqual(401, self.get("/api/v1/session", "")[0])
        writer, _ = self.token_principal("writer", "human", "control:switch")
        self.assertEqual(403, self.get("/api/v1/session", writer)[0])

    def test_the_read_only_loopback_api_has_no_session_or_action_reads(self) -> None:
        from http.server import ThreadingHTTPServer
        from forgecommand.service import BackgroundServer, make_handler
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "loopback").start().stop)
        for path in ("/api/v1/session", "/api/v1/attention", "/api/v1/work-plans", "/api/v1/capabilities/projects", "/api/v1/capabilities/deployment", "/api/v1/work-projects/pj-0123456789abcdef/activity", "/api/v1/tasks/T1/capabilities", "/api/v1/agent-map", "/api/v1/ui-layouts?page=agent-map", "/agent-map", "/assets/agent-map.js", "/assets/agent-map.css"):      # (FC-22.1, FC-22.2, FC-20.6 and FC-31.3: the skill and tool-connection reads, the capability registry, a project's activity, the Agent Map and its saved layout are for a signed-in dashboard only)
            with self.subTest(path):
                self.assertEqual(404, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)[0])
        self.assertNotEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks/T1/diff")[0])
        self.assertEqual(405, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/intents", body={})[0])


class EveryActionTests(ActionWorld):
    def test_approve_reject_retry_and_cancel_work_over_http(self) -> None:
        self.ready_for_review("T1", "T2")
        self.set_state("T3", "REWORK")
        status, _h, body = self.act("task.approve", "T1", {"reason": "reviewed the summary"})
        self.assertEqual((200, {"approve": "T1"}), (status, body["result"]), body)
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))
        status, _h, body = self.act("task.reject", "T2", {"reason": "needs rework"})
        self.assertEqual((200, {"reject": "T2"}), (status, body["result"]), body)
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T2'")[0]["state"])  # (a reject with attempts left is queued again at once, HO-WEB-15)
        status, _h, body = self.act("task.retry", "T3", {"reason": "try again"})
        self.assertEqual((200, {"retry": "T3"}), (status, body["result"]), body)
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T3'")[0]["state"])
        status, _h, body = self.act("task.cancel", "T4", {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn(self.db.query("SELECT state FROM tasks WHERE task_id='T4'")[0]["state"], {"CANCELED", "CANCEL_REQUESTED"})

    def test_every_controller_switch_works_and_clearing_the_stop_needs_a_reason(self) -> None:
        for intent, flag, expected in (("controller.pause", "paused", True), ("controller.resume", "paused", False),
                                       ("controller.drain", "workers_drain", True), ("controller.undrain", "workers_drain", False),
                                       ("controller.emergency_stop", "emergency_stop", True)):
            with self.subTest(intent):
                status, _h, body = self.act(intent, "controller")
                self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
                self.assertEqual(expected, self.flag(flag))
        status, _h, body = self.act("controller.clear_emergency_stop", "controller", {})
        self.assertEqual((400, "invalid_intent"), (status, body["error"]))
        self.assertTrue(self.flag("emergency_stop"))
        status, _h, body = self.act("controller.clear_emergency_stop", "controller", {"reason": "the disk is fine now"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertFalse(self.flag("emergency_stop"))

    def test_a_replayed_request_repeats_nothing(self) -> None:
        self.ready_for_review("T1")
        reading = self.get("/api/v1/intents/precondition?type=task.approve&target=T1")[2]
        envelope = self.service.new_envelope("task.approve", "T1", {"reason": "once"}, idempotency_key="ui-replay-1", precondition_digest=reading["precondition_digest"])
        first = self.post(envelope)
        again = self.post(envelope)
        self.assertEqual((200, 200, True), (first[0], again[0], again[2]["idempotent_replay"]))
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))


class RefusalTests(ActionWorld):
    def test_wrong_scope_and_automation_are_refused_and_change_nothing(self) -> None:
        pause_only, _ = self.token_principal("pause-only", "human", "read", "control:switch")
        robot, _ = self.token_principal("robot", "automation", "read", *ACTION_SCOPES)
        self.ready_for_review("T1")
        self.assertEqual(403, self.act("task.cancel", "T4", None, pause_only)[0])
        self.assertEqual(403, self.act("work.submit", "work", {"request": "x"}, pause_only)[0])
        status, _h, body = self.act("task.approve", "T1", {"reason": "robot"}, robot)
        self.assertEqual(403, status)
        self.assertIn("human", body["message"])
        status, _h, body = self.act("work.submit", "work", {"request": "robot work"}, robot)
        self.assertEqual(403, status)
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], os.listdir(work_plans.plans_root(self.controller.settings)) if work_plans.plans_root(self.controller.settings).exists() else [])

    def test_a_stale_precondition_is_refused_with_412(self) -> None:
        self.ready_for_review("T1")
        reading = self.get("/api/v1/intents/precondition?type=task.approve&target=T1")[2]
        self.set_state("T1", "REWORK")
        envelope = self.service.new_envelope("task.approve", "T1", {"reason": "late"}, precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope)
        self.assertEqual((412, "precondition_failed"), (status, body["error"]))
        self.assertIn("changed since", body["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))

    def test_a_human_decision_without_a_precondition_is_refused(self) -> None:
        self.ready_for_review("T1")
        status, _h, body = self.post(self.service.new_envelope("task.approve", "T1", {"reason": "blind"}))
        self.assertEqual((400, "invalid_intent"), (status, body["error"]))
        self.assertIn("precondition_digest", body["message"])

    def test_a_cross_origin_post_is_refused_and_the_same_origin_is_accepted(self) -> None:
        self.assertEqual(403, self.act("controller.pause", "controller", None, None, Origin="https://evil.example")[0])
        self.assertFalse(self.flag("paused"))
        self.assertEqual(403, self.act("controller.pause", "controller", None, None, Origin="null")[0])
        self.assertEqual(200, self.act("controller.pause", "controller", None, None, Origin=f"http://127.0.0.1:{self.port}")[0])
        self.assertTrue(self.flag("paused"))

    def test_a_wrong_host_header_is_refused(self) -> None:
        status, _h, _b = self.act("controller.pause", "controller", None, None, Host="attacker.example:80")
        self.assertEqual(400, status)
        self.assertFalse(self.flag("paused"))

    def test_the_request_body_is_bounded_to_sixteen_kib_for_a_token(self) -> None:
        self.assertEqual(16 * 1024, MAX_NETWORK_BODY_BYTES)
        big = self.service.new_envelope("controller.pause", "controller", {"reason": "r" * 400})
        big["params"]["padding"] = "x" * MAX_NETWORK_BODY_BYTES
        status, _h, body = self.post(big)
        self.assertEqual((413, "too_large"), (status, body["error"]))
        self.assertIn("Only a request for new work and a direction", body["message"])   # Stage 17c: only those two intents may be longer
        self.assertEqual([], self.intent_rows())

    def test_a_request_text_over_100000_characters_is_refused_and_a_long_one_is_accepted(self) -> None:
        status, _h, body = self.act("work.submit", "work", {"request": "a" * 100_001})
        self.assertEqual((400, "invalid_intent"), (status, body["error"]))
        self.assertIn("100000", body["message"])
        status, _h, body = self.act("work.submit", "work", {"request": "word " * 19_000})    # 95,000 characters, far above the old 4,000 and the 16 KiB body limit
        self.assertEqual(200, status, body)

    def test_posts_are_limited_per_principal_per_minute(self) -> None:
        other, _ = self.token_principal("tablet", "human", *ACTION_SCOPES)
        for _ in range(ACTIONS_PER_MINUTE):
            self.assertEqual(200, self.post(self.service.new_envelope("controller.pause", "controller"))[0])
        status, headers, body = self.post(self.service.new_envelope("controller.resume", "controller"))
        self.assertEqual((429, "rate_limited", "60"), (status, body["error"], headers["retry-after"]))
        self.assertTrue(self.flag("paused"))
        self.assertEqual(200, self.post(self.service.new_envelope("controller.resume", "controller"), other)[0])  # another device is unaffected
        self.mono.now += 61
        self.assertEqual(200, self.post(self.service.new_envelope("controller.resume", "controller"))[0])

    def test_the_operators_own_local_door_is_not_rate_limited(self) -> None:
        for _ in range(ACTIONS_PER_MINUTE + 5):
            self.service.check_rate(self.local)

    def test_the_audit_trail_names_the_principal_and_the_source_address(self) -> None:
        self.assertEqual(200, self.act("controller.pause", "controller", None, None, **{"X-Forwarded-For": "192.168.100.7"})[0])
        accepted = json.loads(self.audit("INTENT_ACCEPTED")[-1]["details_json"])
        completed = json.loads(self.audit("INTENT_COMPLETED")[-1]["details_json"])
        self.assertEqual("phone", self.audit("INTENT_ACCEPTED")[-1]["actor"])
        self.assertEqual("token", accepted["auth_method"])
        self.assertEqual("127.0.0.1 (proxy says 192.168.100.7)", accepted["source_address"])
        self.assertEqual(accepted["source_address"], completed["source_address"])
        refused = self.post(self.service.new_envelope("task.cancel", "T1"), self.token_principal("pause-only", "human", "read", "control:switch")[0])
        self.assertEqual(403, refused[0])
        self.assertEqual("127.0.0.1", json.loads(self.audit("INTENT_REFUSED")[-1]["details_json"])["source_address"])
        self.assertNotIn(self.phone, json.dumps([dict(row) for row in self.audit("INTENT_ACCEPTED")], default=str))


class WorkSubmissionTests(ActionWorld):
    def test_submit_plan_confirm_dispatch_in_a_throwaway_root(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            started = self.submit_work("Tidy the docs", risk="LOW")
            plan_id = started["plan_id"]
            self.assertEqual("PLANNING", started["status"])
            plan = self.wait_for(plan_id, "READY")
            self.assertEqual("READY", plan["status"])
            # Planned, shown, and still nothing in controller state: the scheduler has nothing to pick up.
            self.assertEqual((4, 0, 0), self.counts())
            self.assertEqual([], self.dispatched)
            view = plan["view"]
            self.assertEqual([REPOSITORY], view["repositories"])
            self.assertEqual("LOW", view["risk"])
            self.assertEqual(["docs/**"], view["write_scope"])
            self.assertEqual(["python3 -m unittest discover -s tests"], view["checks"])
            self.assertEqual(["Update the docs"], view["starts_first"])
            self.assertIn("implementation", view["capabilities"][0])
            self.assertIn("publishing stays a manual step", view["dispatch"])
            self.assertRegex(plan["plan_digest"], r"^[0-9a-f]{64}$")
            self.assertNotIn("prepared", plan)
            status, _h, listing = self.get("/api/v1/work-plans")
            self.assertEqual([plan_id], [item["plan_id"] for item in listing["plans"]])
            # The same person confirms, bound to the digest they were shown.
            status, _h, body = self.act("work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            result = body["result"]
            self.assertEqual("PLANNED", result["status"])
            self.assertEqual(1, len(self.dispatched))
            self.assertEqual((5, 1, 1), self.counts())
            self.assertEqual(result["objective_plan_id"], self.db.query("SELECT plan_id FROM objective_plans")[0]["plan_id"])
            self.assertEqual("CONFIRMED", self.plan(plan_id)["status"])
            # Confirming again repeats nothing.
            status, _h, again = self.act("work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
            self.assertEqual((200, True), (status, again["result"]["already_confirmed"]))
            self.assertEqual((5, 1, 1), self.counts())
            self.assertEqual(1, len(self.dispatched))
        # Both steps were audited with the principal.
        types = [json.loads(row["details_json"])["intent_type"] for row in self.audit("INTENT_COMPLETED")]
        self.assertEqual(["work.submit", "work.confirm"], types[:2])
        self.assertEqual({"phone"}, {row["actor"] for row in self.audit("INTENT_ACCEPTED")})

    def test_the_command_line_run_uses_the_same_prepare_and_commit(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), \
                patch.object(RunService, "commit", autospec=True, side_effect=RunService.commit) as commit, \
                patch.object(RunService, "prepare", autospec=True, side_effect=RunService.prepare) as prepare:
            outcome = self.run_service.run("Tidy the docs", cwd=self.repo, repository=REPOSITORY, risk="LOW", actor="example-operator")
        self.assertEqual("PLANNED", outcome.status)
        self.assertEqual((1, 1), (prepare.call_count, commit.call_count))
        self.assertIsInstance(commit.call_args.args[1], PreparedRun)

    def test_preparing_alone_persists_nothing(self) -> None:
        outcome = self.run_service.prepare("Tidy the docs", cwd=self.repo, repository=REPOSITORY, risk="LOW")
        self.assertEqual("PREPARED", outcome.status)
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM structured_invocations")[0][0])

    def test_planning_runs_off_the_request_thread_when_not_overridden(self) -> None:
        service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock,
                                run_service_provider=lambda: self.run_service)
        gate = threading.Event()
        original = self.codex.complete.side_effect
        self.codex.complete.side_effect = lambda request: (gate.wait(5), original(request))[1]
        started = service.work_plans.submit("phone", "Tidy the docs", None, "LOW")
        self.assertEqual("PLANNING", started["status"])  # returned while the planner is still working
        self.assertEqual("PLANNING", service.work_plans.get(started["plan_id"])["status"])
        gate.set()
        deadline = time.monotonic() + 10
        while service.work_plans.get(started["plan_id"])["status"] == "PLANNING" and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual("READY", service.work_plans.get(started["plan_id"])["status"])

    def test_the_repository_is_chosen_when_only_one_is_registered_and_named_otherwise(self) -> None:
        plan_id = self.submit_work("Tidy the docs")["plan_id"]
        self.assertEqual(REPOSITORY, self.plan(plan_id)["repository_id"])
        status, _h, body = self.act("work.submit", "work", {"request": "Tidy", "repository_id": "nobody/nothing"})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not registered", body["error"]["message"])

    def test_a_clarification_and_a_blocked_planner_make_no_plan(self) -> None:
        self.codex.complete.side_effect = lambda request: Clarification(("Which file?",))
        self.local_planner.complete.side_effect = self.codex.complete.side_effect
        plan = self.plan(self.submit_work("fix it")["plan_id"])
        self.assertEqual("NEEDS_CLARIFICATION", plan["status"])
        self.assertEqual(["Which file?"], plan["questions"])
        self.assertIsNone(plan["plan_digest"])
        self.codex.complete.side_effect = StructuredAgentUnavailable("offline")
        self.local_planner.complete.side_effect = StructuredAgentUnavailable("offline")
        plan = self.plan(self.submit_work("fix it differently")["plan_id"])
        self.assertEqual("BLOCKED", plan["status"])
        self.assertIn("Nothing was started", plan["reason"])
        self.assertEqual((4, 0, 0), self.counts())
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": "0" * 64})
        self.assertEqual("FAILED", body["outcome"])

    def test_a_high_risk_plan_is_recorded_on_confirm_but_not_started(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.plan(self.submit_work("Rework the docs", risk="HIGH")["plan_id"])
            self.assertIn("high-risk", plan["view"]["dispatch"])
            status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual("PLAN_CONFIRMED_NOT_DISPATCHED", body["result"]["status"])
        self.assertEqual([], self.dispatched)
        self.assertEqual((5, 1, 1), self.counts())

    def test_discarding_a_plan_starts_nothing_and_the_plan_cannot_then_be_confirmed(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        status, _h, body = self.act("work.discard", plan["plan_id"], {})
        self.assertEqual((200, True), (status, body["result"]["discarded"]))
        self.assertEqual("DISCARDED", self.plan(plan["plan_id"])["status"])
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual("FAILED", body["outcome"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], self.dispatched)

    def test_a_plan_discarded_while_it_is_still_being_prepared_stays_discarded(self) -> None:
        pending_work: list = []
        service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock,
                                run_service_provider=lambda: self.run_service, start_thread=pending_work.append)
        started = service.work_plans.submit("phone", "Tidy the docs", None, "LOW")
        self.assertEqual({"plan_id": started["plan_id"], "discarded": True, "already_discarded": False}, service.work_plans.discard("phone", False, started["plan_id"]))
        pending_work.pop()()  # the planner finishes after the discard
        self.assertEqual("DISCARDED", service.work_plans.get(started["plan_id"])["status"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_an_expired_plan_is_refused_and_nothing_is_started(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        self.clock.advance(minutes=31)
        self.assertEqual("EXPIRED", self.plan(plan["plan_id"])["status"])
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((422, "FAILED"), (status, body["outcome"]))
        self.assertIn("expired", body["error"]["message"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual("EXPIRED", json.loads(next(work_plans.plans_root(self.controller.settings).glob("wp-*.json")).read_text())["status"])

    def test_a_wrong_digest_and_a_tampered_plan_are_refused(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": "1" * 64})
        self.assertIn("does not match", body["error"]["message"])
        path = work_plans.plans_root(self.controller.settings) / f"{plan['plan_id']}.json"
        record = json.loads(path.read_text())
        record["prepared"]["plan_spec"]["nodes"][0]["write_scope"] = ["**"]
        os.chmod(path, 0o600)
        path.write_text(json.dumps(record))
        os.chmod(path, 0o600)
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("changed after it was shown", body["error"]["message"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], self.dispatched)

    def test_a_plan_file_that_others_can_read_is_not_used(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        path = work_plans.plans_root(self.controller.settings) / f"{plan['plan_id']}.json"
        os.chmod(path, 0o644)
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not a private file", body["error"]["message"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_plans_are_stored_privately(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        directory = work_plans.plans_root(self.controller.settings)
        self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((directory / f"{plan['plan_id']}.json").stat().st_mode))

    def test_any_human_device_can_confirm_or_discard_a_plan_but_a_non_human_principal_cannot(self) -> None:
        """D-032: until accounts exist, a plan made from one device can be handled from another person's device; a service never can."""
        tablet, _ = self.token_principal("tablet", "human", *ACTION_SCOPES)
        plan = self.plan(self.submit_work()["plan_id"])
        # A non-human principal is refused at the plan itself, whatever the intent pipeline did before it.
        with self.assertRaises(ConductorError) as refused:
            self.service.work_plans.discard("robot", False, plan["plan_id"])
        self.assertIn("different person or device", str(refused.exception))
        with self.assertRaises(ConductorError):
            self.service.work_plans.confirm("robot", False, plan["plan_id"], plan["plan_digest"], human=False)
        self.assertEqual("READY", self.plan(plan["plan_id"])["status"])
        # A different human device may discard it.
        status, _h, body = self.act("work.discard", plan["plan_id"], {}, tablet)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("DISCARDED", self.plan(plan["plan_id"])["status"])
        # the operator at the workstation (a local principal) may handle any plan
        plan = self.plan(self.submit_work()["plan_id"])
        with patch.object(IntentService, "_configured_transport", return_value="acp"):
            outcome = self.service.submit(self.local, self.bound("work.discard", plan["plan_id"], {}))
        self.assertEqual("SUCCEEDED", outcome["outcome"])

    def test_a_plan_survives_a_controller_restart_when_it_holds_no_planner_record(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.plan(self.submit_work(risk="LOW")["plan_id"])
            restarted = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock,
                                      run_service_provider=lambda: RunService(self.controller, router=PlannerRouter(self.codex, self.local_planner)))
            outcome = restarted.submit(self.local_for_tests(), self.bound_for(restarted, "work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]}))
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        self.assertEqual((5, 1, 1), self.counts())

    def local_for_tests(self):  # the operator's local door, allowed to handle a token's plan once the transport is the sandboxed one
        return self.local

    def bound_for(self, service: IntentService, intent: str, target: str, params: dict):
        return service.new_envelope(intent, target, params, precondition_digest=service.precondition_digest(intent, target, params))

    def test_a_plan_is_limited_in_number_and_unfinished_planning_is_reported_plainly(self) -> None:
        for _ in range(work_plans.MAX_UNCONFIRMED_PLANS):
            self.submit_work()
        status, _h, body = self.act("work.submit", "work", {"request": "one too many"})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("already waiting", body["error"]["message"])

    def test_a_plan_that_never_finished_planning_is_shown_as_failed(self) -> None:
        service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock,
                                run_service_provider=lambda: self.run_service, start_thread=lambda work: None)  # the planner thread never runs
        started = service.work_plans.submit("phone", "Tidy the docs", None, "LOW")
        self.assertEqual("PLANNING", service.work_plans.get(started["plan_id"])["status"])
        self.clock.advance(minutes=20)
        failed = service.work_plans.get(started["plan_id"])
        self.assertEqual("FAILED", failed["status"])
        self.assertIn("Describe the work again", failed["reason"])

    def test_finished_records_are_removed_after_a_day(self) -> None:
        plan = self.plan(self.submit_work()["plan_id"])
        self.act("work.discard", plan["plan_id"], {})
        self.clock.advance(hours=25)
        self.service.work_plans.sweep()
        self.assertEqual([], list(work_plans.plans_root(self.controller.settings).glob("wp-*.json")))


class DefaultPlannerTests(ActionWorld):
    """The shipped planner path keeps an invocation record open until the plan is persisted (or the plan is thrown away)."""

    FIXED_TIME = "2026-10-07T00:00:00+00:00"

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.assistant_process_supervisor import IdentityRead, _Temporary
        from tests.test_assistant_process_supervisor import _Process
        base = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "main"], check=True, capture_output=True, text=True).stdout.strip()
        self.prompt = "Tidy the docs"

        def planner_output(*_args, **_kwargs):
            request = Mock(repository_id=REPOSITORY, prompt=self.prompt, base_sha=base, created_at=self.FIXED_TIME)
            draft = self.plan_for(request)
            return _Process(json.dumps({"kind": "PLAN", "questions": [], "task_brief_json": json.dumps(draft.brief.to_object(), sort_keys=True),
                                        "plan_spec_json": json.dumps(draft.plan_spec.to_object(), sort_keys=True)}).encode())

        executable = job_world.fake_tool(self.temp.name)
        tool = job_world.tool_connection("tool-a", executable)
        job_world.assign(self.controller.db, [tool], {"planner": ["tool-a"]})
        routes = job_world.tool_routes(self.controller, executable)
        job_world.qualify(routes, tool, "planner")
        service = RunService(self.controller, jobs=routes)
        service.tool_identity_inspector = lambda _spec: {"executable_path": executable, "build": "example-tool 1.0", "harness_digest": "a" * 64}
        service.tool_supervisor_kwargs = {
            "process_factory": planner_output, "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "a" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/schema.json", lambda: None), "environment": {"HOME": "fake", "PATH": "fake"},
        }
        self.run_service = service
        for patcher in (patch("forgecommand.run.utc_now", return_value=self.FIXED_TIME), patch("forgecommand.controller.endpoint_healthy", return_value=False)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def submit_work(self, text: str = "Tidy the docs", token: str | None = None, **params: object) -> dict:
        # These lifecycle tests deliberately exercise the qualified cloud tool.
        # A repository grant alone cannot authorize a Work request's planner.
        # The person names the repository: a repository the controller picked by itself (the only one registered) is not their choice and never carries the cloud tick (FC-29 A1).
        params.setdefault("allow_cloud", True)
        params.setdefault("repository_id", REPOSITORY)
        return super().submit_work(text, token, **params)

    def events(self) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id")]

    def bound_for(self, service: IntentService, intent: str, target: str, params: dict):
        return service.new_envelope(intent, target, params, precondition_digest=service.precondition_digest(intent, target, params))

    def test_the_planner_record_is_finished_in_the_same_transaction_as_the_confirmed_plan(self) -> None:
        plan = self.plan(self.submit_work(risk="LOW")["plan_id"])
        self.assertEqual("READY", plan["status"], plan)
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual(["STARTED"], self.events())  # still open: no plan exists yet
        status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(["STARTED", "SUCCEEDED"], self.events())
        self.assertEqual((5, 1, 1), self.counts())
        self.assertEqual("SUCCEEDED", self.db.query("SELECT status FROM structured_invocations")[0]["status"])

    def test_a_clarification_reply_replans_an_unsupported_execution_step_before_confirmation(self) -> None:
        """A model's invented task type and absolute scope are planner defects, not a confirmation/finalizer failure."""
        from tests.test_assistant_process_supervisor import _Process

        base = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "main"], check=True, capture_output=True, text=True).stdout.strip()
        calls: list[dict] = []
        processes: list[_Process] = []

        def planner_output(*_args, **_kwargs):
            if not calls:
                body = {"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}
            else:
                request = Mock(repository_id=REPOSITORY, prompt=self.prompt, base_sha=base, created_at=self.FIXED_TIME)
                draft = self.plan_for(request)
                brief, spec = draft.brief.to_object(), draft.plan_spec.to_object()
                if len(calls) == 1:
                    brief["requested_write_scope"] = ["/another/repository/**"]
                    spec["nodes"][0]["task_type"] = "deployment_validation"
                    spec["nodes"][0]["read_scope"] = ["/another/repository/**"]
                    spec["nodes"][0]["write_scope"] = ["/another/repository/**"]
                body = {"kind": "PLAN", "questions": [], "task_brief_json": json.dumps(brief, sort_keys=True),
                        "plan_spec_json": json.dumps(spec, sort_keys=True)}
            calls.append(body)
            process = _Process(json.dumps(body).encode())
            processes.append(process)
            return process

        self.run_service.tool_supervisor_kwargs["process_factory"] = planner_output
        request_id = self.submit_work()["request_id"]
        self.assertEqual(["Which file?"], self.service.requests.get(request_id)["questions"])
        status, _headers, answer = self.act("request.direction", request_id, {"direction": "docs/README.md"})
        self.assertEqual((200, "SUCCEEDED"), (status, answer["outcome"]), answer)
        record = self.service.requests.get(request_id)
        plan = self.wait_for(record["plan_id"], "READY")
        self.assertEqual("READY", plan["status"], plan)
        self.assertEqual(3, len(calls), "clarification, rejected plan, corrected plan")
        correction = json.loads(bytes(processes[2].stdin.writes))["request"]["context"]["plan_feedback"]
        self.assertIn("deployment_validation", " ".join(correction))
        self.assertIn("repository-relative scopes", " ".join(correction))
        reasons = [row["reason"] for row in self.db.query(
            "SELECT reason FROM assistant_invocation_events WHERE event_type='FAILED' ORDER BY sequence_id")]
        self.assertEqual(["plan-execution-profile-not-runnable"], reasons)
        self.assertEqual(["STARTED", "CLARIFICATION", "STARTED", "FAILED", "STARTED"], self.events())
        status, _headers, confirmed = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        self.assertEqual("SUCCEEDED", self.events()[-1])

    def test_a_malformed_execution_policy_after_planning_closes_the_planner_record(self) -> None:
        """A configuration race is a terminal controller refusal, never an indefinitely STARTED planner call."""
        from forgecommand.beta_execution_policy import PROFILE_PATH

        original_call = self.run_service._call_entry

        def corrupt_after_answer(*args, **kwargs):
            result = original_call(*args, **kwargs)
            path = self.controller.settings.root / PROFILE_PATH
            body = json.loads(path.read_text(encoding="utf-8"))
            body["execution_policy"]["profiles"] = None
            path.write_text(json.dumps(body), encoding="utf-8")
            return result

        self.run_service._call_entry = corrupt_after_answer
        plan = self.wait_for(self.submit_work()["plan_id"], "BLOCKED", "FAILED")
        self.assertEqual("BLOCKED", plan["status"], plan)
        self.assertIn("execution policy changed or became unavailable", plan["reason"])
        self.assertEqual(["STARTED", "FAILED"], self.events())
        event = self.db.query("SELECT failure_class,reason FROM assistant_invocation_events WHERE event_type='FAILED'")[0]
        self.assertEqual(("VALIDATION_FAILURE", "execution-policy-unavailable"), (event["failure_class"], event["reason"]))

    def test_an_unreadable_execution_policy_after_planning_closes_the_planner_record(self) -> None:
        """Invalid policy bytes take the same terminal refusal path as every other malformed policy."""
        from forgecommand.beta_execution_policy import PROFILE_PATH

        original_call = self.run_service._call_entry

        def corrupt_after_answer(*args, **kwargs):
            result = original_call(*args, **kwargs)
            (self.controller.settings.root / PROFILE_PATH).write_bytes(b"\xff")
            return result

        self.run_service._call_entry = corrupt_after_answer
        plan = self.wait_for(self.submit_work()["plan_id"], "BLOCKED", "FAILED")
        self.assertEqual("BLOCKED", plan["status"], plan)
        self.assertIn("execution policy changed or became unavailable", plan["reason"])
        self.assertEqual(["STARTED", "FAILED"], self.events())

    def test_an_overflowing_execution_policy_after_planning_closes_the_planner_record(self) -> None:
        """A numeric conversion failure is normalized before it can strand durable planner evidence."""
        from forgecommand.beta_execution_policy import PROFILE_PATH

        original_call = self.run_service._call_entry

        def corrupt_after_answer(*args, **kwargs):
            result = original_call(*args, **kwargs)
            path = self.controller.settings.root / PROFILE_PATH
            text = path.read_text(encoding="utf-8").replace(
                '"mechanical_retry_limit": 1', '"mechanical_retry_limit": 1e309', 1)
            path.write_text(text, encoding="utf-8")
            return result

        self.run_service._call_entry = corrupt_after_answer
        plan = self.wait_for(self.submit_work()["plan_id"], "BLOCKED", "FAILED")
        self.assertEqual("BLOCKED", plan["status"], plan)
        self.assertEqual(["STARTED", "FAILED"], self.events())

    def test_an_oversized_execution_policy_number_after_planning_closes_the_planner_record(self) -> None:
        """The JSON decoder's integer bound is normalized to the same terminal configuration refusal."""
        from forgecommand.beta_execution_policy import PROFILE_PATH

        original_call = self.run_service._call_entry

        def corrupt_after_answer(*args, **kwargs):
            result = original_call(*args, **kwargs)
            path = self.controller.settings.root / PROFILE_PATH
            text = path.read_text(encoding="utf-8").replace(
                '"mechanical_retry_limit": 1', '"mechanical_retry_limit": ' + ("9" * 5000), 1)
            path.write_text(text, encoding="utf-8")
            return result

        self.run_service._call_entry = corrupt_after_answer
        plan = self.wait_for(self.submit_work()["plan_id"], "BLOCKED", "FAILED")
        self.assertEqual("BLOCKED", plan["status"], plan)
        self.assertEqual(["STARTED", "FAILED"], self.events())

    def test_discarding_or_expiring_closes_the_open_planner_record_and_nothing_starts(self) -> None:
        first = self.plan(self.submit_work(risk="LOW")["plan_id"])
        self.act("work.discard", first["plan_id"], {})
        self.assertEqual(["STARTED", "FAILED"], self.events())
        second = self.plan(self.submit_work(risk="LOW")["plan_id"])  # the same words are a new attempt, not a blocked repeat
        self.assertEqual("READY", second["status"], second)
        self.clock.advance(minutes=31)
        self.service.work_plans.sweep()
        self.assertEqual("EXPIRED", self.plan(second["plan_id"])["status"])
        self.assertEqual(["STARTED", "FAILED", "STARTED", "FAILED"], self.events())
        self.assertEqual((4, 0, 0), self.counts())

    def test_a_plan_whose_planner_record_was_lost_in_a_restart_cannot_be_started(self) -> None:
        plan = self.plan(self.submit_work(risk="LOW")["plan_id"])
        restarted = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, run_service_provider=lambda: self.run_service)
        with patch.object(IntentService, "_configured_transport", return_value="acp"):
            outcome = restarted.submit(self.local, self.bound_for(restarted, "work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]}))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("controller restarted", outcome["error"]["message"])
        self.assertEqual((4, 0, 0), self.counts())


class AttentionAndApprovalFactsTests(ActionWorld):
    def test_an_unconfirmed_plan_is_listed_in_attention_with_confirm_and_discard(self) -> None:
        plan = self.plan(self.submit_work(risk="LOW")["plan_id"])
        status, _h, body = self.get("/api/v1/attention")
        self.assertEqual(200, status)
        item = next(entry for entry in body["items"] if entry["kind"] == "WORK_PLAN")
        self.assertEqual(plan["plan_id"], item["subject"])
        confirm, discard = item["choices"]
        self.assertEqual(("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]}, True), (confirm["intent"], confirm["target"], confirm["params"], confirm["human_only"]))
        self.assertEqual("work.discard", discard["intent"])
        self.assertTrue(confirm["precondition_digest"] and discard["precondition_digest"])
        lines = render.attention_item_lines(item)
        text = "\n".join(lines)
        self.assertIn("Tidy the docs", text)
        self.assertIn("What confirming does", text)
        # status counts it, in the same decision model
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertGreaterEqual(attention.count_items(connection, self.controller.settings), 1)
        # the digest in the listing is accepted by the intent
        status, _h, body = self.post(self.service.new_envelope("work.discard", plan["plan_id"], {}, precondition_digest=discard["precondition_digest"]))
        self.assertEqual(200, status, body)
        self.assertNotIn("WORK_PLAN", {entry["kind"] for entry in self.get("/api/v1/attention")[2]["items"]})

    def test_an_expired_plan_leaves_attention(self) -> None:
        self.submit_work()
        self.clock.advance(minutes=31)
        self.assertNotIn("WORK_PLAN", {entry["kind"] for entry in self.get("/api/v1/attention")[2]["items"]})

    def add_candidate(self) -> tuple[str, str]:
        def git(*args):
            return __import__("subprocess").run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()
        base = git("rev-parse", "HEAD")
        (self.repo / "NOTES.md").write_text("one\ntwo\nthree\n")
        git("add", "NOTES.md")
        git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "candidate")
        candidate = git("rev-parse", "HEAD")
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("attempt-T1", "T1", 1, "dispatch-T1", base, "/nowhere", "{}", candidate,
                 json.dumps({"status": "VERIFIED", "candidate_sha": candidate, "changed_files": ["NOTES.md"], "checks": [{"command": "python -m unittest", "passed": True}]}),
                 "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=1 WHERE task_id='T1'")
        return base, candidate

    def test_the_approval_shows_its_facts_and_a_bounded_diff_without_workstation_paths(self) -> None:
        base, candidate = self.add_candidate()
        self.ready_for_review("T1")
        status, _h, body = self.get("/api/v1/attention")
        item = next(entry for entry in body["items"] if entry["subject"] == "T1")
        self.assertEqual("APPROVAL", item["kind"])
        summary = item["summary"]
        self.assertEqual((1, True, [{"command": "python -m unittest", "passed": True}]), (summary["files_total"], summary["verified"], summary["checks"]))
        self.assertEqual({"available": True}, summary["diff"])
        self.assertNotIn(str(self.repo), json.dumps(body))
        approve = item["choices"][0]
        self.assertEqual(("task.approve", "T1", True, True), (approve["intent"], approve["target"], approve["human_only"], approve["needs_reason"]))
        status, _h, diff = self.get("/api/v1/tasks/T1/diff")
        self.assertEqual(200, status)
        self.assertIn("+two", diff["diff"])
        self.assertFalse(diff["truncated"])
        self.assertNotIn(str(self.repo), diff["diff"])
        with patch.object(IntentService, "review_diff", wraps=self.service.review_diff):
            self.assertEqual(404, self.get("/api/v1/tasks/NOPE/diff")[0])
        self.assertEqual(400, self.get("/api/v1/tasks/..%2F..%2Fx/diff")[0])

    def test_the_diff_is_cut_to_a_bounded_number_of_lines(self) -> None:
        self.add_candidate()
        self.ready_for_review("T1")
        shown = self.service.review_diff("T1", max_lines=3)
        self.assertEqual((3, True), (shown["lines_shown"], shown["truncated"]))
        self.assertGreater(shown["lines_total"], 3)


class TokenPresetTests(ActionWorld):
    def cli(self, *args: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), redirect_stdout(out), redirect_stderr(err):
            code = main(["--root", str(self.root), "--json", *args])
        return code, out.getvalue() + err.getvalue()

    def test_the_dashboard_actions_preset_grants_exactly_the_documented_scopes(self) -> None:
        self.assertEqual({"read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "docs:write"}, set(ACTION_SCOPES))
        self.assertIn("work:submit", SCOPES)
        code, out = self.cli("token", "issue", "--principal", "my-phone", "--kind", "human", "--preset", "dashboard-actions", "--expires-in", "30d")
        self.assertEqual(0, code, out)
        issued = json.loads(out[out.index("{"):])
        self.assertEqual(sorted(ACTION_SCOPES), issued["scopes"])
        self.assertEqual("human", issued["principal_kind"])

    def test_the_preset_is_for_a_human_and_a_token_needs_some_scope(self) -> None:
        code, out = self.cli("token", "issue", "--principal", "bot", "--kind", "automation", "--preset", "dashboard-actions", "--expires-in", "30d")
        self.assertEqual(1, code)
        self.assertIn("human principal only", out)
        code, out = self.cli("token", "issue", "--principal", "bot", "--kind", "human", "--expires-in", "30d")
        self.assertEqual(1, code)
        self.assertIn("--preset", out)
        self.assertEqual([], [row for row in self.tokens.list() if row["principal_id"] == "bot"])

    def test_the_issue_text_warns_that_the_token_can_act(self) -> None:
        text = render.render(("token", "issue"), {"token": "fct1." + "a" * 16 + "." + "b" * 64, "token_id": "a" * 16, "principal_id": "my-phone", "principal_kind": "human",
                                                  "scopes": sorted(ACTION_SCOPES), "expires_at": "2026-11-06T00:00:00+00:00"})
        self.assertIn("can ACT", text)
        self.assertIn("work:submit", text)


class DashboardPageTests(unittest.TestCase):
    """The page is static and has no tooling harness, so its safety is checked structurally (D-022 acceptance)."""

    class Collector(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.tags: list[tuple[str, dict[str, str | None]]] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.tags.append((tag, dict(attrs)))

        handle_startendtag = handle_starttag

    def setUp(self) -> None:
        self.html = page_text("dashboard.html")
        self.js = (TEMPLATES / "dashboard.js").read_text()
        self.css = (TEMPLATES / "dashboard.css").read_text()
        collector = self.Collector()
        collector.feed(self.html)
        self.tags = collector.tags

    def test_no_inline_script_style_or_event_handler_and_no_third_party_code(self) -> None:
        scripts = [attrs for tag, attrs in self.tags if tag == "script"]
        self.assertTrue(scripts)
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/dashboard.js"], [attrs.get("src") for attrs in scripts])  # Stage 16c: the safety bar's script, then the page's
        self.assertNotRegex(self.html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(self.html.lower(), r"\bon[a-z]+\s*=")
        self.assertNotIn("javascript:", self.html.lower())
        self.assertNotIn("<style", self.html.lower())
        for tag, attrs in self.tags:
            self.assertNotIn("style", attrs, tag)
            for name in ("src", "href"):
                value = attrs.get(name) or ""
                self.assertFalse(value.startswith(("http:", "https:", "//")) and name == "src", value)
        for text in (self.html, self.js, self.css):
            self.assertNotRegex(text, r"(?:src|href|url\()\s*[=(]?\s*[\"']?https?://(?!chainfirelabs\.com[\"'/])")  # Stage 16d: the footer links to the maker, nothing else leaves the server
        for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie", "importScripts"):
            self.assertNotIn(forbidden, page_script(self.js), forbidden)

    def test_the_token_stays_in_the_tab_and_travels_in_the_header_only(self) -> None:
        self.assertIn("sessionStorage", self.js)
        self.assertIn("credentials:'omit'", self.js)
        self.assertIn("Authorization", self.js)
        self.assertNotRegex(self.js, r"[?&]token=")
        self.assertNotIn("location.hash", self.js)
        self.assertNotIn("history.pushState", self.js)
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/intents)'", self.js))))

    def test_every_control_is_labelled_and_the_message_box_is_reachable(self) -> None:
        ids = {attrs["id"] for _tag, attrs in self.tags if attrs.get("id")}
        labels = {attrs.get("for") for tag, attrs in self.tags if tag == "label"}
        for tag, attrs in self.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label") or attrs.get("aria-labelledby"), attrs)
            if tag == "button":
                self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        for needed in ("start-dock", "composer", "msg-text", "requests", "needs-you", "action-sheet", "action-status"):      # FC-31.5: the act panel, its form and its box are the docked message box
            self.assertIn(needed, ids)
        self.assertIn('lang="en"', self.html)
        self.assertIn('name="viewport"', self.html)
        self.assertIn("aria-live", self.html)
        self.assertIn("role=\"alertdialog\"", self.html)
        self.assertGreaterEqual(self.js.count("aria-live") + self.html.count("aria-live"), 2)

    def test_the_page_works_on_a_phone_screen(self) -> None:
        self.assertIn("min-block-size:44px", self.css)
        self.assertIn("(max-width:", self.css)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn("focus-visible", self.css)

    def test_the_service_sends_the_strict_policy_with_the_page(self) -> None:
        self.assertNotIn("unsafe-inline", CONTENT_SECURITY_POLICY)
        self.assertNotIn("unsafe-eval", CONTENT_SECURITY_POLICY)
        self.assertIn("script-src 'self'", CONTENT_SECURITY_POLICY)
        self.assertIn("default-src 'none'", CONTENT_SECURITY_POLICY)
        self.assertIn("frame-ancestors 'none'", CONTENT_SECURITY_POLICY)
        self.assertIn("connect-src 'self'", CONTENT_SECURITY_POLICY)


class DashboardServedTests(ActionWorld):
    def test_the_shell_is_served_with_the_strict_policy_and_without_a_token(self) -> None:
        for path in ("/", "/dashboard", "/assets/dashboard.js", "/assets/dashboard.css"):
            status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)
            self.assertEqual(200, status, path)
            self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"], path)
            self.assertEqual("no-store", headers["cache-control"])
            self.assertEqual("DENY", headers["x-frame-options"])
            self.assertEqual("nosniff", headers["x-content-type-options"])
            self.assertNotIn("set-cookie", headers)
        page = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/dashboard")[2]
        self.assertIn(b"Ask a question or describe the work</p>", page)      # FC-31.5: the start view's one-line explanation (it was the "Ask or request" heading)

    def test_error_responses_carry_the_policy_too(self) -> None:
        status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/api/v1/session")
        self.assertEqual(401, status)
        self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
