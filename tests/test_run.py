import hashlib
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand.cli import build_parser
from forgecommand.assistant_invocations import PendingAssistantInvocation
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand import task_holds
from forgecommand.errors import ConfigurationError, ConductorError
from forgecommand.run import RunService, registered_repository
from forgecommand.structured_agents import Clarification, PlannerRequest, PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredAgentUnavailable, StructuredPlan, response_digest
from forgecommand.orchestration import PlanSpec
from tests import fast_fixtures, job_world
from tests.job_world import PairPlannerRouter as PlannerRouter
from tests.cloud_fixtures import allow_cloud

ACTOR = "example-operator"   # RunService.run and commit record this on the new tasks


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RunServiceTests(unittest.TestCase):
    def setUp(self):
        fast_fixtures.real_job_status(self)
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "src").mkdir(); (self.repo / "src" / "app.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", self.repo, "add", "."], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        registry = json.loads((self.root / "config" / "repositories.json").read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        (self.root / "config" / "repositories.json").write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3); these tests exercise the cloud planner route

    def tearDown(self):
        self.temp.cleanup()

    def plan_for(self, request):
        body = TaskBrief.legacy(
            task_id="run-plan", repository_id=request.repository_id, objective=request.prompt,
            write_scope=["src/**"], checks=["python3 -m unittest discover -s tests"],
            created_at=request.created_at, submitter_identity="planner",
        ).to_object()
        body["context_sources"] = [f"git:{request.base_sha}"]
        brief = TaskBrief.from_object(body)
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "example-cli/example-model-a",
            "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": request.repository_id,
            "nodes": [{"node_id": "change", "task_type": "implementation", "title": "change",
                       "objective": request.prompt, "dependencies": [], "read_scope": ["src/**"],
                       "write_scope": ["src/**"], "required_tools": ["read", "edit", "write", "bash"],
                       "model_role": "implementation", "minimum_context": 32768, "slots": 1,
                       "checks": ["python3 -m unittest discover -s tests"], "required_inputs": ["brief"],
                       "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}]}],
        })
        return StructuredPlan(brief, spec)

    def service(self, result):
        codex, local = Mock(), Mock()
        codex.complete.side_effect = lambda request: result(request) if callable(result) else result
        return RunService(self.controller, router=PlannerRouter(codex, local)), codex, local

    def assert_no_planner_state(self):
        for table in ("repository_contexts", "task_briefs", "plan_specs", "objective_plans", "tasks", "structured_invocations", "run_intents"):
            self.assertEqual(self.controller.db.query(f"SELECT * FROM {table}"), [], table)

    def test_parser_and_registered_cwd_or_override_are_bounded(self):
        args = build_parser().parse_args(["run", "fix tests", "--scope", "src/**", "--check", "python3 -m unittest discover -s tests", "--local-only", "--watch"])
        self.assertEqual(args.command, "run"); self.assertTrue(args.local_only); self.assertTrue(args.watch)
        self.assertEqual(registered_repository(self.controller, cwd=self.repo / "src", override=None).repository_id, "example/forgecommand")
        self.assertEqual(registered_repository(self.controller, cwd=Path(self.temp.name), override="example/forgecommand").local_checkout, self.repo)
        with self.assertRaises(ConductorError):
            registered_repository(self.controller, cwd=Path(self.temp.name), override=None)

    def test_clarification_and_malformed_output_create_no_plan_or_invocation(self):
        service, _, _ = self.service(Clarification(("Which file?",)))
        outcome = service.run("fix", cwd=self.repo, actor=ACTOR)
        self.assertEqual(outcome.status, "NEEDS_CLARIFICATION")
        self.assert_no_planner_state()
        service, _, _ = self.service(Clarification(("Which file?",)))
        service.router.codex.complete.side_effect = StructuredAgentUnavailable("offline")
        service.router.local_sol.complete.side_effect = StructuredAgentUnavailable("offline")
        self.assertEqual(service.run("fix", cwd=self.repo, actor=ACTOR).status, "BLOCKED")
        self.assert_no_planner_state()
        service, _, _ = self.service(lambda request: self.plan_for(request))
        with self.assertRaises(ConductorError):
            service.run("fix", cwd=self.repo, actor=ACTOR, scopes=["docs/**"])
        self.assert_no_planner_state()

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_run_dispatches_only_its_new_plan_roots(self, _health):
        self.controller.add_task(
            task_id="unrelated-ready", repository_id="example/forgecommand", objective="unrelated",
            risk_class="LOW", allowed_write_scope=["src/**"], required_checks=[],
        )
        self.controller.refresh_ready()
        dispatched = []
        self.controller.dispatch_task = lambda task_id: dispatched.append(task_id) or {"task_id": task_id, "state": "RUNNING"}
        service, _, _ = self.service(self.plan_for)
        outcome = service.run("fix", cwd=self.repo, actor=ACTOR, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"])
        self.assertEqual(outcome.status, "PLANNED")
        self.assertEqual(len(dispatched), 1)
        self.assertNotEqual(dispatched[0], "unrelated-ready")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='unrelated-ready'")[0]["state"], "READY")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_high_run_persists_plan_but_never_auto_dispatches(self, _health):
        service, _, _ = self.service(self.plan_for)
        self.controller.refresh_ready = Mock(side_effect=self.fail)
        self.controller.dispatch_plan_ready = Mock(side_effect=self.fail)
        outcome = service.run("high-risk repair", cwd=self.repo, actor=ACTOR, risk="HIGH")
        self.assertEqual(outcome.status, "PLAN_CONFIRMED_NOT_DISPATCHED")
        self.assertEqual(outcome.body["status"], "PLAN_CONFIRMED_NOT_DISPATCHED")      # ECO-D-253: the deprecated HUMAN_PLAN_APPROVAL_REQUIRED is never emitted
        self.assertEqual(outcome.body["dispatches"], [])
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM structured_invocations")), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_high_run_with_no_template_hold_says_its_tasks_start_on_the_next_pass(self, _health):
        service, _, _ = self.service(self.plan_for)
        body = service.run("high-risk repair", cwd=self.repo, actor=ACTOR, risk="HIGH").body
        self.assertIs(False, body["template_held"])
        self.assertIn("nothing was started in this call", body["reason"])
        self.assertNotIn("person", body["reason"])      # no hold does not prove who confirmed it (a released template plan reads the same)
        self.assertIn("start on the controller's next scheduling pass", body["reason"])
        self.assertNotIn("Release plan", body["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_template_confirmed_high_run_says_an_administrator_releases_the_plan(self, _health):
        service, _, _ = self.service(self.plan_for)
        prepared = service.prepare("high-risk repair", cwd=self.repo, risk="HIGH").prepared
        # The hold is written the way a plan template's confirmation writes it: the product's own hook, in the transaction that creates the tasks.
        def hold(connection, plan_id, task_ids):
            task_holds.hold_template_high_risk(connection, self.controller, task_ids, plan_id)

        body = service.commit(prepared, after_tasks=hold, actor=ACTOR).body
        self.assertIs(True, body["template_held"])
        self.assertIn("nothing was started in this call", body["reason"])
        self.assertIn("an administrator releases the plan in the Agent Map (Release plan)", body["reason"])
        self.assertNotIn("start on the controller's next scheduling pass", body["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_critical_run_returns_the_renamed_status_too(self, _health):
        service, _, _ = self.service(self.plan_for)
        self.controller.refresh_ready = Mock(side_effect=self.fail)
        self.controller.dispatch_plan_ready = Mock(side_effect=self.fail)
        outcome = service.run("critical repair", cwd=self.repo, actor=ACTOR, risk="CRITICAL")
        self.assertEqual(("PLAN_CONFIRMED_NOT_DISPATCHED", "PLAN_CONFIRMED_NOT_DISPATCHED", []), (outcome.status, outcome.body["status"], outcome.body["dispatches"]))

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_valid_run_is_idempotent_and_records_atomic_digest_only_provenance(self, _health):
        service, codex, _ = self.service(self.plan_for)
        with patch("forgecommand.run.utc_now", side_effect=[
            "2026-09-23T00:00:00+00:00", "2026-09-23T00:00:02+00:00",
        ]):
            first = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"])
            second = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"])
        self.assertEqual(first.status, "PLANNED"); self.assertEqual(first.body["plan_id"], second.body["plan_id"])
        self.assertEqual(codex.complete.call_count, 1)
        rows = self.controller.db.query("SELECT request_digest,output_digest,resulting_plan_id,status FROM structured_invocations")
        self.assertEqual(len(rows), 1); self.assertEqual(rows[0]["resulting_plan_id"], first.body["plan_id"])
        self.assertEqual(rows[0]["status"], "SUCCEEDED")
        self.assertEqual(len(rows[0]["request_digest"]), 64); self.assertEqual(len(rows[0]["output_digest"]), 64)
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0]["state"], "READY")
        raw = self.plan_for(codex.complete.call_args.args[0])
        self.assertEqual(rows[0]["output_digest"], response_digest(raw))
        stored = json.loads(self.controller.db.query("SELECT canonical_json FROM plan_specs")[0]["canonical_json"])
        brief_digest = self.controller.db.query("SELECT digest FROM task_briefs")[0]["digest"]
        self.assertEqual(stored["brief_digest"], brief_digest)
        intent_columns = {row["name"] for row in self.controller.db.query("PRAGMA table_info(run_intents)")}
        self.assertNotIn("prompt", intent_columns)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM run_intents")), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_run_replay_survives_new_controller_process(self, _health):
        service, codex, _ = self.service(self.plan_for)
        first = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        resumed = Controller.from_root(self.root)
        second_codex, second_local = Mock(), Mock()
        second_codex.complete.side_effect = self.fail
        replay = RunService(resumed, router=PlannerRouter(second_codex, second_local)).run(
            "fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"],
        )
        self.assertEqual(replay.body["plan_id"], first.body["plan_id"])
        second_codex.complete.assert_not_called()
        self.assertIs(True, replay.body["replayed"])
        self.assertIs(False, first.body["replayed"])

    def finish_every_task(self):
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='CANCELED'")

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_the_same_words_while_the_plan_is_live_start_nothing_and_say_so(self, _health):
        service, codex, _ = self.service(self.plan_for)
        first = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.controller.dispatch_plan_ready = Mock(side_effect=self.fail)   # a replay starts nothing of the plan it names
        again = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.assertEqual(again.body["plan_id"], first.body["plan_id"])
        self.assertIs(True, again.body["replayed"])
        self.assertEqual(again.body["dispatches"], [])
        self.assertTrue(again.body["plan_state"])
        self.assertEqual(codex.complete.call_count, 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_the_same_words_after_the_plan_finished_start_a_fresh_plan(self, _health):
        service, codex, _ = self.service(self.plan_for)
        first = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.finish_every_task()
        second = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.assertEqual(second.status, "PLANNED")
        self.assertIs(False, second.body["replayed"])
        self.assertNotEqual(second.body["plan_id"], first.body["plan_id"])
        self.assertEqual(codex.complete.call_count, 2)
        old_tasks = {row["task_id"] for row in self.controller.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (first.body["plan_id"],))}
        new_tasks = {row["task_id"] for row in self.controller.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (second.body["plan_id"],))}
        self.assertFalse(old_tasks & new_tasks)
        self.assertEqual({row["state"] for row in self.controller.db.query("SELECT state FROM tasks WHERE task_id IN (%s)" % ",".join("?" * len(new_tasks)), tuple(new_tasks))}, {"READY"})
        self.assertEqual(len(self.controller.db.query("SELECT * FROM run_intents")), 2)
        third = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])     # the fresh plan is live, so the same words replay it
        self.assertEqual((third.body["plan_id"], third.body["replayed"]), (second.body["plan_id"], True))
        self.finish_every_task()
        fourth = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.assertIs(False, fourth.body["replayed"])
        self.assertNotIn(fourth.body["plan_id"], {first.body["plan_id"], second.body["plan_id"]})
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 3)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_racing_runs_of_the_same_words_after_a_finished_plan_make_one_new_plan(self, _health):
        service, _, _ = self.service(self.plan_for)
        first = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.finish_every_task()
        # Both see the finished plan and plan at once; the decision is made again inside the write, so only one stores a plan.
        one = service.prepare("fix tests", cwd=self.repo, scopes=["src/**"])
        two = service.prepare("fix tests", cwd=self.repo, scopes=["src/**"])
        self.assertIsNotNone(one.prepared)
        self.assertIsNotNone(two.prepared)
        won = service.commit(one.prepared, actor=ACTOR)
        lost = service.commit(two.prepared, actor=ACTOR)
        self.assertEqual(won.body["plan_id"], lost.body["plan_id"])
        self.assertNotEqual(won.body["plan_id"], first.body["plan_id"])
        self.assertEqual((won.body["replayed"], lost.body["replayed"]), (False, True))
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 2)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_racing_first_runs_of_the_same_words_make_one_plan(self, _health):
        service, _, _ = self.service(self.plan_for)
        one = service.prepare("fix tests", cwd=self.repo, scopes=["src/**"])
        two = service.prepare("fix tests", cwd=self.repo, scopes=["src/**"])
        won = service.commit(one.prepared, actor=ACTOR)
        lost = service.commit(two.prepared, actor=ACTOR)
        self.assertEqual(won.body["plan_id"], lost.body["plan_id"])
        self.assertEqual((won.body["replayed"], lost.body["replayed"]), (False, True))
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_a_dashboard_submission_retried_after_its_plan_finished_still_replays(self, _health):
        service, _, _ = self.service(self.plan_for)
        first = service.commit(service.prepare("fix tests", cwd=self.repo, scopes=["src/**"], submission_id="wp-0000000000000001").prepared, actor=ACTOR)
        self.finish_every_task()
        again = service.prepare("fix tests", cwd=self.repo, scopes=["src/**"], submission_id="wp-0000000000000001")
        self.assertIsNone(again.prepared)      # the same submission is the same attempt, finished or not
        self.assertEqual((again.body["plan_id"], again.body["replayed"]), (first.body["plan_id"], True))

    def test_controller_alone_binds_placeholder_and_rejects_direct_digest(self):
        request = type("Request", (), {"repository_id": "example/forgecommand", "prompt": "fix", "base_sha": self.controller.git.resolve(self.repo, "main"), "created_at": datetime(2026, 9, 23, tzinfo=UTC).isoformat()})()
        draft = self.plan_for(request)
        self.assertEqual(draft.plan_spec.brief_digest, PLANNER_BRIEF_DIGEST_PLACEHOLDER)
        bound = self.controller.bind_planner_draft(draft.brief, draft.plan_spec)
        self.assertEqual(bound.brief_digest, draft.brief.digest)
        body = draft.plan_spec.to_object(); body["brief_digest"] = draft.brief.digest
        with self.assertRaisesRegex(ConductorError, "placeholder"):
            self.controller.bind_planner_draft(draft.brief, PlanSpec.from_object(body))

    def test_nonplaceholder_direct_adapter_plan_creates_zero_state(self):
        def bypass(request):
            draft = self.plan_for(request)
            body = draft.plan_spec.to_object(); body["brief_digest"] = draft.brief.digest
            return StructuredPlan(draft.brief, PlanSpec.from_object(body))
        service, _, _ = self.service(bypass)
        with self.assertRaisesRegex(ConductorError, "PLAN_SHAPE_INVALID"):
            service.run("fix", cwd=self.repo, actor=ACTOR, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"])
        self.assert_no_planner_state()

    def test_direct_adapter_cannot_bypass_request_bound_timestamp(self):
        def bypass(request):
            draft = self.plan_for(request)
            body = draft.brief.to_object(); body["created_at"] = datetime(2026, 9, 24, tzinfo=UTC).isoformat()
            return StructuredPlan(TaskBrief.from_object(body), draft.plan_spec)
        service, _, _ = self.service(bypass)
        with self.assertRaisesRegex(ConductorError, "TASK_BRIEF_INVALID"):
            service.run("fix", cwd=self.repo, actor=ACTOR, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"])
        self.assert_no_planner_state()

    def test_low_fallback_and_high_block_do_not_bypass_router_policy(self):
        codex, local = Mock(), Mock(); local.complete.return_value = Clarification(("Which test?",))
        codex.complete.side_effect = StructuredAgentUnavailable("down")
        router = PlannerRouter(codex, local)
        low = router.complete(Mock(), risk_class="LOW")
        self.assertEqual(("conn-1", [item.connection_id for item in low.trace.unavailable]), (low.entry.connection_id, ["conn-0"]))
        with self.assertRaises(StructuredAgentUnavailable):
            router.complete(Mock(), risk_class="HIGH")

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_clarification_answers_continue_same_ephemeral_run_without_prior_state(self, _health):
        codex, local = Mock(), Mock()
        def complete(request):
            return self.plan_for(request) if request.context["clarification_answers"] else Clarification(("Which file?",))
        codex.complete.side_effect = complete
        service = RunService(self.controller, router=PlannerRouter(codex, local))
        first = service.run("fix", cwd=self.repo, actor=ACTOR)
        self.assertEqual(first.status, "NEEDS_CLARIFICATION")
        self.assert_no_planner_state()
        second = service.run("fix", cwd=self.repo, actor=ACTOR, clarification_answers=["src/app.py"])
        self.assertEqual(second.status, "PLANNED")
        self.assertEqual(codex.complete.call_count, 2)

    # ---- the controller's own planner list (Stage 17b.1): a tool connection runs through the durable lifecycle, a local model is asked directly
    def listed_service(self, *, tool_qualified: bool = True, local: bool = True):
        executable = job_world.fake_tool(self.temp.name)
        tool = job_world.tool_connection("tool-a", executable)
        connections = [tool] + ([job_world.local_connection("local-a")] if local else [])
        job_world.declare_roles(self.controller, "local-large", "planner", "reviewer", "approval_recommender", "answer")
        job_world.assign(self.controller.db, connections, {"planner": [item["id"] for item in connections]})
        routes = job_world.tool_routes(self.controller, executable, qualifier=job_world.qualified_everywhere(["local-a"]))
        if tool_qualified:
            job_world.qualify(routes, tool, "planner")
        service = RunService(self.controller, jobs=routes)
        service.tool_identity_inspector = Mock(return_value={"executable_path": executable, "build": "example-tool 1.0", "harness_digest": "a" * 64})
        return service, tool, executable

    def fake_supervisor_kwargs(self, stdout: bytes):
        from forgecommand.assistant_process_supervisor import IdentityRead, _Temporary
        return {
            "process_factory": lambda *_args, **_kwargs: __import__("tests.test_assistant_process_supervisor", fromlist=["_Process"])._Process(stdout),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "a" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/schema.json", lambda: None),
            "environment": {"HOME": "fake", "PATH": "fake"},
        }

    def stale_tool_invocation(self, service, entry, *, token: str = "a"):
        """Leave a bound STARTED record as if the controller stopped before finalizing it."""
        request = PlannerRequest(
            repository_id="example/forgecommand", base_sha=self.controller.git.resolve(self.repo, "main"), prompt=f"recover {token}",
            context={"requested_write_scope": ["src/**"], "requested_checks": [], "risk_class": "LOW"},
            created_at="2026-10-23T12:00:00+00:00",
        )
        pending = service._invoke_tool(entry, request, intent_digest=token * 64, digest_of_list="b" * 64)
        self.assertIsInstance(pending, PendingAssistantInvocation)
        self.assertEqual(["STARTED"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (pending.invocation_id,))])
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (pending.invocation_id,))))
        return pending

    def own_the_controller(self):
        """Take the controller's exclusive lock for this test, as ``serve`` or an exclusive command does: only its holder reconciles an earlier planner's records (C-0)."""
        if getattr(self, "_owner_lock", None) is None:
            from forgecommand.controller_lock import acquire_controller_lock
            self._owner_lock = acquire_controller_lock(Path(self.controller.settings.database).parent, purpose="test")
            self.addCleanup(self._owner_lock.release)

    def restarted_tool_service(self, service, stdout: bytes, *, owner: bool = True):
        if owner:
            self.own_the_controller()   # a restarted controller process holds the lock
        fresh = RunService(self.controller, jobs=service.jobs)
        fresh.tool_identity_inspector = service.tool_identity_inspector
        fresh.tool_supervisor_kwargs = self.fake_supervisor_kwargs(stdout)
        return fresh

    def no_assistant_evidence(self):
        for table in ("assistant_invocation_intents", "assistant_invocation_events", "assistant_process_bindings", "assistant_cancellation_events", "adapter_usage_observations"):
            self.assertEqual(self.controller.db.query(f"SELECT * FROM {table}"), [], table)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_a_fresh_install_has_no_planner_and_the_request_waits_with_the_command_that_fixes_it(self, _health):
        service = RunService(self.controller)
        outcome = service.run("fix tests", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.assertEqual((outcome.status, outcome.body["failure_class"]), ("BLOCKED", "UNAVAILABLE_RUNTIME"))
        self.assertIn("No planner could plan this: no planner is assigned", outcome.body["reason"])
        self.assertIn("forgecommand jobs assign planner", outcome.body["reason"])
        self.assert_no_planner_state()
        self.no_assistant_evidence()
        evidence = self.controller.db.query("SELECT job,outcome,connection_id FROM job_route_evidence")
        self.assertEqual([("planner", "NO_ROUTE", None)], [tuple(row) for row in evidence])

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_an_unqualified_tool_is_skipped_before_the_tool_is_inspected_or_any_evidence_is_written(self, _health):
        service, _tool, _executable = self.listed_service(tool_qualified=False, local=False)
        outcome = service.run("cutover", cwd=self.repo, actor=ACTOR, scopes=["src/**"])
        self.assertEqual((outcome.status, outcome.body["failure_class"]), ("BLOCKED", "UNAVAILABLE_RUNTIME"))
        self.assertIn("it has not been qualified for the planner job", outcome.body["reason"])
        service.tool_identity_inspector.assert_not_called()
        self.no_assistant_evidence()
        self.assertEqual(self.controller.db.query("SELECT * FROM structured_invocations"), [])
        skipped = json.loads(self.controller.db.query("SELECT skipped_json FROM job_route_evidence")[0]["skipped_json"])
        self.assertEqual([("tool-a", "NOT_QUALIFIED")], [(item["connection_id"], item["reason_code"]) for item in skipped])

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_list_fallbacks_follow_the_risk_rules(self, _health):
        service, _tool, _executable = self.listed_service()
        service.tool_identity_inspector = Mock(side_effect=StructuredAgentUnavailable("the tool is not installed"))
        local = Mock()

        def local_plan(request):
            draft = self.plan_for(request)
            body = draft.brief.to_object()
            body["brief_id"] = "brief-" + request.prompt.replace(" ", "-")
            return StructuredPlan(TaskBrief.from_object(body), draft.plan_spec)
        local.complete.side_effect = local_plan
        self.controller.dispatch_task = Mock(return_value={"state": "RUNNING"})
        with patch("forgecommand.job_routes.LocalStructuredAdapter", return_value=local):
            low = service.run("low fallback", cwd=self.repo, actor=ACTOR, risk="LOW", scopes=["src/**"])
            medium = service.run("medium fallback", cwd=self.repo, actor=ACTOR, risk="MEDIUM", scopes=["src/**"])
            high = service.run("high blocked", cwd=self.repo, actor=ACTOR, risk="HIGH", scopes=["src/**"])
            critical = service.run("critical blocked", cwd=self.repo, actor=ACTOR, risk="CRITICAL", scopes=["src/**"])
        self.assertEqual((low.status, medium.status), ("PLANNED", "PLANNED"), medium.body)
        for outcome in (high, critical):
            self.assertEqual((outcome.status, outcome.body["failure_class"]), ("BLOCKED", "UNAVAILABLE_RUNTIME"))
            self.assertIn("first usable planner only", outcome.body["reason"])
        self.assertEqual(local.complete.call_count, 2)
        self.no_assistant_evidence()
        modes = [(row["mode"], row["fallback_from"]) for row in self.controller.db.query("SELECT mode,fallback_from FROM structured_invocations ORDER BY created_at")]
        self.assertEqual([("LOCAL_FALLBACK", "CODEX")] * 2, modes)         # the persisted spelling is kept; which connection answered is in the route evidence
        used = [(row["connection_id"], row["list_position"], row["cloud_route"]) for row in self.controller.db.query("SELECT * FROM job_route_evidence WHERE outcome='USED'")]
        self.assertEqual([("local-a", 1, 0)] * 2, used)

    def test_a_local_only_run_never_inspects_the_tool(self):
        service, _tool, _executable = self.listed_service()
        local = Mock(); local.complete.return_value = Clarification(("Which file?",))
        with patch("forgecommand.job_routes.LocalStructuredAdapter", return_value=local):
            outcome = service.run("local", cwd=self.repo, actor=ACTOR, local_only=True)
        self.assertEqual(outcome.status, "NEEDS_CLARIFICATION")
        service.tool_identity_inspector.assert_not_called()

    def test_a_tool_bundle_is_lazy_cached_and_uses_the_exact_supervisor(self):
        from forgecommand.assistant_process_supervisor import ToolPlannerProcessSupervisor
        service, _tool, executable = self.listed_service()
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(b"")
        self.assertEqual({}, service._tool_bundles)
        entry = service.router.entries()[0]
        profile, runner, spec = service._tool_bundle(entry)
        same_profile, same_runner, _ = service._tool_bundle(entry)
        self.assertIs(profile, same_profile)
        self.assertIs(runner, same_runner)
        lifecycle, registry = service._tool_bundles[profile.envelope.object_id][1:3]
        supervisor = lifecycle.supervisor
        self.assertIsInstance(supervisor, ToolPlannerProcessSupervisor)
        self.assertIs(runner._implementation, supervisor)
        self.assertIs(runner._lifecycle, lifecycle)
        self.assertEqual((supervisor,), tuple(registry._compiled.values()))
        self.assertRegex(profile.envelope.object_id, r"^tool-[0-9a-f]{20}-planner-v1$")
        self.assertEqual(("codex-cli", "openai", "example-model"), (profile.envelope.payload["adapter_kind"], profile.envelope.payload["provider"], profile.envelope.payload["model"]))
        self.assertEqual(executable, profile.envelope.payload["executable"])
        self.assertEqual("high", supervisor.reasoning_effort)
        self.assertTrue(all(callable(getattr(supervisor, name)) for name in ("complete", "cancel", "telemetry")))

    def test_a_changed_model_is_a_different_profile(self):
        service, tool, executable = self.listed_service()
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(b"")
        first = service._tool_profile(service.router.entries()[0])[0].envelope.object_id
        job_world.assign(self.controller.db, [{**tool, "model": "another-model"}, job_world.local_connection("local-a")], {"planner": ["tool-a", "local-a"]})
        second = service._tool_profile(service.router.entries()[0])[0].envelope.object_id
        self.assertNotEqual(first, second)

    def test_the_lifecycle_planner_uses_its_own_pending_finalizer(self):
        """A pending handle from the controller's own bundle is never finalized by the generic runner."""
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode())
        outcome = service.run("clarify", cwd=self.repo, actor=ACTOR)
        self.assertEqual("NEEDS_CLARIFICATION", outcome.status)
        self.assertEqual(["STARTED", "CLARIFICATION"], [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id")])
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM adapter_usage_observations")))
        self.assertEqual("tool-a", self.controller.db.query("SELECT connection_id FROM job_route_evidence WHERE outcome='USED'")[0]["connection_id"])

    def test_new_tool_bundle_reconciles_a_bound_same_profile_restart_before_next_launch(self):
        from forgecommand.assistant_process_supervisor import IdentityRead, _Temporary

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        stale = self.stale_tool_invocation(service, service.router.entries()[0])

        fresh = self.restarted_tool_service(service, answer)
        image = b"\x89PNG\r\n\x1a\n" + b"p" * 30
        spawned = []

        def temporary():
            directory = tempfile.mkdtemp()
            return _Temporary(directory, str(Path(directory) / "schema.json"), lambda: shutil.rmtree(directory))

        def process(argv, **_kwargs):
            spawned.append(argv)
            return __import__("tests.test_assistant_process_supervisor", fromlist=["_Process"])._Process(answer)

        fresh.tool_supervisor_kwargs = {
            "process_factory": process,
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "a" * 64),
            "temporary_factory": temporary,
            "environment": {"HOME": "fake", "PATH": "fake"},
        }
        fresh._picture_source = lambda digest, size: image if (digest, size) == (hashlib.sha256(image).hexdigest(), len(image)) else b""
        from forgecommand.assistant_lifecycle import AssistantLifecycleController, RestartIdentityRead

        def lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            lifecycle._restart_identity_reader = lambda _identity: RestartIdentityRead("ABSENT")
            return lifecycle

        fresh.lifecycle_factory = lifecycle_factory
        entry = fresh.router.entries()[0]
        fresh._tool_bundle(entry)
        self.assertEqual(["STARTED", "UNKNOWN"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))])
        cancellation = self.controller.db.query(
            "SELECT event_type,stop_proven FROM assistant_cancellation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))
        self.assertEqual([("CANCEL_REQUESTED", None), ("UNKNOWN", 1)], [tuple(row) for row in cancellation])

        request = PlannerRequest(
            repository_id="example/forgecommand", base_sha=self.controller.git.resolve(self.repo, "main"), prompt="recover picture",
            context={"requested_write_scope": ["src/**"], "requested_checks": [], "risk_class": "LOW", "request_documents": {"documents": [
                {"name": "shot.png", "digest": hashlib.sha256(image).hexdigest(), "size_bytes": len(image), "attached_as_picture": True}
            ]}}, created_at="2026-10-23T12:00:00+00:00",
        )
        next_pending = fresh._invoke_tool(entry, request, intent_digest="c" * 64, digest_of_list="b" * 64)
        self.assertIsInstance(next_pending, PendingAssistantInvocation)
        self.assertNotEqual(stale.invocation_id, next_pending.invocation_id)
        self.assertEqual(2, len(self.controller.db.query("SELECT * FROM assistant_process_bindings")))
        self.assertIn("--image", spawned[0])

    def assert_new_tool_bundle_keeps_restart_identity_fail_closed(self, state: str, token: str):
        from forgecommand.assistant_lifecycle import AssistantLifecycleController, RestartIdentityRead

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        stale = self.stale_tool_invocation(service, service.router.entries()[0], token=token)
        signals = []
        fresh = self.restarted_tool_service(service, answer)
        spawned = []
        kwargs = self.fake_supervisor_kwargs(answer)
        kwargs["process_factory"] = lambda *_args, **_kwargs: spawned.append(True)
        fresh.tool_supervisor_kwargs = kwargs

        def lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            lifecycle._restart_identity_reader = lambda identity: RestartIdentityRead(state, identity if state == "MATCH" else None)
            lifecycle._signal_sender = lambda pgid, signal: signals.append((pgid, signal))
            lifecycle._waiter = lambda _seconds: None
            return lifecycle

        fresh.lifecycle_factory = lifecycle_factory
        entry = fresh.router.entries()[0]
        with self.assertRaisesRegex(ConfigurationError, "planner runtime for tool-a.*unavailable"):
            fresh._tool_bundle(entry)
        self.assertEqual(["STARTED", "UNKNOWN"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))])
        self.assertEqual(0, self.controller.db.query(
            "SELECT stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'", (stale.invocation_id,))[0]["stop_proven"])
        self.assertEqual({}, fresh._tool_bundles)
        self.assertEqual([], spawned)
        if state == "UNREADABLE":
            self.assertEqual([], signals)
        else:
            self.assertGreaterEqual(len(signals), 2)

        retry = self.restarted_tool_service(service, answer)

        def retry_lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            lifecycle._restart_identity_reader = lambda _identity: RestartIdentityRead("ABSENT")
            return lifecycle

        retry.lifecycle_factory = retry_lifecycle_factory
        retry._tool_bundle(entry)
        self.assertEqual(1, len(retry._tool_bundles))

    def test_new_tool_bundle_keeps_unreadable_restart_identity_fail_closed(self):
        self.assert_new_tool_bundle_keeps_restart_identity_fail_closed("UNREADABLE", "d")

    def test_new_tool_bundle_keeps_present_restart_identity_fail_closed(self):
        self.assert_new_tool_bundle_keeps_restart_identity_fail_closed("MATCH", "e")

    def test_new_tool_bundle_does_not_reconcile_a_different_profile(self):
        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        stale = self.stale_tool_invocation(service, service.router.entries()[0])
        job_world.assign(self.controller.db, [{**tool, "model": "another-model"}], {"planner": ["tool-a"]})

        fresh = self.restarted_tool_service(service, answer)
        profile, _runner, _spec = fresh._tool_bundle(fresh.router.entries()[0])
        old_adapter = self.controller.db.query(
            "SELECT adapter_id FROM assistant_invocation_intents WHERE invocation_id=?", (stale.invocation_id,))[0]["adapter_id"]
        self.assertNotEqual(old_adapter, profile.envelope.object_id)
        self.assertEqual(["STARTED"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))])
        self.assertEqual([], self.controller.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (stale.invocation_id,)))

    def test_a_service_that_does_not_own_the_controller_never_acts_on_another_services_live_planner(self):
        """C-0: service A holds a pending planner result; service B on the same database (no controller lock) must neither signal nor end A's record, and A's result still commits."""
        from forgecommand.assistant_lifecycle import AssistantLifecycleController, RestartIdentityRead

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        entry = service.router.entries()[0]
        stale = self.stale_tool_invocation(service, entry)
        tables = ("assistant_invocation_events", "assistant_cancellation_events", "assistant_process_bindings", "adapter_usage_observations")
        before = {table: [tuple(row) for row in self.controller.db.query(f"SELECT * FROM {table}")] for table in tables}
        signals = []
        second = self.restarted_tool_service(service, answer, owner=False)

        def lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            lifecycle._restart_identity_reader = lambda identity: RestartIdentityRead("MATCH", identity)   # the worst case: the process looks present
            lifecycle._signal_sender = lambda pgid, signal: signals.append((pgid, signal))
            lifecycle._waiter = lambda _seconds: None
            return lifecycle

        second.lifecycle_factory = lifecycle_factory
        with self.assertRaisesRegex(ConfigurationError, "planner runtime for tool-a.*unavailable.*another running controller"):
            second._tool_bundle(entry)
        self.assertEqual([], signals)
        self.assertEqual({}, second._tool_bundles)
        self.assertEqual(before, {table: [tuple(row) for row in self.controller.db.query(f"SELECT * FROM {table}")] for table in tables})
        # The first owner's held result still commits.
        _profile, runner, _spec = service._tool_bundle(entry)
        runner.finalize_clarification(stale, actor="controller", reason="validated-clarification")
        self.assertEqual(["STARTED", "CLARIFICATION"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))])

    def test_concurrent_first_calls_build_exactly_one_lifecycle(self):
        import threading
        from forgecommand.assistant_lifecycle import AssistantLifecycleController

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        self.own_the_controller()
        built = []

        def lifecycle_factory(*args, **kwargs):
            built.append(1)
            time.sleep(0.05)   # wide enough for a second thread to race in if construction were not serialised
            return AssistantLifecycleController.create(*args, **kwargs)

        service.lifecycle_factory = lifecycle_factory
        entry = service.router.entries()[0]
        runners, errors, barrier = [], [], threading.Barrier(6)

        def call():
            barrier.wait()
            try:
                runners.append(service._tool_bundle(entry)[1])
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=call) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertEqual([], errors)
        self.assertEqual(1, len(built))
        self.assertEqual(1, len({id(runner) for runner in runners}))
        self.assertEqual(6, len(runners))

    def test_a_quarantined_planner_says_why_and_what_to_do(self):
        from forgecommand.assistant_lifecycle import AssistantLifecycleController

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        self.own_the_controller()

        def lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            lifecycle._quarantined = True
            return lifecycle

        service.lifecycle_factory = lifecycle_factory
        with self.assertRaises(ConfigurationError) as caught:
            service._tool_bundle(service.router.entries()[0])
        message = str(caught.exception)
        self.assertIn("could not be proven stopped", message)
        self.assertIn("restart the controller", message)

    def test_reconciliation_deadline_does_not_cache_or_launch_with_a_stale_started_row(self):
        from forgecommand.assistant_lifecycle import AssistantLifecycleController

        answer = json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        service, _tool, _executable = self.listed_service(local=False)
        service.tool_supervisor_kwargs = self.fake_supervisor_kwargs(answer)
        stale = self.stale_tool_invocation(service, service.router.entries()[0])
        spawned = []
        fresh = self.restarted_tool_service(service, answer)
        kwargs = self.fake_supervisor_kwargs(answer)
        kwargs["process_factory"] = lambda *_args, **_kwargs: spawned.append(True)
        fresh.tool_supervisor_kwargs = kwargs

        def lifecycle_factory(*args, **kwargs):
            lifecycle = AssistantLifecycleController.create(*args, **kwargs)
            readings = iter((0.0, 7.0, 7.0))
            lifecycle._monotonic = lambda: next(readings)
            return lifecycle

        fresh.lifecycle_factory = lifecycle_factory
        entry = fresh.router.entries()[0]
        with self.assertRaisesRegex(ConfigurationError, "planner runtime for tool-a.*unavailable"):
            fresh._tool_bundle(entry)
        self.assertEqual({}, fresh._tool_bundles)
        self.assertEqual([], spawned)
        self.assertEqual(["STARTED"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (stale.invocation_id,))])

    def test_the_durable_tool_result_carries_the_exact_request_sent_to_the_process(self):
        service, _tool, _executable = self.listed_service(local=False)
        request = PlannerRequest(
            repository_id="example/forgecommand", base_sha=self.controller.git.resolve(self.repo, "main"), prompt="inspect the picture",
            context={"requested_write_scope": ["src/**"], "requested_checks": [], "risk_class": "LOW", "request_documents": {"documents": [
                {"name": "shot.png", "digest": "d" * 64, "size_bytes": 7, "attached_as_picture": True}
            ]}}, created_at="2026-10-23T12:00:00+00:00",
        )
        runner = Mock()
        service._tool_bundle = Mock(return_value=(Mock(), runner, Mock()))

        def invoke(_entry, delivered, **_kwargs):
            self.assertIs(request, delivered)
            answer = self.plan_for(delivered)
            output = {"task_brief": answer.brief.to_object(), "plan_spec": answer.plan_spec.to_object()}
            return PendingAssistantInvocation("inv-1", "SUCCEEDED", output, response_digest(answer), "event-1", "e" * 64)

        service._invoke_tool = Mock(side_effect=invoke)
        planned = service._call_entry(service.router.entries()[0], request, intent_digest="i" * 64, digest_of_list="l" * 64, submission_id=None)
        self.assertIs(request, planned.request)
        self.assertEqual(request.digest, planned.request.digest)
        self.assertTrue(planned.request.context["request_documents"]["documents"][0]["attached_as_picture"])


if __name__ == "__main__":
    unittest.main()
