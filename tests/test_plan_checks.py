"""Stage 16g (D-031, F-051): a plan whose checks the sandbox cannot run never reaches a person, and a confirmed plan that cannot run repairs itself.

Fakes only: a deterministic planner (no model, no network), a real throwaway controller root and database, a fake ACP runtime start.
Nothing here touches a live root.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import plan_checks
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError, PlanDefect
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.acp import (
    CommandPolicy, _validated_omp_bash_patterns, normalize_omp_terminal_command, process_identity, validate_required_check,
)
from forgecommand.states import TaskState
from forgecommand.stopped_work import StoppedWork
from forgecommand.structured_agents import (
    PLANNER_BRIEF_DIGEST_PLACEHOLDER, PlannerRequest, StructuredPlan, planning_contract,
)
from forgecommand.agent_tools import ToolPlannerAdapter, ToolSpec
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.cloud_fixtures import allow_cloud
from tests.test_request_flow import RequestWorld, sorted_as
from tests.agent_tool_seam import stand_in_agent_tool

RUNNABLE = "python3 -m unittest discover -s tests"
LIVE_CASE = "python -m py_compile x.py"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ================================================================================================ pure rules
class RuleTests(unittest.TestCase):
    def test_python_becomes_python3_and_nothing_else_is_rewritten(self) -> None:
        self.assertEqual("python3 -m py_compile x.py", plan_checks.normalise_check("python -m py_compile x.py"))
        self.assertEqual("env PYTHONPATH=src python3 -m unittest discover -s tests",
                         plan_checks.normalise_check("env PYTHONPATH=src python -m unittest discover -s tests"))
        for unchanged in ("python3 -m py_compile x.py", "pytest -q", "make test", "python3 -m unittest", "pythonx -m a", "/usr/bin/python -m a",
                          "echo python -m a", "env PYTHONPATH=src python3 -m unittest tests.test_a"):
            with self.subTest(unchanged):
                self.assertEqual(unchanged, plan_checks.normalise_check(unchanged))
        # Arguments are never added, removed or reordered: the rest of the text is byte-identical.
        self.assertEqual("python3   -m   compileall   -q   src", plan_checks.normalise_check("python   -m   compileall   -q   src"))

    def test_a_check_is_runnable_as_written_normalisable_or_rejected(self) -> None:
        self.assertEqual((False, True), (plan_checks.assess(RUNNABLE).normalised, plan_checks.assess(RUNNABLE).runnable))
        live = plan_checks.assess(LIVE_CASE)
        self.assertEqual((True, True, "python3 -m py_compile x.py"), (live.normalised, live.runnable, live.final))
        refused = plan_checks.assess("pytest -q")
        self.assertFalse(refused.runnable)
        self.assertEqual("pytest -q", refused.final)  # a refused check is reported exactly as the planner wrote it
        # Normalising is not enough when python3 itself is not an allowed form.
        self.assertFalse(plan_checks.assess("python -m unittest").runnable)

    def test_planning_and_dispatch_apply_the_same_command_policy(self) -> None:
        samples = [RUNNABLE, LIVE_CASE, "python3 -m py_compile a/b.py c.py", "python3 -m py_compile ../a.py", "python3 -m py_compile -x a.py", "python3 -m py_compile /etc/x.py",
                   "pytest -q", "python3 -m unittest", "python3 -m compileall -q src", "env PYTHONPATH=src python3 -m unittest tests.test_a", "env PYTHONPATH=/abs python3 -m unittest tests.test_a",
                   "python3 -m unittest tests/test_a.py; rm -rf x", "git status --short", "git push origin main", "bash -c ls"]
        for check in samples:
            with self.subTest(check):
                policy = CommandPolicy(worktree=Path("/nonexistent"), required_checks=(check,), write_scope=(), agent_workspace_root="/workspace")
                try:
                    executable, arguments = normalize_omp_terminal_command(check, None, arguments_present=False)
                    dispatch_accepts = policy.validate(executable, arguments, "/workspace").kind == "required-check"  # read-only inspection is allowed to a worker, not as a check
                except ConductorError:
                    dispatch_accepts = False
                self.assertEqual(dispatch_accepts, plan_checks.problem_with(check) is None)
                try:
                    _validated_omp_bash_patterns([check])
                    configuration_accepts = True
                except ConductorError:
                    configuration_accepts = False
                self.assertEqual(dispatch_accepts, configuration_accepts)

    def test_every_form_the_planner_is_told_about_really_runs(self) -> None:
        concrete = {"python3 -m unittest tests/test_example.py": "python3 -m unittest tests/test_example.py", "python3 -m py_compile path/to/file.py": "python3 -m py_compile path/to/file.py",
                    "python3 -m compileall -q path": "python3 -m compileall -q path"}
        for form in plan_checks.ALLOWED_CHECK_FORMS:
            command = form.split("  (")[0]
            command = concrete.get(command, command)
            with self.subTest(form):
                self.assertIsNone(plan_checks.problem_with(command), command)

    def test_the_planner_prompt_states_the_allowed_check_commands_up_front(self) -> None:
        profiles = [{"task_type": "implementation", "model_role": "implementation"}]
        request = PlannerRequest(repository_id=REPOSITORY, base_sha="a" * 40, prompt="make a script", context={
            "requested_write_scope": [], "requested_checks": [], "risk_class": "LOW", "execution_profiles": profiles},
                                 created_at="2026-10-09T00:00:00+00:00")
        contract = planning_contract(request)
        self.assertEqual(list(plan_checks.ALLOWED_CHECK_FORMS), contract["allowed_check_commands"])
        self.assertEqual(profiles, contract["execution_profiles"])
        self.assertIn("execution_profiles", contract["node"]["execution_profile_rule"])
        self.assertTrue(any("allowed_check_commands" in rule for rule in contract["plan_rules"]))
        self.assertNotIn("plan_feedback", contract)
        again = planning_contract(replace(request, context={**request.context, "plan_feedback": ["`pytest -q` cannot run"]}))
        self.assertEqual(["`pytest -q` cannot run"], again["plan_feedback"])
        # The provider-facing prompt carries it: capture what the real adapter would send.
        sent: list[str] = []

        def runner(argv, **kwargs):
            sent.append(kwargs["input"])
            raise OSError("no model in tests")

        with self.assertRaises(ConductorError):
            ToolPlannerAdapter(ToolSpec("codex-cli", "example-model", "high", "/opt/example/tool"), runner=runner).complete(request)
        self.assertIn("python3 -m py_compile path/to/file.py", sent[0])
        self.assertIn("allowed_check_commands", sent[0])


    def test_unchecked_steps_are_found_only_when_the_deployment_does_not_accept_unchecked_results(self) -> None:
        from types import SimpleNamespace
        nodes = [SimpleNamespace(node_id="a", title="Write the script", write_scope=("src/**",), checks=()),
                 SimpleNamespace(node_id="b", title="Check it", write_scope=("src/**",), checks=("python3 -m py_compile src/a.py",))]
        self.assertEqual(["Write the script"], plan_checks.unchecked_steps(nodes, allow_unchecked=False))
        self.assertEqual([], plan_checks.unchecked_steps(nodes, allow_unchecked=True))
        feedback = plan_checks.unchecked_feedback(["Write the script"])
        self.assertIn("python3 -m py_compile <file>", feedback)
        self.assertIn(plan_checks.allowed_words(), feedback)

    def test_the_planner_prompt_requires_a_check_for_every_step_that_changes_files(self) -> None:
        request = PlannerRequest(repository_id=REPOSITORY, base_sha="a" * 40, prompt="make a script", context={"requested_write_scope": [], "requested_checks": [], "risk_class": "LOW"},
                                 created_at="2026-10-09T00:00:00+00:00")
        contract = planning_contract(request)
        self.assertTrue(any("must list at least one check" in rule for rule in contract["plan_rules"]))
        # The example the planner copies never shows a step that changes files with an empty list of checks.
        self.assertTrue(contract["example"]["plan_spec"]["nodes"][0]["checks"])


# ================================================================================================ planning
class PlanningWorld(RequestWorld):
    """The request world with a planner whose checks the test chooses, one list per planner call (the last list repeats)."""

    def setUp(self) -> None:
        self.script: list[list[str]] = [[RUNNABLE]]
        self.task_types = ["implementation"]
        self.scopes = ["docs/**"]
        self.seen: list[PlannerRequest] = []
        super().setUp()

    def plan_for(self, request: PlannerRequest) -> StructuredPlan:
        self.seen.append(request)
        index = len(self.seen) - 1
        checks = self.script[min(index, len(self.script) - 1)]
        task_type = self.task_types[min(index, len(self.task_types) - 1)]
        scope = self.scopes[min(index, len(self.scopes) - 1)]
        body = TaskBrief.legacy(task_id="dash-plan", repository_id=request.repository_id, objective=request.prompt, write_scope=[scope], checks=checks,
                                created_at=request.created_at, submitter_identity="planner").to_object()
        body["context_sources"] = [f"git:{request.base_sha}"]
        brief = TaskBrief.from_object(body)
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "test-planner/1", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": request.repository_id,
            "nodes": [{"node_id": "change", "task_type": task_type, "title": "Update the docs", "objective": request.prompt, "dependencies": [], "read_scope": [scope],
                       "write_scope": [scope], "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1,
                       "checks": checks, "required_inputs": ["brief"], "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}]}],
        })
        return StructuredPlan(brief, spec)

    def planned(self, text: str = "generate a simple python script") -> dict:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        request_id = self.ask(text, risk="LOW", allow_cloud=True, repository_id=REPOSITORY)["request_id"]
        return self.view(request_id)

    def task_checks(self) -> list[list[str]]:
        return [json.loads(row["required_checks_json"]) for row in self.db.query("SELECT required_checks_json FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4') ORDER BY created_at")]


class PlanningValidationTests(PlanningWorld):
    def test_an_unsupported_execution_profile_and_absolute_scope_are_replanned_before_review(self) -> None:
        self.task_types = ["deployment_validation", "implementation"]
        self.scopes = ["/another/repository/**", "docs/**"]
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual(2, len(self.seen))
        feedback = " ".join(self.seen[1].context["plan_feedback"])
        self.assertIn("deployment_validation", feedback)
        self.assertIn("repository-relative scopes", feedback)
        profiles = self.seen[0].context["execution_profiles"]
        self.assertIn({"task_type": "implementation", "model_role": "implementation"}, profiles)
        self.assertNotIn({"task_type": "deployment_validation", "model_role": "implementation"}, profiles)

    def test_a_persistently_unsupported_execution_profile_stops_after_two_replans(self) -> None:
        self.task_types = ["deployment_validation"]
        view = self.planned()
        self.assertEqual("FAILED", view["state"], view)
        self.assertEqual(3, len(self.seen))
        self.assertIn("deployment_validation", view["reason"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_the_non_dashboard_path_blocks_an_unsupported_execution_profile_once(self) -> None:
        self.task_types = ["deployment_validation"]
        outcome = self.run_service.prepare("fix it", cwd=self.root, repository=REPOSITORY, scopes=["docs/**"])
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("deployment_validation", outcome.body["reason"])
        self.assertEqual(1, len(self.seen))

    def test_a_plan_whose_checks_can_run_is_shown_unchanged_with_no_notes(self) -> None:
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"])
        self.assertEqual([RUNNABLE], view["plan"]["view"]["checks"])
        self.assertNotIn("notes", view["plan"]["view"])
        self.assertEqual(1, len(self.seen))
        self.assertEqual([], self.audit("PLAN_CHECKS_NORMALISED") + self.audit("PLAN_REPLANNED"))

    def test_the_live_case_a_py_compile_check_is_normalised_recorded_and_runs(self) -> None:
        self.script = [[LIVE_CASE]]
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        plan = view["plan"]
        # The person sees the repaired check and a plain note saying what changed; the planner was asked once.
        self.assertEqual(["python3 -m py_compile x.py"], plan["view"]["checks"])
        self.assertEqual(["python3 -m py_compile x.py"], plan["view"]["tasks"][0]["checks"])
        self.assertIn("The controller changed the check `python -m py_compile x.py` to `python3 -m py_compile x.py`", plan["view"]["notes"][0])
        self.assertEqual(1, len(self.seen))
        recorded = self.audit("PLAN_CHECKS_NORMALISED")
        self.assertEqual(1, len(recorded))
        details = json.loads(recorded[0]["details_json"])
        self.assertEqual(("python -m py_compile x.py", "python3 -m py_compile x.py"), (details["check_before"], details["check_after"]))
        # People still confirm: nothing exists until they do.
        self.assertEqual((4, 0, 0), self.counts())
        confirmed_id, confirmed = self.confirm_plan(view)
        self.assertEqual([["python3 -m py_compile x.py"]], self.task_checks())
        # And it runs: the dispatch policy and the sandbox configuration accept exactly what was stored.
        stored = self.task_checks()[0][0]
        self.assertEqual("/usr/bin/python3", validate_required_check(stored).executable)
        self.assertEqual((stored,), _validated_omp_bash_patterns([stored]))
        task_id = self.db.query("SELECT task_id FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")[0]["task_id"]
        self.controller._enforce_plan_runnable(task_id)  # the dispatch gate finds nothing to change or refuse
        self.assertEqual([], self.audit("TASK_CHECKS_NORMALISED"))
        self.assertEqual([], self.audit("PLAN_DEFECT_FOUND"))

    def confirm_plan(self, view: dict) -> tuple[str, dict]:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return view["request_id"], self.view(view["request_id"])

    def test_a_rejected_check_goes_back_to_the_planner_with_the_allowed_commands_and_then_succeeds(self) -> None:
        self.script = [["pytest -q"], [RUNNABLE]]
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual(2, len(self.seen))
        self.assertNotIn("plan_feedback", self.seen[0].context)
        feedback = " ".join(self.seen[1].context["plan_feedback"])
        self.assertIn("`pytest -q`", feedback)
        self.assertIn("python3 -m py_compile path/to/file.py", feedback)  # what the sandbox can run
        self.assertEqual("generate a simple python script", self.seen[1].prompt)  # the person's own words, unchanged
        self.assertNotEqual(self.seen[0].digest, self.seen[1].digest)
        self.assertEqual([RUNNABLE], view["plan"]["view"]["checks"])
        self.assertIn("asked again", view["plan"]["view"]["notes"][0])
        replans = self.audit("PLAN_REPLANNED")
        self.assertEqual(1, len(replans))
        self.assertIn("pytest -q", json.loads(replans[0]["details_json"])["rejected"])

    def test_a_check_that_stays_unrunnable_ends_in_a_plain_explanation_after_two_replans(self) -> None:
        self.script = [["pytest -q"]]
        view = self.planned()
        self.assertEqual(3, len(self.seen))  # the first plan and at most two re-plans
        self.assertEqual("FAILED", view["state"])
        reason = view["reason"]
        for phrase in ("The plan needed to run `pytest -q`", "this sandbox does not provide", "Nothing was started", "check with python3 -m py_compile", "The sandbox can run:"):
            self.assertIn(phrase, reason)
        self.assertEqual((4, 0, 0), self.counts())
        status, _headers, listing = self.get("/api/v1/work-plans")
        self.assertEqual({"BLOCKED"}, {plan["status"] for plan in listing["plans"]})
        self.assertEqual(2, len(self.audit("PLAN_REPLANNED")))

    def test_checks_a_person_asked_for_are_normalised_or_refused_before_the_planner_is_called(self) -> None:
        service = self.run_service
        outcome = service.prepare("fix it", cwd=self.root, repository=REPOSITORY, checks=["pytest -q"], check_gate=True)
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("`pytest -q`", outcome.body["reason"])
        self.assertEqual([], self.seen)
        self.script = [["python3 -m compileall -q docs"]]
        outcome = service.prepare("fix it", cwd=self.root, repository=REPOSITORY, scopes=["docs/**"], checks=["python -m compileall -q docs"], check_gate=True)
        self.assertEqual("PREPARED", outcome.status)
        self.assertEqual(("python3 -m compileall -q docs",), outcome.prepared.brief.requested_checks)

    def test_the_command_line_path_without_the_gate_is_unchanged(self) -> None:
        self.script = [["pytest -q"]]
        outcome = self.run_service.prepare("fix it", cwd=self.root, repository=REPOSITORY, scopes=["docs/**"])
        self.assertEqual("PREPARED", outcome.status)  # `run` keeps its behaviour; dispatch repairs or stops the task instead
        self.assertEqual(1, len(self.seen))


    # ---------------------------------------------------------------- F-077: a step that changes files must list a check
    def test_a_step_that_changes_files_but_lists_no_check_goes_back_to_the_planner_and_then_succeeds(self) -> None:
        self.script = [[], [RUNNABLE]]
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual(2, len(self.seen))
        feedback = " ".join(self.seen[1].context["plan_feedback"])
        self.assertIn("change files but list no check", feedback)
        self.assertIn("`Update the docs`", feedback)
        self.assertIn("python3 -m py_compile", feedback)
        self.assertIn("python3 -m unittest discover -s tests", feedback)   # the allowed forms
        self.assertEqual([RUNNABLE], view["plan"]["view"]["checks"])
        self.assertEqual(1, len(self.audit("PLAN_REPLANNED")))

    def test_a_step_that_stays_unchecked_fails_the_plan_in_plain_words_after_two_replans(self) -> None:
        self.script = [[]]
        view = self.planned()
        self.assertEqual(3, len(self.seen))
        self.assertEqual("FAILED", view["state"])
        for phrase in ("changes files but names no way to check it", "`Update the docs`", "Nothing was started", "check with python3 -m py_compile", "The sandbox can run:"):
            self.assertIn(phrase, view["reason"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_allow_unchecked_results_keeps_the_existing_behaviour(self) -> None:
        self.script = [[]]
        settings = replace(self.controller.settings, allow_unchecked_results=True)
        with patch.object(self.controller, "settings", settings):
            view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual(1, len(self.seen))
        self.assertEqual([], self.audit("PLAN_REPLANNED"))

    def test_the_command_line_path_without_the_gate_still_accepts_a_plan_with_no_check(self) -> None:
        self.script = [[]]
        outcome = self.run_service.prepare("fix it", cwd=self.root, repository=REPOSITORY, scopes=["docs/**"])
        self.assertEqual("PREPARED", outcome.status)


# ================================================================================================ dispatch
class DispatchWorld(unittest.TestCase):
    """A real controller root with the ACP transport and a fake runtime start (no process, no model, no network)."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", allow_unchecked_results=True)
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller, version="omp/18.0.6")   # the launched copy is an older release, so its required checks are pre-allowed
        self.config_text: dict[str, str] = {}
        original = self.controller.create_attempt

        def scoped_attempt(task_id: str) -> dict:
            # An immutable scoped packet for a fake ACP supervisor (the same fixture technique the ACP dispatch tests use).
            self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
            try:
                packet = original(task_id)
            finally:
                self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
            packet["read_scope"] = ["README.md"]
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(packet, sort_keys=True), packet["attempt_id"]))
            return packet

        self.controller.create_attempt = scoped_attempt
        controller = self.controller
        config_text = self.config_text

        class Runner:
            def stop(self, token: bytes) -> bool:
                return bool(token)

        def fake_start(*, runner_id, token, launch, prompt, control_socket_path, task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            config_text["base"] = (control_socket_path.parent / "config" / "base.yml").read_text(encoding="utf-8")
            process = process_identity(__import__("os").getpid())
            controller.acp_store.transition(runner_id, "PREPARED", "STARTING", pid=__import__("os").getpid(), process=process)
            controller.acp_store.transition(runner_id, "STARTING", "READY", session_id="session")
            controller.acp_store.transition(runner_id, "READY", "RUNNING")
            runner = Runner()
            controller._acp_runners[runner_id] = (runner, token)
            return "session", runner

        self.controller._start_acp_runtime = fake_start

    def add(self, task_id: str, checks: list[str]) -> None:
        self.controller.add_task(task_id=task_id, repository_id="example/forgecommand", objective="edit", risk_class="LOW", documentation_policy="none", required_checks=checks)
        self.controller.refresh_ready()

    def audit(self, event_type: str, task_id: str | None = None) -> list:
        return self.controller.db.query("SELECT * FROM audit_events WHERE event_type=? AND (? IS NULL OR task_id=?) ORDER BY audit_id", (event_type, task_id, task_id))

    def stored_checks(self, task_id: str) -> list[str]:
        return json.loads(self.controller.db.query("SELECT required_checks_json FROM tasks WHERE task_id=?", (task_id,))[0]["required_checks_json"])


@patch("forgecommand.controller.endpoint_healthy", return_value=True)
class DispatchRecoveryTests(DispatchWorld):
    def test_a_mechanical_difference_is_fixed_recorded_and_the_task_dispatches(self, _health) -> None:
        self.add("LIVE", [LIVE_CASE])
        receipt = self.controller.dispatch_task("LIVE")
        self.assertEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks WHERE task_id='LIVE'")[0]["state"])
        self.assertEqual(["python3 -m py_compile x.py"], self.stored_checks("LIVE"))
        packet = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["task_packet_json"])
        self.assertEqual(["python3 -m py_compile x.py"], packet["required_checks"])
        self.assertIn('match: "python3 -m py_compile x.py"', self.config_text["base"])  # the sandbox allows exactly the normalised command (the fixture's agent program is omp/18.0.6, older than 18.11.0)
        recorded = json.loads(self.audit("TASK_CHECKS_NORMALISED", "LIVE")[0]["details_json"])
        self.assertEqual([LIVE_CASE], recorded["checks_before"])
        self.assertEqual(["python3 -m py_compile x.py"], recorded["checks_after"])
        self.assertEqual([], self.audit("PLAN_DEFECT_FOUND"))

    def test_a_refused_check_stops_the_task_before_anything_is_created_and_records_why(self, _health) -> None:
        self.add("BAD", ["pytest -q"])
        with self.assertRaises(PlanDefect) as caught:
            self.controller.dispatch_task("BAD")
        self.assertEqual(("check", "pytest -q"), (caught.exception.kind, caught.exception.command))
        db = self.controller.db
        self.assertEqual("STALLED", db.query("SELECT state FROM tasks WHERE task_id='BAD'")[0]["state"])
        for table in ("attempts", "worktrees", "leases", "workers", "runtime_runs"):
            self.assertEqual(0, db.query(f"SELECT COUNT(*) FROM {table}")[0][0], table)
        event = json.loads(self.audit("PLAN_DEFECT_FOUND", "BAD")[0]["details_json"])
        self.assertEqual(("check", "pytest -q"), (event["kind"], event["command"]))
        self.assertEqual(["pytest -q"], self.stored_checks("BAD"))  # a refused check is never rewritten

    def test_the_scheduler_reports_the_stop_and_does_not_try_again(self, _health) -> None:
        self.add("BAD", ["pytest -q"])
        first = self.controller.dispatch_ready()
        self.assertEqual("STALLED", self.controller.db.query("SELECT state FROM tasks WHERE task_id='BAD'")[0]["state"])
        self.assertEqual([], self.controller.dispatch_ready())  # a stalled task is not READY: no loop of identical failures
        self.assertEqual(1, len(self.audit("PLAN_DEFECT_FOUND")))
        self.assertTrue(first)

    def test_a_task_stopped_by_the_old_dispatch_failure_is_repaired_once_when_the_fix_is_mechanical(self, _health) -> None:
        # The live case as the controller recorded it before this stage: dispatch failed after the lease, the task stalled.
        self.add("OLD", [LIVE_CASE])
        db = self.controller.db
        with db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED',current_attempt=1 WHERE task_id='OLD'")
            db.audit(connection, actor="controller", event_type="DISPATCH_FAILED", reason="terminal executable is not in the command allowlist",
                     controller_version="t", policy_version="t", task_id="OLD", details={"worktree_preserved": "/nowhere"})
        work = StoppedWork(controller_provider=lambda: self.controller, requests_provider=lambda: None)
        self.assertEqual([{"task_id": "OLD", "mode": "mechanical"}], work.recover())
        self.assertEqual(["python3 -m py_compile x.py"], self.stored_checks("OLD"))
        self.assertEqual("QUEUED", db.query("SELECT state FROM tasks WHERE task_id='OLD'")[0]["state"])
        recovery = json.loads(self.audit("PLAN_RECOVERY_STARTED", "OLD")[0]["details_json"])
        self.assertEqual("mechanical", recovery["mode"])
        # Bounded to one automatic recovery per task: stopped again for the same reason, it is left for a person.
        with db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id='OLD'")
            db.audit(connection, actor="controller", event_type="PLAN_DEFECT_FOUND", reason="again", controller_version="t", policy_version="t", task_id="OLD",
                     details={"kind": "check", "command": "pytest -q"})
        self.assertEqual([], work.recover())
        self.assertEqual(1, len(self.audit("PLAN_RECOVERY_STARTED", "OLD")))

    def test_a_defect_that_is_not_mechanical_with_no_request_is_recorded_as_not_repairable_and_left_to_a_person(self, _health) -> None:
        self.add("BAD", ["pytest -q"])
        with self.assertRaises(PlanDefect):
            self.controller.dispatch_task("BAD")
        work = StoppedWork(controller_provider=lambda: self.controller, requests_provider=lambda: None)
        self.assertEqual([{"task_id": "BAD", "mode": "none"}], work.recover())
        self.assertEqual("STALLED", self.controller.db.query("SELECT state FROM tasks WHERE task_id='BAD'")[0]["state"])
        self.assertEqual([], work.recover())

    def test_a_plain_retry_that_cannot_succeed_is_refused_with_what_to_do_instead(self, _health) -> None:
        self.add("BAD", ["pytest -q"])
        with self.assertRaises(PlanDefect):
            self.controller.dispatch_task("BAD")
        with self.assertRaisesRegex(ConductorError, "plan again with directions"):
            self.controller.review_task("BAD", "retry", "try again", actor="tester")
        self.assertEqual("STALLED", self.controller.db.query("SELECT state FROM tasks WHERE task_id='BAD'")[0]["state"])


if __name__ == "__main__":
    unittest.main()
