"""FC-SHADOW-FOLLOWUP slice 11q-2a: in SHADOW mode a request in a Work project is planned on the project line and its steps start from it (behind ``project_line.LINE_PLANNING_ENABLED``).

Real Git in temporary directories, a stand-in planner and stand-in runtime calls; no model, no network.  Fixtures are neutral (``example-project``, ``model-server-1``).
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import replace
from unittest.mock import Mock, patch

from forgecommand import dependency_state, project_line, request_flow, stopped_work
from forgecommand.contracts import TaskBrief
from forgecommand.errors import PlanDefect
from forgecommand.desktop_notifications import EVENT_TYPE as PRESENTATION_EVENT
from forgecommand.orchestration import PlanSpec
from forgecommand.request_flow import SCHEMA
from forgecommand.run import RunResult, RunService
from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredPlan
from tests import test_project_line as pl
from tests.job_world import PairPlannerRouter
from tests.test_project_line import PROJECT
from tests.test_shadow_dependents import REPOSITORY

CHECKS = ["python3 -m unittest discover -s tests"]


def setUpModule() -> None:
    pl.setUpModule()


class LinePlanningWorld(pl.ProjectLineWorld):
    NODES = ("change",)

    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(project_line, "LINE_PLANNING_ENABLED", True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        self.planner, self.local_planner = Mock(), Mock()
        self.planner.complete.side_effect = self.local_planner.complete.side_effect = self.plan_for
        self.service = RunService(self.controller, router=PairPlannerRouter(self.planner, self.local_planner))
        self.request_number = 100

    # ---- the stand-in planner: one step (or a chain of steps) that writes under feature/
    def plan_for(self, request):
        body = TaskBrief.legacy(task_id="follow-up", repository_id=request.repository_id, objective=request.prompt, write_scope=["feature/**"], checks=CHECKS,
                                created_at=request.created_at, submitter_identity="planner").to_object()
        body["context_sources"] = [f"git:{request.base_sha}"]
        nodes = []
        for index, node_id in enumerate(self.NODES):
            nodes.append({"node_id": node_id, "task_type": "implementation", "title": f"Follow-up {node_id}", "objective": f"{request.prompt} ({node_id})",
                          "dependencies": [self.NODES[index - 1]] if index else [], "read_scope": ["feature/**"], "write_scope": ["feature/**"],
                          "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": CHECKS,
                          "required_inputs": ["brief"], "outputs": [{"artifact_id": f"candidate-{node_id}", "media_type": "application/json", "description": "candidate"}]})
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "planner/identity", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": request.repository_id, "nodes": nodes})
        return StructuredPlan(TaskBrief.from_object(body), spec)

    def new_request(self, project: str = PROJECT) -> str:
        self.request_number += 1
        request = f"rq-{self.request_number:016x}"
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT OR IGNORE INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)", (project, "example-project", "owner", "ACTIVE", "2026-01-01", "2026-01-01"))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", (request, project, "2026-01-01", "submit"))
            connection.commit()
        return request

    def prepare(self, request: str | None = None):
        request = request or self.new_request()
        outcome = self.service.prepare("add a follow-up change", cwd=self.repo, repository=REPOSITORY, scopes=["feature/**"], checks=CHECKS, risk="HIGH", request_id=request)
        return request, outcome

    def commit(self, request: str, outcome) -> str:
        """Store the plan (a high-risk plan never starts by itself) and place its steps in the request's Work project."""
        result = self.service.commit(outcome.prepared, actor="example-operator")
        plan_id = str(self.db.query("SELECT plan_id FROM objective_plans ORDER BY created_at DESC, rowid DESC LIMIT 1")[0][0])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES(?,?,?,?)", (plan_id, request, PROJECT, "2026-01-01"))
            connection.commit()
        self.assertIn(result.status, {"PLAN_CONFIRMED_NOT_DISPATCHED", "PLANNED", "ACTIVE"}, result.body)
        return plan_id

    def plan_tasks(self, plan_id: str) -> list[str]:
        return [str(row[0]) for row in self.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=? ORDER BY position", (plan_id,))]

    def planner_request(self):
        asked = self.planner if self.planner.complete.called else self.local_planner
        return asked.complete.call_args.args[0]

    def planner_called(self) -> bool:
        return self.planner.complete.called or self.local_planner.complete.called

    def make_ready(self, *task_ids: str) -> None:
        self.controller.refresh_ready()
        for task_id in task_ids:
            if self.state(task_id) == "QUEUED":
                with self.db.transaction() as connection:
                    connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (task_id,))

    def line_refs(self) -> list[str]:
        return [row for row in self.refs().splitlines() if "refs/forgecommand/lines/" in row]

    def built_on_record(self, task_id: str) -> list[dict]:
        row = self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='ATTEMPT_CREATED' ORDER BY audit_id DESC LIMIT 1", (task_id,))
        return json.loads(row[0][0]).get("built_on", []) if row else []


class SwitchOffTests(LinePlanningWorld):
    def test_with_the_switch_off_the_request_is_planned_at_the_default_head_exactly_as_before(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        refs_before = self.refs()
        with patch.object(project_line, "LINE_PLANNING_ENABLED", False):
            request, outcome = self.prepare()
        self.assertIsNotNone(outcome.prepared, outcome.body)
        sent = self.planner_request()
        self.assertEqual(self.main(), sent.base_sha)
        self.assertNotIn("project_changes", sent.context)
        self.assertNotIn("project_line", sent.context["repository_context"])
        self.assertNotIn("project_line", outcome.prepared.run_evidence)
        self.assertEqual(refs_before, self.refs())
        plan_id = self.commit(request, outcome)
        self.assertIsNone(self.bound(plan_id))

    def test_outside_shadow_mode_nothing_changes(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        _request, outcome = self.prepare()
        self.assertEqual(self.main(), self.planner_request().base_sha)
        self.assertNotIn("project_line", outcome.prepared.run_evidence)

    def test_a_project_with_no_approved_work_is_planned_at_the_default_head(self) -> None:
        _request, outcome = self.prepare()
        self.assertEqual(self.main(), self.planner_request().base_sha)
        self.assertNotIn("project_changes", self.planner_request().context)
        self.assertNotIn("project_line", outcome.prepared.run_evidence)
        self.assertEqual([], self.line_refs())

    def test_a_request_outside_any_work_project_is_planned_at_the_default_head(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        outcome = self.service.prepare("add a follow-up change", cwd=self.repo, repository=REPOSITORY, scopes=["feature/**"], checks=CHECKS, risk="HIGH")
        self.assertEqual(self.main(), self.planner_request().base_sha)
        self.assertNotIn("project_line", outcome.prepared.run_evidence)

    def bound(self, plan_id: str):
        with self.db.transaction(immediate=False) as connection:
            return project_line.bound_for_task(connection, self.plan_tasks(plan_id)[0])


class PlanningTests(LinePlanningWorld):
    def test_planning_scans_the_line_and_the_files_of_the_approval_are_in_the_context(self) -> None:
        commit = self.approved_step("A", {"feature/a.txt": "a\n"})
        self.assertNotIn("feature/a.txt", self.git("ls-files"), "(the approval is not in the working copy or the index)")
        _request, outcome = self.prepare()
        self.assertIsNotNone(outcome.prepared, outcome.body)
        sent = self.planner_request()
        self.assertEqual(commit, sent.base_sha)
        self.assertNotEqual(self.main(), sent.base_sha)
        summary = sent.context["repository_context"]
        self.assertIn("feature/a.txt", summary["tracked_files_preview"])
        self.assertEqual("commit", summary["scan_source"])
        self.assertEqual(commit, summary["base_sha"])
        self.assertEqual({"A": commit}, {task: sha for task, sha in summary["project_line"]["included"]})
        self.assertEqual(self.main(), summary["project_line"]["head_sha"])
        note = sent.context["project_changes"]
        self.assertIn("1 approved change", note)
        self.assertIn("not published", note)
        self.assertIn("Step A", note)

    def test_several_approvals_are_combined_pinned_and_named_in_the_plan_record(self) -> None:
        first = self.approved_step("A", {"feature/a.txt": "a\n"})
        second = self.approved_step("B", {"feature/b.txt": "b\n"})
        request, outcome = self.prepare()
        self.assertIsNotNone(outcome.prepared, outcome.body)
        sent = self.planner_request()
        self.assertNotIn(sent.base_sha, {first, second, self.main()})
        self.assertTrue({"feature/a.txt", "feature/b.txt"} <= set(sent.context["repository_context"]["tracked_files_preview"]))
        self.assertIn("2 approved changes", sent.context["project_changes"])
        digest = sent.context["repository_context"]["project_line"]["digest"]
        self.assertEqual([f"refs/forgecommand/lines/{digest} {sent.base_sha}"], self.line_refs(), "the line is pinned before anything scans it")
        self.assertEqual(sent.base_sha, outcome.prepared.run_evidence["base_sha"])
        plan_id = self.commit(request, outcome)
        # the plan record binds L, the digest and the included (task, commit) pairs, in the plan's repository context
        self.assertEqual(sent.base_sha, self.db.query("SELECT base_sha FROM run_intents WHERE plan_id=?", (plan_id,))[0][0])
        context = self.db.query("SELECT rc.base_sha,rc.summary_json,rc.digest,op.context_digest FROM objective_plans op JOIN repository_contexts rc ON rc.context_id=op.context_id WHERE op.plan_id=?", (plan_id,))[0]
        self.assertEqual(sent.base_sha, context["base_sha"])
        self.assertEqual(context["digest"], context["context_digest"])
        bound = json.loads(context["summary_json"])["project_line"]
        self.assertEqual({"digest": digest, "line_sha": sent.base_sha, "head_sha": self.main(), "work_project_id": PROJECT, "included": [["A", first], ["B", second]]}, bound)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(bound, project_line.bound_for_task(connection, self.plan_tasks(plan_id)[0]))

    def test_conflicting_approvals_stop_the_request_before_planning_and_never_fall_back_to_the_default_head(self) -> None:
        self.approved_step("A", {"README.md": "version one\n"})
        self.approved_step("B", {"README.md": "version two\n"})
        refs_before = self.refs()
        _request, outcome = self.prepare()
        self.assertIsNone(outcome.prepared)
        self.assertEqual("BLOCKED", outcome.status)
        words = outcome.body["reason"]
        for expected in ("Step A", "Step B", "cannot be combined", "Withdraw one of those approvals", "plan again" if False else "describe the work again", "Nothing was planned"):
            self.assertIn(expected, words)
        self.assertFalse(self.planner_called())
        self.assertEqual([], self.db.query("SELECT * FROM objective_plans"))
        self.assertEqual(refs_before, self.refs())

    def write_request_file(self, request: str, record: dict) -> None:
        from forgecommand.request_flow import requests_root
        directory = requests_root(self.controller.settings)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{request}.json"
        path.write_text(json.dumps(record))
        path.chmod(0o600)

    def request_without_row(self) -> str:
        """A request id whose project link has not been written (the ledger row is immutable, so it is simply never made)."""
        self.request_number += 1
        return f"rq-{self.request_number:016x}"

    def test_a_missing_project_row_is_taken_from_the_request_file_and_the_line_is_used(self) -> None:
        """11q-3b D1: submit starts planning before the link row is written."""
        self.approved_step("A", {"feature/a.txt": "a\n"})
        request = self.request_without_row()
        self.write_request_file(request, {"schema": SCHEMA, "request_id": request, "work_project_id": PROJECT})
        _request, outcome = self.prepare(request)
        self.assertEqual("PREPARED", outcome.status, outcome.body)
        self.assertIn("project_line", outcome.prepared.run_evidence)

    def test_a_missing_row_and_a_file_that_names_no_project_is_planned_as_before(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        request = self.request_without_row()
        self.write_request_file(request, {"schema": SCHEMA, "request_id": request})
        _request, outcome = self.prepare(request)
        self.assertEqual("PREPARED", outcome.status, outcome.body)
        self.assertNotIn("project_line", outcome.prepared.run_evidence)

    def test_a_missing_row_and_a_file_naming_an_unreadable_project_stops_before_planning(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        request = self.request_without_row()
        self.write_request_file(request, {"schema": SCHEMA, "request_id": request, "work_project_id": 7})
        _request, outcome = self.prepare(request)
        self.assertEqual("BLOCKED", outcome.status)
        self.assertFalse(self.planner_called())

    def test_a_record_that_cannot_be_read_stops_the_request_before_planning(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        with patch.object(project_line, "included_approvals", side_effect=project_line.ProjectLineError("The controller could not read the approvals of this project.")):
            _request, outcome = self.prepare()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("did not plan on a guess", outcome.body["reason"])
        self.assertFalse(self.planner_called())

    def test_an_exact_retry_of_the_same_planning_finds_the_same_plan(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        request, outcome = self.prepare()
        plan_id = self.commit(request, outcome)
        again = self.service.prepare("add a follow-up change", cwd=self.repo, repository=REPOSITORY, scopes=["feature/**"], checks=CHECKS, risk="HIGH", request_id=request)
        self.assertIsNone(again.prepared)
        self.assertEqual(plan_id, again.body.get("plan_id"))

    def test_the_commit_refuses_a_plan_whose_line_changed_since_it_was_shown(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        _request, outcome = self.prepare()
        self.controller.review_task("A", "reject", "Needs another pass")
        with self.assertRaisesRegex(Exception, "changed since this plan was made"):
            self.service.commit(outcome.prepared, actor="example-operator")
        self.assertEqual([], self.db.query("SELECT * FROM objective_plans"))

    def test_a_plan_naming_the_digest_keeps_its_line_reference(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.approved_step("B", {"feature/b.txt": "b\n"})
        request, outcome = self.prepare()
        plan_id = self.commit(request, outcome)
        digest = self.planner_request().context["repository_context"]["project_line"]["digest"]
        with self.db.transaction(immediate=False) as connection:
            self.assertTrue(project_line._named_by_records(connection, REPOSITORY, "0" * 40, digest), "named by its digest, whatever commit is asked about")
            self.assertFalse(project_line._named_by_records(connection, REPOSITORY, "0" * 40, "f" * 64))
            self.assertFalse(project_line._named_by_records(connection, REPOSITORY, "0" * 40))
            removed = project_line.cleanup_line_refs(connection, self.git_tool, self.repo, REPOSITORY, now=4_000_000_000)
        self.assertEqual([], removed)
        self.assertEqual(1, len(self.line_refs()))
        self.db.query("SELECT 1")
        with self.db.transaction() as connection:
            connection.execute("UPDATE objective_plans SET status='DISCARDED' WHERE plan_id=?", (plan_id,))
            removed = project_line.cleanup_line_refs(connection, self.git_tool, self.repo, REPOSITORY, now=4_000_000_000)
        self.assertEqual([digest], removed, "once the plan ended nothing needs the reference")


class DispatchTests(LinePlanningWorld):
    def planned(self, files: dict[str, str] | None = None, *tasks: tuple[str, dict[str, str]]):
        """A follow-up plan made on the line of the given approvals; returns (plan id, its first step, L)."""
        self.approved_step("A", {"feature/a.txt": "a\n"})
        for name, content in tasks:
            self.approved_step(name, content)
        request, outcome = self.prepare()
        self.assertIsNotNone(outcome.prepared, outcome.body)
        line_sha = outcome.prepared.run_evidence["base_sha"]
        plan_id = self.commit(request, outcome)
        first = self.plan_tasks(plan_id)[0]
        self.make_ready(first)
        return plan_id, first, line_sha

    def test_a_step_with_no_other_dependency_starts_from_the_line_with_one_project_entry_per_approval(self) -> None:
        plan_id, first, line_sha = self.planned(None, ("B", {"feature/b.txt": "b\n"}))
        a_commit, b_commit = [sha for _task, sha in project_line_pairs(self, plan_id)]
        refs_before = self.refs()
        packet = self.controller.create_attempt(first)
        self.assertEqual(line_sha, packet["base_sha"])
        self.assertNotEqual(self.main(), packet["base_sha"])
        self.assertEqual([{"task_id": "A", "kind": "project", "commit": a_commit}, {"task_id": "B", "kind": "project", "commit": b_commit}], self.built_on_record(first))
        self.assertEqual(refs_before, self.refs())
        with self.db.transaction(immediate=False) as connection:
            built = dependency_state.built_on(connection, first)
        self.assertEqual(["project", "project"], [item["kind"] for item in built])
        self.assertEqual(["Step A", "Step B"], [item["title"] for item in built])
        words = request_flow.built_on_words(built)
        self.assertIn("approved work this project already holds but has not published", words)
        self.assertIn("Step A, Step B", words)

    def test_the_first_step_of_the_follow_up_runs_through_dispatch_on_top_of_the_approved_work(self) -> None:
        plan_id, first, line_sha = self.planned()
        receipt = self.controller.dispatch_task(first)
        self.assertEqual("RUNNING", self.state(first))
        attempt = self.db.query("SELECT base_sha,status FROM attempts WHERE task_id=?", (first,))[0]
        self.assertEqual(line_sha, attempt["base_sha"])
        worktree = receipt["worktree_path"]
        self.assertEqual(line_sha, subprocess.run(["git", "-C", worktree, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip())
        self.assertEqual("a\n", (__import__("pathlib").Path(worktree) / "feature" / "a.txt").read_text(), "the worker's tree already holds the approved file")
        self.assertEqual(self.main(), self.git("rev-parse", "main"), "nothing was merged")
        self.assertEqual("project", self.built_on_record(first)[0]["kind"])

    def test_inside_plan_dependencies_combine_on_top_of_the_line_and_do_not_count_as_part_of_it(self) -> None:
        self.NODES = ("one", "two")
        plan_id, first, line_sha = self.planned()
        second = self.plan_tasks(plan_id)[1]
        candidate = self.waiting_for_approval(first, {"feature/one.txt": "one\n"}, built_from=line_sha)
        self.approve(first)
        self.assertEqual([second], self.controller.refresh_ready())
        packet = self.controller.create_attempt(second)
        self.assertEqual(candidate, packet["base_sha"], "the approved first step descends from the line, so it already holds it")
        self.assertEqual([{"task_id": first, "kind": "approved", "commit": candidate}], [item for item in self.built_on_record(second) if item["kind"] != "project"])
        self.assertEqual({"A"}, {item["task_id"] for item in self.built_on_record(second) if item["kind"] == "project"})

    def test_an_approval_withdrawn_after_planning_stops_the_step_before_any_agent_runs_with_the_choice_to_plan_again(self) -> None:
        _plan, first, _line = self.planned()
        self.controller.review_task("A", "reject", "Needs another pass")
        self.controller.herdr.start_omp = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no agent may start"))
        with self.assertRaises(PlanDefect) as caught:
            self.controller.dispatch_task(first)
        self.assertIn("changed since it was planned", str(caught.exception))
        self.assertEqual("STALLED", self.state(first))
        for table in ("attempts", "worktrees", "leases"):
            self.assertEqual([], self.db.query(f"SELECT * FROM {table} WHERE task_id=?", (first,)), table)
        with self.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, first)
        self.assertEqual("PLAN_DEFECT", summary["cause"])
        self.assertIn("approved work this project already holds", summary["what"])
        self.assertEqual("REPLAN", summary["retry"]["mode"])
        self.assertIn("did not come from a request", summary["retry"]["blocked_words"], "(a step of a plan that came from a request is offered Plan again with directions)")
        offered = stopped_work._help("PLAN_DEFECT", {"kind": "line"}, "REPLAN", True, False, False)
        self.assertIn("on top of what the project holds now", offered[0])

    def test_a_new_approval_in_the_project_after_planning_also_stops_the_step(self) -> None:
        _plan, first, _line = self.planned()
        self.approved_step("C", {"feature/c.txt": "c\n"})
        with self.assertRaises(PlanDefect):
            self.controller.create_attempt(first)

    def test_the_default_branch_moving_stops_the_step(self) -> None:
        _plan, first, _line = self.planned()
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-q", "--allow-empty", "-m", "someone else's change")
        with self.assertRaises(PlanDefect) as caught:
            self.controller.create_attempt(first)
        self.assertIn("main branch moved", str(caught.exception))
        self.assertEqual([], self.db.query("SELECT * FROM attempts WHERE task_id=?", (first,)))

    def test_an_approval_that_changes_immediately_before_the_claim_refuses_the_claim(self) -> None:
        _plan, first, _line = self.planned()
        real = self.controller._regate_created_attempt

        def withdraw_then_regate(task_id, packet):
            real(task_id, packet)
            self.controller.review_task("A", "reject", "Needs another pass")   # (the test seam: between the last check and the claim)
        with patch.object(self.controller, "_regate_created_attempt", side_effect=withdraw_then_regate):
            with self.assertRaises(PlanDefect) as caught:
                self.controller.dispatch_task(first)
        self.assertIn("changed since it was planned", str(caught.exception))
        self.assertEqual("STALLED", self.state(first))
        self.assertEqual(["CANCELED"], [row[0] for row in self.db.query("SELECT status FROM attempts WHERE task_id=?", (first,))], "the prepared attempt was never claimed")
        for table in ("worktrees", "leases"):
            self.assertEqual([], self.db.query(f"SELECT * FROM {table} WHERE task_id=?", (first,)), table)

    def test_an_attempt_prepared_before_the_line_changed_is_not_reused(self) -> None:
        _plan, first, _line = self.planned()
        self.controller.create_attempt(first)
        self.controller.review_task("A", "reject", "Needs another pass")
        self.assertIsNotNone(self.controller._dependencies_hold(first, json.loads(self.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (first,))[0][0])))
        with self.assertRaises(Exception):
            self.controller.create_attempt(first)
        self.assertEqual("QUEUED", self.state(first), "the stored attempt was canceled and the step waits")

    def test_a_damaged_binding_fails_closed(self) -> None:
        plan_id, first, _line = self.planned()
        with self.db.transaction() as connection:
            connection.execute("UPDATE repository_contexts SET summary_json=replace(summary_json,'\"line_sha\"','\"line_shb\"')")
        with self.assertRaises(PlanDefect) as caught:
            self.controller.create_attempt(first)
        self.assertIn("could not be read back", str(caught.exception))

    def test_with_shadow_mode_switched_off_a_step_on_an_unpublished_line_is_not_started(self) -> None:
        _plan, first, _line = self.planned()
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        with self.db.transaction(immediate=False) as connection:   # (judged at the start of the base choice; the simulation policy would refuse this repository first)
            with self.assertRaises(PlanDefect) as caught:
                self.controller._bound_line_base(connection, first, self.controller.registry.get(REPOSITORY))
        self.assertIn("SHADOW mode is off", str(caught.exception))
        self.git("merge", "-q", "--ff-only", self.planner_request().base_sha)   # once the default branch holds the line it is no longer a line: the step starts from the default branch
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual((None, []), self.controller._bound_line_base(connection, first, self.controller.registry.get(REPOSITORY)))

    def test_a_plan_without_a_line_starts_from_the_default_branch_and_the_claim_is_unchanged(self) -> None:
        request, outcome = self.prepare()
        plan_id = self.commit(request, outcome)
        first = self.plan_tasks(plan_id)[0]
        self.make_ready(first)
        self.controller.dispatch_task(first)
        self.assertEqual(self.main(), self.db.query("SELECT base_sha FROM attempts WHERE task_id=?", (first,))[0][0])
        self.assertEqual([], self.built_on_record(first))


class LineMaintenanceTests(LinePlanningWorld):
    """11q-2c: the periodic project line maintenance pass: steps of a plan on a line the default branch does not hold are stopped with plan-again words (outside SHADOW mode only),
    and line references nothing needs are removed."""
    NODES = ("one", "two", "three")
    planned = DispatchTests.planned

    def switch_off(self) -> None:
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")

    def audits(self, task_id: str) -> list:
        return self.db.query("SELECT reason,details_json FROM audit_events WHERE task_id=? AND event_type='PLAN_DEFECT_FOUND' ORDER BY audit_id", (task_id,))

    def test_a_mode_off_sweep_stops_every_unstarted_step_of_the_plan_and_starts_nothing(self) -> None:
        plan_id, first, _line = self.planned()
        steps = self.plan_tasks(plan_id)
        self.assertEqual(3, len(steps))
        self.controller.create_attempt(first)   # (prepared on the line, never claimed)
        self.assertEqual(["CREATED"], [row[0] for row in self.db.query("SELECT status FROM attempts WHERE task_id=?", (first,))])
        self.switch_off()
        self.controller.herdr.start_omp = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no agent may start"))
        outcome = self.controller.maintain_project_lines(force=True)
        self.assertEqual(sorted(steps), sorted(outcome["stalled"]))
        for task_id in steps:
            self.assertEqual("STALLED", self.state(task_id))
            audits = self.audits(task_id)
            self.assertEqual(1, len(audits), task_id)
            self.assertEqual("line", json.loads(audits[0]["details_json"])["kind"])
            self.assertIn("SHADOW mode is off", json.loads(audits[0]["details_json"])["detail"])
            for table in ("worktrees", "leases"):
                self.assertEqual([], self.db.query(f"SELECT * FROM {table} WHERE task_id=?", (task_id,)), table)
        self.assertEqual(["CANCELED"], [row[0] for row in self.db.query("SELECT status FROM attempts WHERE task_id=?", (first,))], "the prepared attempt was never claimed")
        self.assertEqual([], self.db.query("SELECT * FROM attempts WHERE status!='CANCELED' AND task_id IN (%s)" % ",".join("?" * len(steps)), tuple(steps)))
        with self.db.transaction(immediate=False) as connection:   # the person sees plan-again
            summary = stopped_work.describe(connection, steps[1])
        self.assertEqual(("PLAN_DEFECT", "REPLAN"), (summary["cause"], summary["retry"]["mode"]))
        self.assertIn("approved work this project already holds", summary["what"])
        presented = self.db.query("SELECT 1 FROM audit_events WHERE task_id=? AND event_type=? AND details_json LIKE '%BLOCKED%'", (steps[1], PRESENTATION_EVENT))
        self.assertTrue(presented)

    def test_running_the_sweep_again_does_nothing(self) -> None:
        plan_id, _first, _line = self.planned()
        self.switch_off()
        self.assertEqual(3, len(self.controller.maintain_project_lines(force=True)["stalled"]))
        before = (self.db.query("SELECT COUNT(*) FROM audit_events")[0][0], [self.state(t) for t in self.plan_tasks(plan_id)])
        self.assertEqual([], self.controller.maintain_project_lines(force=True)["stalled"])
        self.assertEqual(before, (self.db.query("SELECT COUNT(*) FROM audit_events")[0][0], [self.state(t) for t in self.plan_tasks(plan_id)]))

    def test_the_pass_is_throttled_between_forced_runs(self) -> None:
        self.planned()
        self.switch_off()
        self.assertEqual(3, len(self.controller.maintain_project_lines()["stalled"]))
        with patch.object(self.controller, "_sweep_unbuilt_line_steps") as sweep, patch.object(self.controller, "_cleanup_line_references") as cleanup:
            self.controller.maintain_project_lines()
        sweep.assert_not_called()
        cleanup.assert_not_called()

    def test_in_shadow_mode_the_sweep_does_nothing(self) -> None:
        plan_id, _first, _line = self.planned()
        self.controller.review_task("A", "reject", "Needs another pass")   # (the line changed: the claim's own check owns this in SHADOW mode)
        self.assertEqual("SHADOW", self.controller.settings.rollout_mode)
        self.assertEqual([], self.controller.maintain_project_lines(force=True)["stalled"])
        self.assertEqual({"QUEUED", "READY"}, {self.state(t) for t in self.plan_tasks(plan_id)})
        self.assertEqual([], self.audits(self.plan_tasks(plan_id)[0]))

    def test_a_line_the_default_branch_holds_is_left_alone(self) -> None:
        plan_id, _first, line_sha = self.planned()
        self.git("merge", "-q", "--ff-only", line_sha)
        self.switch_off()
        before = [self.state(t) for t in self.plan_tasks(plan_id)]
        self.assertEqual([], self.controller.maintain_project_lines(force=True)["stalled"])
        self.assertEqual(before, [self.state(t) for t in self.plan_tasks(plan_id)])

    def test_a_started_attempt_keeps_its_record(self) -> None:
        plan_id, first, _line = self.planned()
        self.controller.dispatch_task(first)
        self.assertEqual("RUNNING", self.state(first))
        attempt = [tuple(row) for row in self.db.query("SELECT attempt_id,status,base_sha FROM attempts WHERE task_id=?", (first,))]
        self.switch_off()
        stalled = self.controller.maintain_project_lines(force=True)["stalled"]
        self.assertEqual(sorted(self.plan_tasks(plan_id)[1:]), sorted(stalled), "only the steps that had not started")
        self.assertEqual("RUNNING", self.state(first))
        self.assertEqual(attempt, [tuple(row) for row in self.db.query("SELECT attempt_id,status,base_sha FROM attempts WHERE task_id=?", (first,))])
        self.assertEqual([], self.audits(first))

    def test_records_that_cannot_be_read_leave_the_steps_unstarted(self) -> None:
        plan_id, _first, _line = self.planned()
        steps = self.plan_tasks(plan_id)
        with self.db.transaction() as connection:
            connection.execute("UPDATE repository_contexts SET summary_json=replace(summary_json,'\"line_sha\"','\"line_shb\"')")
        self.switch_off()
        before = [self.state(t) for t in steps]
        with self.assertLogs("forgecommand.dispatch", level="WARNING") as logged:
            self.assertEqual([], self.controller.maintain_project_lines(force=True)["stalled"])
        self.assertIn("could not read the line", logged.output[0])
        self.assertEqual(before, [self.state(t) for t in steps])
        self.assertTrue(all(state in {"QUEUED", "READY"} for state in before))
        self.assertEqual([], self.db.query("SELECT * FROM attempts WHERE task_id IN (%s)" % ",".join("?" * len(steps)), tuple(steps)))

    def test_the_cleanup_removes_an_orphaned_reference_past_its_grace_period_and_keeps_a_bound_one(self) -> None:
        plan_id, _first, _line = self.planned()
        with self.db.transaction(immediate=False) as connection:
            bound_digest = project_line.bound_for_task(connection, self.plan_tasks(plan_id)[0])["digest"]
        orphan = "e" * 64
        stray = self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", "main^{tree}", "-p", "main", "-m", "a line nothing names").strip()   # (a commit no record is based on)
        self.git_tool.write_line_ref(self.repo, orphan, stray)
        self.assertEqual(2, len(self.line_refs()))
        self.assertEqual({}, self.controller.maintain_project_lines(force=True)["removed"], "both are younger than the grace period")
        late = type("Clock", (), {"time": staticmethod(lambda: 4_000_000_000.0)})
        with patch.object(project_line, "time", late):
            removed = self.controller.maintain_project_lines(force=True)["removed"]
        self.assertEqual({REPOSITORY: [orphan]}, removed)
        remaining = self.line_refs()
        self.assertEqual(1, len(remaining))
        self.assertIn(bound_digest, remaining[0])

    def test_a_repository_whose_references_cannot_be_listed_does_not_stop_the_pass(self) -> None:
        self.planned()
        with patch.object(self.controller.git, "list_line_refs", side_effect=RuntimeError("boom")), self.assertLogs("forgecommand.dispatch", level="WARNING"):
            self.assertEqual({}, self.controller.maintain_project_lines(force=True)["removed"])

    def test_the_audit_reason_for_a_line_defect_does_not_blame_the_sandbox_policy(self) -> None:
        _plan, first, _line = self.planned()
        self.controller.review_task("A", "reject", "Needs another pass")
        with self.assertRaises(PlanDefect):
            self.controller.dispatch_task(first)
        self.assertEqual("STALLED", self.state(first))
        reason = self.audits(first)[0]["reason"]
        self.assertNotIn("sandbox policy", reason)
        self.assertIn("approved work the project no longer holds", reason)
        with self.db.transaction() as connection:   # a defect of another kind keeps its own reason
            self.controller._plan_defect_in_transaction(connection, first, PlanDefect("a required check is not one the sandbox can run", kind="check"), from_states=())
        self.assertIn("sandbox policy refuses", self.audits(first)[-1]["reason"])

    def test_the_maintenance_cycle_runs_the_pass(self) -> None:
        from forgecommand import service
        with patch.object(self.controller, "maintain_project_lines") as lines, patch.object(self.controller, "dispatch_ready"), patch.object(self.controller, "integrate_ready"):
            service.run_maintenance_cycle(self.controller)
        lines.assert_called_once_with()


class GroupRefusalTests(LinePlanningWorld):
    """11q-2b2: work across a group is refused before planning while a member holds approved work its main branch lacks."""

    def group(self, request: str | None = None):
        request = request or self.new_request()
        return self.service.prepare_group("Change every member", group_id="grp-1", created_event=1, members=[REPOSITORY], risk="LOW", request_id=request)

    def check_planning_reached(self, request: str | None = None) -> None:
        """The request went on to planning as before (the planning itself is stood in for: only the guard is under test)."""
        with patch.object(self.service, "_prepare_group_once", return_value=RunResult("PLANNING_REACHED", {})) as planning:
            outcome = self.group(request)
        self.assertEqual("PLANNING_REACHED", outcome.status, outcome.body)
        planning.assert_called_once()

    def test_a_member_holding_approved_work_refuses_the_request_before_planning(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        refs_before = self.refs()
        with patch.object(self.service, "_prepare_group_once", side_effect=AssertionError("planned")):
            outcome = self.group()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual("VALIDATION_FAILURE", outcome.body["failure_class"])
        words = outcome.body["reason"]
        for expected in (REPOSITORY, '"Step A" (A)', "main branch does not have yet", "nothing was planned", "single-repository project"):
            self.assertIn(expected, words)
        self.assertFalse(self.planner_called())
        self.assertEqual([], self.db.query("SELECT * FROM objective_plans"))
        self.assertEqual(refs_before, self.refs())

    def test_with_the_switch_off_the_group_is_not_refused(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        with patch.object(project_line, "LINE_PLANNING_ENABLED", False):
            self.check_planning_reached()

    def test_outside_shadow_mode_the_group_is_not_refused(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        self.check_planning_reached()

    def test_nothing_held_does_not_refuse(self) -> None:
        self.check_planning_reached()

    def test_an_approval_already_in_the_default_branch_does_not_refuse(self) -> None:
        commit = self.approved_step("A", {"feature/a.txt": "a\n"})
        self.git("merge", "--ff-only", commit)
        self.check_planning_reached()

    def test_a_request_outside_any_work_project_is_not_refused(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.check_planning_reached("rq-unlinked")

    def test_a_record_that_cannot_be_read_fails_closed(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        with patch.object(project_line, "included_approvals", side_effect=project_line.ProjectLineError("The controller could not read the approvals of this project.")):
            outcome = self.group()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("did not plan on a guess", outcome.body["reason"])
        self.assertFalse(self.planner_called())


def project_line_pairs(world: LinePlanningWorld, plan_id: str) -> list[tuple[str, str]]:
    with world.db.transaction(immediate=False) as connection:
        bound = project_line.bound_for_task(connection, world.plan_tasks(plan_id)[0])
    return [(pair[0], pair[1]) for pair in bound["included"]]
