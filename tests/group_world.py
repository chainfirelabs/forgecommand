"""Shared fixtures for the Stage 17b.3b tests (no tests of their own): a three-repository group, a fake planner that plans across it, people at each access level, and a way to bring a
step to its human decision with a real candidate commit.  Nothing names a real model, tool, host or repository: ``example-group``, ``acme/second``, ``acme/third``.
"""
from __future__ import annotations

import os
import subprocess
import time
from typing import Any
from unittest.mock import patch

from forgecommand.contracts import TaskBrief
from forgecommand.database import utc_now
from forgecommand.group_planning import GroupStructuredPlan, is_group_request, member_request
from forgecommand.groups import Groups
from forgecommand.orchestration import PlanSpec
from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredPlan
from tests.account_world import SECOND, SharingWorld
from tests.intent_world import REPOSITORY

THIRD = "acme/third"
FOURTH = "acme/fourth"   # registered but not in the group (a repository added to the group later)
GROUP = "example-group"
MEMBERS = [REPOSITORY, SECOND, THIRD]


def node(node_id: str, title: str, objective: str, *, after: list[str] | None = None, scope: str = "docs/**", checks: list[str] | None = None) -> dict[str, Any]:
    return {"node_id": node_id, "task_type": "implementation", "title": title, "objective": objective, "dependencies": list(after or []), "read_scope": [scope], "write_scope": [scope],
            "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1,
            "checks": checks if checks is not None else ["python3 -m unittest discover -s tests"], "required_inputs": ["brief"],
            "outputs": [{"artifact_id": f"{node_id}-candidate", "media_type": "application/json", "description": "candidate"}]}


class GroupWorld(SharingWorld):
    """Alice owns the three repositories and is an operator; Bob has edit on all three; Dana has approve on all three; Erin has edit on two of them; Root is an administrator."""

    EXTRA_REPOSITORIES = (SECOND, THIRD, FOURTH)

    def setUp(self) -> None:
        super().setUp()
        self.groups = Groups(self.db)
        self.groups.create(GROUP, "Example group", actor="test")
        self.groups.set_members(GROUP, MEMBERS, add=True, actor="test")
        self.set_up_accounts()
        self.accounts.create("Erin", "operator", actor="test")
        self.people["erin-phone"], _ = self.token_principal("erin-phone", "human", *__import__("tests.test_dashboard_actions", fromlist=["ACTION_SCOPES"]).ACTION_SCOPES)
        self.accounts.attach("erin-phone", "Erin", actor="test")
        self.accounts.create("Fay", "operator", actor="test")   # may review (reject) on all three, but not approve
        self.people["fay-phone"], _ = self.token_principal("fay-phone", "human", *__import__("tests.test_dashboard_actions", fromlist=["ACTION_SCOPES"]).ACTION_SCOPES)
        self.accounts.attach("fay-phone", "Fay", actor="test")
        for repository in MEMBERS:
            self.accounts.grant(repository, "Fay", "review", actor="test")
        for repository in MEMBERS:
            self.accounts.set_owner(repository, "Alice", actor="test")
            self.accounts.grant(repository, "Bob", "edit", actor="test")
            self.accounts.grant(repository, "Dana", "approve", actor="test")
        for repository in (REPOSITORY, SECOND):
            self.accounts.grant(repository, "Erin", "edit", actor="test")
        self.planned: dict[str, list[dict[str, Any]]] = {REPOSITORY: [node("change", "Update the first service", "Rename the shared field")],
                                                         SECOND: [node("change", "Update the second service", "Rename the shared field")]}   # the third has nothing to change
        self.group_requests: list[Any] = []
        self.raw_answer = None     # a function (request, honest answer as a dict) -> the dict a misbehaving planner sends instead; it goes through the real validation, as an adapter's answer does

    # ---- the fake planner
    def plan_for(self, request: object) -> Any:
        if is_group_request(request):
            self.group_requests.append(request)
            return self.group_plan(request)
        return super().plan_for(request)

    def member_plan(self, request: Any, repository: str, nodes: list[dict[str, Any]]) -> StructuredPlan:
        single = member_request(request, repository)
        body = TaskBrief.legacy(task_id="group-plan", repository_id=repository, objective=single.prompt, write_scope=["docs/**"], checks=["python3 -m unittest discover -s tests"],
                                created_at=single.created_at, submitter_identity="planner").to_object()
        body["context_sources"] = [f"git:{single.base_sha}"]
        brief = TaskBrief.from_object(body)
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "test-planner/1", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": repository, "nodes": nodes})
        return StructuredPlan(brief, spec)

    def group_plan(self, request: Any) -> GroupStructuredPlan:
        honest = GroupStructuredPlan(tuple((repository, self.member_plan(request, repository, nodes)) for repository, nodes in sorted(self.planned.items()) if nodes))
        if self.raw_answer is None:
            return honest
        from forgecommand.structured_agents import validate_structured_response
        return validate_structured_response(self.raw_answer(request, honest.to_object()), request)

    # ---- asking
    def ask_group(self, device: str, text: str = "Rename the shared field in both services", group: str = GROUP, **params: Any) -> dict[str, Any]:
        if params.get("allow_cloud"):
            snapshot = self.groups.snapshot(group)
            params["group_snapshot"] = snapshot
        status, _h, body = self.act("work.submit", "work", {"request": text, "group_id": group, "risk": "LOW", "kind": "WORK", **params}, self.people[device])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        started = body["result"]
        deadline = time.monotonic() + 10
        while True:
            plan = self.plan(started["plan_id"], self.people[device])
            if plan["status"] != "PLANNING" or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        return {"request_id": started["request_id"], "plan": plan}

    def confirm_group(self, device: str, asked: dict[str, Any]) -> dict[str, Any]:
        status, _h, body = self.act("work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]}, self.people[device])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def confirmed_set(self, planner: str = "dana-phone", asker: str = "bob-phone", *, allow_cloud: bool = False) -> dict[str, Any]:
        """Bob asks for work across the group, Dana (approve on every repository) confirms the plan; returns the request, the set and its tasks."""
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group(asker, allow_cloud=allow_cloud)
            self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
            result = self.confirm_group(planner, asked)
        return {"request_id": asked["request_id"], "set_id": result["set_id"], "result": result, "tasks": self.tasks_of(result["set_id"])}

    def tasks_of(self, set_id: str) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query(
            "SELECT t.task_id,t.repository_id,t.state,pn.node_id,m.version FROM work_set_members m JOIN plan_nodes pn ON pn.plan_id=m.objective_plan_id JOIN tasks t ON t.task_id=pn.task_id "
            "WHERE m.set_id=? ORDER BY t.repository_id,pn.position", (set_id,))]

    # ---- bringing steps to their decision with a real candidate commit
    def git_in(self, repository: str, *args: str) -> str:
        checkout = self.controller.registry.get(repository).local_checkout
        return subprocess.run(["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True).stdout.strip()

    def waiting_for_decision(self, task_id: str, files: dict[str, str] | None = None, *, built_from: str | None = None, attempt: int = 1,
                             simulated: bool = True) -> str:
        """The step has a real candidate commit in its repository and waits at its human decision (what integration leaves it as); returns the candidate commit."""
        repository = str(self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))[0]["repository_id"])
        base = built_from or self.git_in(repository, "rev-parse", "main")
        checkout = self.controller.registry.get(repository).local_checkout
        branch = f"agent/{task_id}/attempt-{attempt}"
        self.git_in(repository, "checkout", "-q", "-b", branch, base)
        for path, text in (files or {f"docs/{task_id}-{attempt}.md": f"change for {task_id}, attempt {attempt}\n"}).items():
            (checkout / path).parent.mkdir(parents=True, exist_ok=True)
            (checkout / path).write_text(text)
            self.git_in(repository, "add", path)
        self.git_in(repository, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", f"change for {task_id}")
        candidate = self.git_in(repository, "rev-parse", "HEAD")
        self.git_in(repository, "checkout", "-q", "main")
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"attempt-{task_id}-{attempt}", task_id, attempt, f"dispatch-{task_id}-{attempt}", base, "/nowhere", "{}", "{}", candidate, "{}", "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=? WHERE task_id=?", (attempt, task_id))
            connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                               (repository, branch, task_id, f"attempt-{task_id}-{attempt}", base, candidate, "CANDIDATE"))
            if simulated:   # the controller's own isolated integration passed for this very commit (what puts a changed step at its decision)
                connection.execute("INSERT INTO integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at,completed_at,integration_sha) "
                                   "VALUES(?,?,?,?,?,?,'SIMULATED',?,?,?)", (f"job-{task_id}-{attempt}", repository, task_id, f"attempt-{task_id}-{attempt}", candidate, base, utc_now(), utc_now(), candidate))
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (task_id,))
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id=task_id, repository_id=repository,
                          details={"from": "INTEGRATING", "to": "HUMAN_APPROVAL_REQUIRED"})
        return candidate

    def blind(self, token: str, intent: str, target: str, params: dict) -> tuple[int, dict]:
        """A decision sent without reading its precondition first (a digest taken from elsewhere): the controller must refuse on authority alone."""
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="blind-" + os.urandom(6).hex(), precondition_digest="a" * 64)
        status, _h, body = self.post(envelope, token)
        return status, body

    def state_of(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def set_view(self, device: str, set_id: str) -> dict[str, Any]:
        status, body = self.read(device, f"/api/v1/change-sets/{set_id}")
        self.assertEqual(200, status, body)
        return body["set"]

    def decide(self, device: str, intent: str, set_id: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        view = self.service.requests.change_sets().show(set_id)
        return self.attempt(device, intent, set_id, {"set_digest": view["set_digest"], **(params or {})})
