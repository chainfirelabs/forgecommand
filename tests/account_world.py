"""Shared fixtures for the Stage 17a.1 tests (no tests of its own): two projects, three people, their devices, and a device that belongs to nobody."""
from __future__ import annotations

import time
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand.intents import IntentAuthenticationError, IntentForbidden
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES, ActionWorld

SECOND = "acme/second"


class SharingWorld(ActionWorld):
    """Two projects, three people (Alice and Bob operators, Root an admin), their devices, and one device that belongs to nobody (Carol's)."""

    EXTRA_REPOSITORIES = (SECOND,)

    def setUp(self) -> None:
        super().setUp()
        patcher = patch("forgecommand.controller.endpoint_healthy", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.people: dict[str, str] = {}
        for device in ("alice-phone", "alice-laptop", "bob-phone", "dana-phone", "root-phone", "carol-phone"):
            self.people[device], _ = self.token_principal(device, "human", *ACTION_SCOPES)
        self.robot_token, self.robot = self.token_principal("robot", "automation", "read", "task:cancel", "task:review")
        self.accounts = self.service.accounts

    # ---- the people
    def set_up_accounts(self, *, attach: bool = True) -> None:
        for name, role in (("Alice", "operator"), ("Bob", "operator"), ("Dana", "operator"), ("Root", "admin")):
            self.accounts.create(name, role, actor="test")
        if attach:
            for device, name in (("alice-phone", "Alice"), ("alice-laptop", "Alice"), ("bob-phone", "Bob"), ("dana-phone", "Dana"), ("root-phone", "Root")):
                self.accounts.attach(device, name, actor="test")

    def principal(self, device: str):
        return self.tokens.authenticate("Bearer " + self.people[device])

    # ---- the work
    def name_first_owner(self, device: str, repository: str) -> None:
        """D-042 (F-091): asking in an existing project needs edit access, so the person who used to become its owner by asking first is named its owner here (as an administrator
        would at the workstation) when the project has none yet and the person has no access."""
        try:
            account = acc.account_of_principal(self.db, self.principal(device).principal_id)
        except IntentAuthenticationError:   # (a signed-in browser session is not a bearer token; a test that asks from one names the owner itself)
            return
        if account is not None and acc.assigned_owner(self.db, repository) is None and not self.service._requests().first_askers().get(repository):
            self.accounts.set_owner(repository, account["name"], actor="test")

    def ask(self, device: str, text: str, repository: str = REPOSITORY) -> dict:
        self.name_first_owner(device, repository)
        started =self.submit_work(text, token=self.people[device], repository_id=repository, risk="LOW")
        deadline = time.monotonic() + 10
        while True:
            plan = self.plan(started["plan_id"], self.people[device])
            if plan["status"] == "READY" or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual("READY", plan["status"], plan)
        return {"request_id": started["request_id"], "plan": plan}

    def confirm(self, device: str, asked: dict) -> list[str]:
        status, _h, body = self.act("work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]}, self.people[device])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        view = self.get(f"/api/v1/requests/{asked['request_id']}", self.people[device])[2]["request"]
        return [task["task_id"] for task in view["tasks"]]

    def read(self, device: str, path: str) -> tuple[int, dict]:
        status, _headers, body = self.get(path, self.people[device])
        return status, body

    def request_ids(self, device: str, path: str = "/api/v1/requests") -> list[str]:
        status, body = self.read(device, path)
        self.assertEqual(200, status, body)
        return [view["request_id"] for view in body["requests"]]

    def ready_audit(self, event_type: str) -> list[dict]:
        return [dict(row) for row in self.audit(event_type)]

    def grant(self, name: str, level: str, project: str = REPOSITORY) -> None:
        self.accounts.grant(project, name, level, actor="test")

    def attempt(self, device: str, intent: str, target: str, params: dict | None = None) -> tuple[int, dict]:
        status, _headers, body = self.act(intent, target, params or {}, self.people[device])
        return status, body


LEVELS_FOR = {   # what each existing action needs on the project of the work it touches (the mapping the documentation shows)
    "request.cancel": "edit", "request.direction": "edit", "request.answer_agent": "edit", "request.switch_kind": "edit", "request.clear": "edit", "request.restore": "edit", "request.allow_cloud": "edit", "request.plan_again": "edit", "request.revoke_cloud": "edit",
    "work.discard": "edit", "task.cancel": "edit", "task.retry": "edit", "task.retry_with_directions": "edit",
    "task.reject": "review", "task.approve": "approve", "work.confirm": "approve", "publication.approve_local": "approve",
}


class LevelWorld(SharingWorld):
    """Alice owns the project: one request with a plan waiting to be confirmed, and one confirmed request with a task.  Dana is an operator with no access."""

    def setUp(self) -> None:
        super().setUp()
        self.waiting = self.ask("alice-phone", "Plan that waits for confirmation")
        self.clock.advance(seconds=5)
        self.running = self.ask("alice-phone", "Work that has started")
        self.tasks = self.confirm("alice-phone", self.running)
        self.set_up_accounts()
        if self.accounts.list():
            self.accounts.set_owner(REPOSITORY, "Alice", actor="test")   # (B-X1) asking first in an existing project no longer makes anyone its owner: an administrator names it

    def target(self, intent: str) -> tuple[str, dict]:
        if intent in {"work.confirm", "work.discard"}:
            return self.waiting["plan"]["plan_id"], {}
        if intent.startswith("request."):
            return self.running["request_id"], {}
        if intent == "publication.approve_local":
            return "0" * 64, {"plan": {"task_id": self.tasks[0], "plan_digest": "0" * 64}}
        return self.tasks[0], {}

    def refusal(self, device: str, intent: str) -> str | None:
        """The plain refusal the pipeline would give this device for this action on Alice's work, or ``None`` when it is allowed."""
        target, params = self.target(intent)
        envelope = self.service.new_envelope(intent, target, params)
        try:
            self.service._authorize(self.principal(device), envelope, self.service.specs[intent])
        except IntentForbidden as exc:
            return str(exc)
        return None
