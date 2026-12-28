"""Shared fixture for the authenticated-intent tests: a real controller root, tasks, an intent service, and a movable clock."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from forgecommand.controller import Controller
from tests.cloud_fixtures import allow_cloud
from forgecommand.intents import IntentService, OperatorTokens, Principal, SCOPES, local_principal
from tests import fast_fixtures

REPOSITORY = "example/forgecommand"


class MovableClock:
    def __init__(self) -> None:
        self.offset = timedelta(0)

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset

    def advance(self, **kwargs: int) -> None:
        self.offset += timedelta(**kwargs)


class IntentWorld(unittest.TestCase):
    EXTRA_REPOSITORIES: tuple[str, ...] = ()
    CLOUD_ALLOWED = True   # False starts from a fresh install: cloud connections off, nothing granted

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(self.repo)
        for index, extra in enumerate(self.EXTRA_REPOSITORIES):   # more projects, each its own throwaway git repository (sharing tests need two)
            checkout = Path(self.temp.name) / f"repo-extra-{index}"
            fast_fixtures.make_repository(checkout)
            registry["repositories"][extra] = {**registry["repositories"][REPOSITORY], "local_checkout": str(checkout)}
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        if self.CLOUD_ALLOWED:
            allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3); these tests exercise the cloud planner and reviewer routes
        self.controller.herdr.health = lambda: {"healthy": False, "reason": "test offline"}
        for task_id in ("T1", "T2", "T3", "T4"):
            self.controller.add_task(task_id=task_id, repository_id=REPOSITORY, objective=f"task {task_id}", risk_class="LOW")
        self.db = self.controller.db
        self.clock = MovableClock()
        self.state_dir = Path(self.controller.settings.database).parent
        self.service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock)
        self.tokens = OperatorTokens(self.db, clock=self.clock)
        self.local = local_principal(self.state_dir)

    # ---- helpers
    def envelope(self, intent_type: str, target: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.service.new_envelope(intent_type, target, params, **kwargs)

    def ready_for_review(self, *task_ids: str, state: str = "HUMAN_APPROVAL_REQUIRED") -> None:
        """Put tasks where a human decision is pending (an approval is refused from any other state, FR-08)."""
        with self.db.transaction() as connection:
            for task_id in task_ids:
                connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def bound(self, intent_type: str, target: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        """An envelope bound to the target's current state, as the command line builds a human-only decision."""
        kwargs.setdefault("precondition_digest", self.service.precondition_digest(intent_type, target, params))
        return self.service.new_envelope(intent_type, target, params, **kwargs)

    def token_principal(self, name: str, kind: str, *scopes: str, seconds: int = 3600) -> tuple[str, Principal]:
        issued = self.tokens.issue(principal_id=name, kind=kind, scopes=list(scopes) or ["read"], expires_in_seconds=seconds, actor="test-admin")
        return issued["token"], self.tokens.authenticate("Bearer " + issued["token"])

    def intent_rows(self) -> list[Any]:
        return self.db.query("SELECT * FROM controller_intents ORDER BY created_at,rowid")

    def audit(self, event_type: str) -> list[Any]:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def flag(self, key: str) -> bool:
        rows = self.db.query("SELECT value FROM controller_metadata WHERE key=?", (key,))
        return bool(rows and rows[0][0] == "true")

    ALL_SCOPES = SCOPES
