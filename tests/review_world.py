"""A real Controller, an activated Fleet, and pinned mock reviewer adapters, for review-policy tests.

The controller is built from the shipped configuration and is never patched
for adapter or policy behaviour: policies are data written into the policy
body, reviewers are allowlisted modules, and enablement goes through the
adapter lifecycle.  A router double stands in only for the legacy
(non-adapter) reviewer HTTP/CLI call, exactly as the existing controller tests do.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

from forgecommand.adapter_allowlist import load_from_root
from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.packets import atomic_write_json
from forgecommand.config import Settings
from tests.adapter_world import REPO, AdapterWorld, allowlist_entry
from tests.cloud_fixtures import allow_cloud
from tests.intent_world import REPOSITORY
from tests.test_controller import ControllerTests

REVIEWERS = {
    "peer": ("peer-reviewer-v1", "capability-peer", "endpoint-peer", "qualification-peer", "zeta-labs", "quill-2", "quill-build-1", "reviewer", "peer-review-cli", "PEER", "peer-review-v1"),
    # Same provider and served model as the executor endpoint the controller fixtures dispatch to (local-small), behind a different endpoint ID and label.
    "twin": ("twin-reviewer-v1", "capability-twin", "endpoint-twin", "qualification-twin", "example-provider", "example-small", "twin-build-1", "reviewer", "twin-review-cli", "TWIN", "twin-review-v1"),
    "rework": ("rework-reviewer-v1", "capability-rework", "endpoint-rework", "qualification-rework", "zeta-labs", "quill-3", "quill-build-3", "reviewer", "rework-review-cli", "REWORK", "rework-review-v1"),
    "garbled": ("garbled-reviewer-v1", "capability-garbled", "endpoint-garbled", "qualification-garbled", "zeta-labs", "quill-4", "quill-build-4", "reviewer", "garbled-review-cli", "GARBLED", "garbled-review-v1"),
    "down": ("down-reviewer-v1", "capability-down", "endpoint-down", "qualification-down", "zeta-labs", "quill-5", "quill-build-5", "reviewer", "down-review-cli", "DOWN", "down-review-v1"),
}


class ReviewWorld(AdapterWorld):
    adapters = REVIEWERS
    limits = {"timeout_seconds": 30, "input_bytes": 1048576, "output_bytes": 65536, "stderr_bytes": 4096, "max_concurrency": 1}

    def setUp(self) -> None:
        self.controller_tests = ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.controller_tests.setUp()
        self.addCleanup(self.controller_tests.tearDown)
        self.controller = self.controller_tests.controller
        self.temp = self.controller_tests.temp
        self.root = self.controller.settings.root
        self.settings = self.controller.settings
        self.db = self.controller.db
        allow_cloud(self.db, [REPOSITORY])
        saved = list(sys.path)
        sys.path.insert(0, str(REPO))
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), saved))
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.write_allowlist([allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()])
        self.build_fleet()
        self.lifecycle = AdapterLifecycle(self.db, load_from_root(self.root))
        self.review_log = Path(self.temp.name) / "review.log"
        environ = patch.dict(os.environ, {"MOCK_REVIEW_LOG": str(self.review_log)})
        environ.start()
        self.addCleanup(environ.stop)

    # ----------------------------------------------------------------- policies
    def profile_name(self) -> str:
        return self.controller._repository_policy_profile("example/forgecommand")

    def set_policy(self, rules: list[dict], *, policy_id: str = "test-policy", permit_no_model_review: bool = False) -> None:
        body = self.controller.policy_body
        body.setdefault("review_policies", {})[policy_id] = {"schema_version": "1.0", "policy_id": policy_id, "version": "1", "rules": rules}
        profile = body["profiles"][self.profile_name()]
        profile["review_policy"] = policy_id
        if permit_no_model_review:
            profile["allow_no_model_review"] = True

    @staticmethod
    def rule(rule_id: str, mode: str, *, match: dict | None = None, min_tier: str | None = None) -> dict:
        if match is None and mode == "DETERMINISTIC_ONLY":
            # FR-27: a deterministic-only rule needs size bounds (or the profile's explicit permission), so the default one has them.
            match = {"risk": ["LOW", "MEDIUM"], "max_changed_files": 8, "max_changed_bytes": 65536}
        reviewer = None
        if mode == "CROSS_MODEL":
            reviewer = {"role": "review", "min_tier": min_tier, "independence": "MODEL"}
        elif mode == "SAME_MODEL_INDEPENDENT":
            reviewer = {"role": "review", "min_tier": min_tier, "independence": "SESSION"}
        return {"rule_id": rule_id, "match": match if match is not None else {"risk": ["LOW", "MEDIUM"]}, "mode": mode, "reviewer": reviewer, "on_unavailable": "ESCALATE_HUMAN"}

    # ----------------------------------------------------------------- attempts
    def candidate_attempt(self, task_id: str = "review-task", *, content: str = "VALUE = 1\n", risk: str | None = None, path: str = "feature.txt", request_id: str | None = None) -> dict:
        """``path`` matters since FR-27: the controller re-derives risk from the changed files, so a LOW-risk fixture must change a docs path."""
        receipt = self.controller_tests.dispatch_run_owned(task_id=task_id, path=path, request_id=request_id)
        if risk is not None:
            with self.db.transaction() as connection:
                connection.execute("UPDATE tasks SET risk_class=? WHERE task_id=?", (risk, receipt["task_id"]))
        path, packet, _worktree, _sha = self.controller_tests.commit_candidate(receipt, path, content)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        assert outcome["outcome"] == "AUTOMATED_REVIEW", outcome
        return receipt

    def set_checks(self, attempt_id: str, passed: bool) -> None:
        """Record one deterministic check result in the attempt's verification evidence (test data preparation)."""
        row = self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (attempt_id,))[0]
        body = json.loads(row["verification_json"])
        body["checks"] = [{"command": "python -m unittest", "passed": passed, "returncode": 0 if passed else 1}]
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE attempt_id=?", (json.dumps(body), attempt_id))

    def decision_row(self, attempt_id: str):
        rows = self.db.query("SELECT * FROM review_decisions WHERE attempt_id=?", (attempt_id,))
        return rows[0] if rows else None

    def task_state(self, task_id: str) -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    def enable_reviewer(self, key: str) -> None:
        self.prove(key)
        self.enable(key)
