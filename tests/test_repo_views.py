"""USE-08: `repo list`, `repo show`, `repo pause` and `repo resume` in plain words, and the paused count in `status`."""
from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli, render


def _row(**changes: object) -> dict[str, object]:
    row: dict[str, object] = {
        "repository_id": "repo-one", "local_checkout": "/work/one", "default_branch": "main", "visibility": "private",
        "remote_url": "LOCAL_ONLY_PENDING_REVIEW", "provider": "none", "owner_or_namespace": "none", "paused": 0,
        "policy_profile": "default", "integration_strategy": "merge", "network_requirement": "none", "publication_targets_json": "[]",
    }
    row.update(changes)
    return row


class _FakeService:
    specs: dict[str, object] = {}

    def __init__(self, outcome: str) -> None:
        self.outcome = outcome

    def new_envelope(self, intent_type: str, target: str, params: dict, **_: object) -> dict:
        return {"type": intent_type, "target": target}

    def submit(self, principal: object, envelope: dict) -> dict:
        if self.outcome == "SUCCEEDED":
            return {"intent_id": "i-1", "outcome": "SUCCEEDED", "result": {"paused": envelope["target"]}}
        return {"intent_id": "i-1", "outcome": self.outcome, "error": {"message": "refused"}}


class RepoViewTests(unittest.TestCase):
    def test_repo_list_line_has_path_branch_visibility_local_only_and_paused(self) -> None:
        text = render.render(("repo", "list"), [_row(paused=1)])
        self.assertIn("- repo-one: /work/one, branch main, private, local only: yes, paused: yes", text)
        text = render.render(("repo", "list"), [_row(remote_url="https://example.invalid/a.git")])
        self.assertIn("local only: no, paused: no", text)

    def test_repo_show_reads_paused_yes_or_no(self) -> None:
        self.assertIn("Paused: yes", render.render(("repo", "show"), _row(paused=1)))
        self.assertIn("Paused: no", render.render(("repo", "show"), _row(paused=0)))

    def test_repo_show_of_a_local_checkout_names_no_pending_review_and_no_provider(self) -> None:
        text = render.render(("repo", "show"), _row())
        self.assertNotIn("LOCAL_ONLY_PENDING_REVIEW", text)
        self.assertNotIn("Provider", text)
        self.assertIn("local only", text)

    def test_repo_show_of_a_remote_repository_names_the_provider(self) -> None:
        text = render.render(("repo", "show"), _row(remote_url="https://example.invalid/a.git", provider="hosted", owner_or_namespace="team"))
        self.assertIn("Provider: hosted", text)
        self.assertIn("Remote: https://example.invalid/a.git", text)

    def test_pause_and_resume_print_one_plain_sentence(self) -> None:
        paused = render.render(("repo", "pause"), {"paused": "repo-one"})
        self.assertIn("Repository repo-one is paused.", paused)
        self.assertIn("forgecommand repo resume repo-one", paused)
        resumed = render.render(("repo", "resume"), {"resumed": "repo-one"})
        self.assertIn("Repository repo-one is no longer paused.", resumed)

    def _submit(self, *, quiet: bool, json_output: bool, outcome: str = "SUCCEEDED") -> str:
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch, mock.patch("forgecommand.intents.local_principal", return_value=object()), \
                mock.patch.object(cli._OUTPUT, "json", json_output), contextlib.redirect_stderr(errors):
            try:
                cli._submit_local(_FakeService(outcome), Path(scratch), "repository.pause", "repo-one", {}, quiet=quiet)
            except Exception:
                pass
        return errors.getvalue()

    def test_quiet_leaves_out_the_intent_line_outside_json(self) -> None:
        self.assertNotIn("intent i-1", self._submit(quiet=True, json_output=False))

    def test_the_intent_line_stays_for_other_intents_json_and_refusals(self) -> None:
        self.assertNotIn("intent i-1", self._submit(quiet=False, json_output=False))
        self.assertIn("intent i-1 succeeded", self._submit(quiet=True, json_output=True))
        self.assertIn("intent i-1 failed", self._submit(quiet=True, json_output=False, outcome="FAILED"))

    def test_status_shows_paused_repositories_only_when_there_are_some(self) -> None:
        base = {"operator": {"items": []}, "tasks": {}, "controller_version": "x", "rollout_mode": "SHADOW", "database_schema_version": 1,
                "database_integrity": "ok", "paused": False, "workers_drain": False, "emergency_stop": False,
                "active_worker_count": 0, "configured_worker_limit": 4}
        self.assertIn("Repositories paused: 2", render.render(("status",), {**base, "repositories_paused": 2}))
        self.assertNotIn("Repositories paused", render.render(("status",), {**base, "repositories_paused": 0}))
        self.assertNotIn("Repositories paused", render.render(("status",), base))


if __name__ == "__main__":
    unittest.main()
