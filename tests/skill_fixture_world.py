"""Shared world for the skill fixture tests (FC-23.3): a controller root with a loopback fake model server, one registered skill that carries a fixture, and the qualification runner's own fakes.

Nothing here touches a real endpoint, agent runtime or the live controller database: the worker is a seam that plays an agent in the throwaway working copy (and, like a real agent that reads its
skill first, needs the skill's files to be there), and every step after that is the controller's own code.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from forgecommand import qualification_run as qrun
from forgecommand import skill_fixtures
from forgecommand.intents import local_principal
from forgecommand.settings_store import SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests.test_qualification_run import ENDPOINT, FakeWorker, RunWorld, _edit, console_double_controller

SKILL_ID = "greeting-notes"
LINE = "Greeting checked."
OWNER = "ac-0123456789abcdef"
SKILL_MD = "# Greeting notes\n\nWhen asked to record a check, append the line you are given to NOTES.md and change nothing else.\n"
FIXTURE_NAME = "add-notes-line"
SEED = {
    "NOTES.md": "# Notes\n",
    "greet.py": "def greet(name):\n    return f\"Hello, {name}!\"\n",
    "tests/test_greet.py": "import unittest\n\nimport greet\n\n\nclass GreetTests(unittest.TestCase):\n    def test_greet(self):\n        self.assertEqual(greet.greet(\"Ada\"), \"Hello, Ada!\")\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n",
}
DOCUMENT: dict[str, Any] = {
    "schema": 1,
    "objective": f"Append exactly one new final line to NOTES.md reading: {LINE}",
    "acceptance": [f"NOTES.md gains exactly one new final line reading: {LINE}", "No other file changes", "The required check passes"],
    "read_scope": ["NOTES.md", "greet.py", "tests/**"],
    "write_scope": ["NOTES.md"],
    "changed": ["NOTES.md"],
    "assertions": [{"kind": "last_line", "path": "NOTES.md", "text": LINE}],
}


def fixture_files(name: str = FIXTURE_NAME, document: dict[str, Any] | None = None, seed: dict[str, str] | None = None) -> dict[str, str]:
    files = {f"fixtures/{name}/fixture.json": json.dumps(document or DOCUMENT, indent=2) + "\n"}
    files.update({f"fixtures/{name}/seed/{path}": text for path, text in (seed or SEED).items()})
    return files


def package_files() -> dict[str, str]:
    return {"SKILL.md": SKILL_MD, **fixture_files()}


def appends_the_line(worktree: Path, case: Any) -> tuple[str, list[str]]:
    """An agent that reads its skill, then does the fixture's work.  It fails loudly when the skill is not in its working copy."""
    skill = worktree / ".forgecommand" / "skills" / SKILL_ID / "SKILL.md"
    if not skill.is_file():
        raise AssertionError("the skill's files are not in the working copy")
    _edit(worktree, "NOTES.md", lambda text: text + LINE + "\n")
    return "SUCCESS", ["NOTES.md"]


def appends_the_wrong_line(worktree: Path, case: Any) -> tuple[str, list[str]]:
    skill = worktree / ".forgecommand" / "skills" / SKILL_ID / "SKILL.md"
    if not skill.is_file():
        raise AssertionError("the skill's files are not in the working copy")
    _edit(worktree, "NOTES.md", lambda text: text + "Something else.\n")
    return "SUCCESS", ["NOTES.md"]


class FixtureWorld(RunWorld):
    """The qualification run world, with one skill registered in the LIVE settings (status registered, not enabled, assigned to nothing)."""

    roles = ["implementation"]
    skill_files: dict[str, str] = {}

    def setUp(self) -> None:
        super().setUp()
        self.store = SkillStore(self.settings.runtime_dir)
        self.editor = SettingsStore(self.controller.db, skills=self.store)
        self.admin = local_principal(Path(self.settings.database).parent)
        self.entry = self.register(self.skill_files or {**package_files()})

    def register(self, files: dict[str, str], *, skill_id: str = SKILL_ID, adapter_kinds: list[str] | None = None, status: str = "registered") -> dict[str, Any]:
        digest = self.store.add_package(files)
        entry = {"id": skill_id, "name": skill_id.title(), "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": adapter_kinds or [], "declared_tools": [],
                 "declared_executables": [], "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": status}
        record = self.editor.current()
        self.editor.change({SKILLS_REGISTRY: [*[item for item in record.skills if item["id"] != skill_id], entry]}, based_on=record.version, actor="Alex", reason="a test", may_remove_lock=False)
        return entry

    def fixture_request(self, **overrides: Any) -> skill_fixtures.RunRequest:
        values: dict[str, Any] = dict(root=self.root, skill_id=SKILL_ID, endpoint_id=ENDPOINT, reason="checking the greeting skill", principal=self.admin)
        values.update(overrides)
        return skill_fixtures.RunRequest(**values)

    def fixture_seams(self, behavior: Any = appends_the_line, **overrides: Any) -> qrun.Seams:
        worker = FakeWorker(**{skill_fixtures.ROLE: behavior})
        values: dict[str, Any] = dict(controller_factory=console_double_controller, worker_seam=worker, sleep=lambda _seconds: None, poll_interval=0.0, worker_timeout=120.0)
        values.update(overrides)
        return qrun.Seams(**values)

    def run_fixture(self, behavior: Any = appends_the_line, request: dict[str, Any] | None = None, **overrides: Any) -> tuple[int, dict[str, Any]]:
        return skill_fixtures.execute(self.fixture_request(**(request or {})), self.fixture_seams(behavior, **overrides))

    def evidence_of(self, summary: dict[str, Any], index: int = 0) -> dict[str, Any]:
        return json.loads(Path(summary["runs"][index]["evidence"]).read_bytes())

    def rows(self) -> list[Any]:
        return self.controller.db.query("SELECT * FROM skill_fixture_runs ORDER BY sequence_id")
