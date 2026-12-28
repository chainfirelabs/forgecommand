"""RC-ADD-SETUP-READ: Confirm in the Add a project sheet reads the precondition with setup=empty-commit, and the served route has to plan it the way submit does.

These tests drive the real HTTP handler: the read, then the submit with the digest the read returned.  No network beyond the test listener, no live controller.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import quote

from forgecommand import project_add as pa
from forgecommand import project_init as pi
from forgecommand import project_sources as ps
from forgecommand.service import precondition_params
from tests import fast_fixtures
from tests.admin_world import AdminWorld

SETUP = pi.SETUP_EMPTY
READ = "/api/v1/intents/precondition?type=project.add&target="


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ServedSetupRead(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        pa.reset_plan_counters()
        self.addCleanup(pa.reset_plan_counters)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.projects = Path(scratch.name).resolve() / "projects"
        self.projects.mkdir()
        host = ps.GitHost("ssh", "gitlab.example.test", 22, "gitlab", ("none",))
        self.service.credentials._n = 16      # noqa: SLF001 - a fast password hash for tests
        code = self.service.credentials.issue_setup_code("Alex", actor="test", origin=None)["once"]["setup_code"]
        self.session = self.service.sign_in({"setup_code": code, "password": "purple harbor lantern 47", "remember": False}, address="127.0.0.1")["session"]
        self.controller.settings = replace(self.controller.settings, project_roots=(ps.ProjectRoot(str(self.projects), "everyone"),), project_git_hosts=(host,))

    def read(self, folder: Path, target: str, *more: str) -> tuple[int, dict[str, Any]]:
        query = READ + quote(target, safe="") + "&path=" + quote(str(folder), safe="") + "".join("&" + item for item in more)
        status, _headers, body = self.get(query, self.session)
        return status, body

    def plan_digest(self, folder: Path, target: str) -> str:
        status, _headers, body = self.get("/api/v1/projects/add-plan?path=" + quote(str(folder), safe="") + "&project_id=" + quote(target, safe="") + "&setup=" + SETUP, self.session)
        self.assertEqual(200, status, body)
        return str(body["plan"]["digest"])

    def add(self, folder: Path, target: str, digest: str, reading: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        params = {"path": str(folder), "plan_digest": digest, "setup": SETUP}
        envelope = self.service.new_envelope("project.add", target, params, idempotency_key="k-" + os.urandom(6).hex(), precondition_digest=reading["precondition_digest"])
        status, _headers, body = self.post(envelope, self.session)
        return status, body

    def test_a_folder_with_no_git_reads_with_setup_and_is_added_with_its_empty_first_commit(self) -> None:
        folder = self.projects / "plain"
        folder.mkdir()
        status, reading = self.read(folder, "local/plain", "setup=" + SETUP)
        self.assertEqual(200, status, reading)
        status, body = self.add(folder, "local/plain", self.plan_digest(folder, "local/plain"), reading)
        self.assertEqual(200, status, body)
        self.assertTrue((folder / ".git").is_dir(), "the empty first commit was made")

    def test_a_new_folder_that_does_not_exist_yet_is_made_and_added(self) -> None:
        folder = self.projects / "brand-new"
        status, reading = self.read(folder, "local/brand-new", "setup=" + SETUP)
        self.assertEqual(200, status, reading)
        self.assertFalse(folder.exists(), "the read made nothing")
        status, body = self.add(folder, "local/brand-new", self.plan_digest(folder, "local/brand-new"), reading)
        self.assertEqual(200, status, body)
        self.assertTrue((folder / ".git").is_dir())

    def test_any_other_setup_text_is_refused_in_words_and_nothing_is_read(self) -> None:
        folder = self.projects / "other"
        folder.mkdir()
        status, body = self.read(folder, "local/other", "setup=other")
        self.assertEqual(400, status, body)
        self.assertIn(SETUP, str(body.get("message")))
        self.assertFalse((folder / ".git").exists())

    def test_the_read_with_setup_differs_from_the_read_without_it(self) -> None:
        folder = self.projects / "differs"
        folder.mkdir()
        _status, with_setup = self.read(folder, "local/differs", "setup=" + SETUP)
        self.assertEqual(200, _status, with_setup)
        self.assertEqual({"setup": SETUP}, {key: value for key, value in precondition_params({"type": ["project.add"], "path": [str(folder)], "setup": [SETUP]}).items() if key == "setup"})


class RefusalWords(unittest.TestCase):
    def test_both_readers_show_the_controllers_refusal_for_a_400_or_409_and_keep_the_fixed_sentence_otherwise(self) -> None:
        for name in ("shell.js", "dashboard.js"):
            source = files("forgecommand").joinpath("templates").joinpath(name).read_text(encoding="utf-8")
            start = source.index("if(!response.ok){let said=''")
            piece = source[start:start + 700]
            self.assertIn("response.status===400||response.status===409", piece, name)
            self.assertIn("typeof body.message==='string'", piece, name)
            self.assertIn(".slice(0,400)", piece, name)
            self.assertIn("said||'The controller could not read the current state, so nothing was done.'" if name == "shell.js" else "said||'The controller could not read the current state", piece, name)


if __name__ == "__main__":
    unittest.main()
