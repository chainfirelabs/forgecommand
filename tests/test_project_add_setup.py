"""RC-ADD-PROJECT-ONE-STEP-1 part (c): ``project.add`` with the empty first commit, through the whole add (API field, the locked replan, the journal, the roll back).

Real temporary folders and real Git; discovery runs in its real child process.  No network, no live controller, no port.
"""
from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand import project_add as pa
from forgecommand import project_init as pi
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentInvalid
from tests import fast_fixtures
from tests.test_project_add import GIT_ENV, AddWorld, local_checkout

SETUP = pi.SETUP_EMPTY
TARGET = "local/new"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def git_out(folder: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(folder), *args], capture_output=True, env=GIT_ENV, check=True).stdout.decode().strip()


class SetupWorld(AddWorld):
    def sparams(self, path: Path, **more: Any) -> dict[str, Any]:
        params = {"path": str(path), "setup": SETUP, **more}
        params.setdefault("plan_digest", self.plan(path, TARGET, setup=SETUP)["digest"])
        return params

    def ssend(self, path: Path, **more: Any) -> dict[str, Any]:
        return self.send(self.sparams(path, **more), TARGET)

    def rows(self) -> list[tuple[Any, ...]]:
        return [tuple(row) for row in self.db.query("SELECT state,source_kind,reason,notice FROM project_adds")]

    def registered(self) -> dict[str, Any]:
        return json.loads(self.registry_file.read_text())["repositories"]


class Params(SetupWorld):
    def test_the_field_is_checked(self) -> None:
        target = "local/x"
        base = {"path": str(self.projects / "x"), "plan_digest": "0" * 64}
        service = pa.ProjectAdd(db=self.db, controller=lambda: self.controller, viewer=lambda principal: None, principal=lambda: None)
        service.validate(target, {**base, "setup": SETUP})
        for bad in ({"setup": "init-everything"}, {"setup": SETUP, "init": True}, {"setup": ""}, {"setup": SETUP, "cloud_wish": 5}, {"setup": SETUP, "cloud_wish": "x" * 301}):
            with self.assertRaises(IntentInvalid, msg=str(bad)):
                service.validate(target, {**base, **bad})
        service.validate(target, {**base, "setup": SETUP, "cloud_wish": True})
        service.validate(target, {**base, "cloud_wish": "I would like to use it from the cloud."})

    def test_the_plan_read_takes_setup(self) -> None:
        viewer = SimpleNamespace(account={"account_id": self.ana["account_id"], "state": "active", "role": "operator"})
        answer = pa.read_plan(self.controller.settings, self.db, self.ana["principal"], viewer, {"path": str(self.projects / "brand-new"), "setup": SETUP})
        self.assertEqual("new-folder", answer["plan"]["setup"]["kind"])
        self.assertNotIn("init_offer", answer)
        self.assertFalse((self.projects / "brand-new").exists())
        with self.assertRaises(IntentInvalid):
            pa.read_plan(self.controller.settings, self.db, self.ana["principal"], viewer, {"path": str(self.projects / "brand-new"), "setup": "other"})


class NewFolderThroughTheAdd(SetupWorld):
    def test_a_new_folder_is_made_set_up_and_added_in_one_confirm(self) -> None:
        folder = self.projects / "brand-new"
        before = self.durable()
        result = self.ssend(folder, cloud_wish=True)
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertTrue(folder.is_dir())
        self.assertEqual(["main"], git_out(folder, "branch", "--format=%(refname:short)").split())
        self.assertEqual("First commit", git_out(folder, "log", "-1", "--format=%s"))
        self.assertEqual("ForgeCommand <forgecommand@localhost>", git_out(folder, "log", "-1", "--format=%an <%ae>"))
        self.assertEqual("", git_out(folder, "ls-tree", "-r", "HEAD"))
        self.assertEqual("", git_out(folder, "status", "--porcelain"))
        self.assertEqual([".git"], sorted(os.listdir(folder)))
        entry = self.registered()[TARGET]
        self.assertEqual(("LOCAL_ONLY_PENDING_REVIEW", "main", str(folder)), (entry["remote_url"], entry["default_branch"], entry["local_checkout"]))
        now = self.durable()
        self.assertEqual([TARGET], sorted(set(now["repos"]) - set(before["repos"])))
        self.assertEqual([(TARGET, self.ana["account_id"])], [tuple(row)[:2] for row in self.db.query("SELECT project_id,account_id FROM project_owners WHERE project_id=?", (TARGET,))])
        self.assertEqual(["REPOSITORY_REGISTERED", "PROJECT_ADDED"], now["audit"][len(before["audit"]):])
        state, kind = self.rows()[0][:2]
        self.assertEqual(("done", "init"), (state, kind))

    def test_the_cloud_wish_is_kept_on_the_result_and_nothing_is_granted(self) -> None:
        cloud = "SELECT COUNT(*) FROM audit_events WHERE event_type LIKE '%CLOUD%' AND event_type NOT LIKE 'PROJECT_CLOUD_WISH%'"      # ECO-D-616: the one notice row the wish files is not a grant
        already = int(self.db.query(cloud)[0][0])
        result = self.ssend(self.projects / "brand-new", cloud_wish="please")
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertIn("please", json.dumps(result))
        self.assertEqual(already, int(self.db.query(cloud)[0][0]), "the add wrote no cloud audit row")

    def test_a_registry_failure_takes_away_the_commit_the_git_folder_and_the_new_folder(self) -> None:
        folder = self.projects / "brand-new"
        params = self.sparams(folder)
        before = self.durable()
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=ConductorError("disk full")):
            result = self.send(params, TARGET)
        self.assertIn("refused", result)
        self.assertFalse(folder.exists(), "the folder this request made is gone")
        self.assertEqual(before["registry"], self.registry_file.read_bytes())
        state, kind, reason, notice = self.rows()[0]
        self.assertEqual(("abandoned", "init"), (state, kind))
        self.assertIn("was removed", reason)
        self.assertIsNone(notice)
        self.assertEqual(1, int(self.db.query("SELECT COUNT(*) FROM project_adds WHERE source_kind='init' AND state='abandoned'")[0][0]))

    def test_a_folder_that_holds_something_else_after_a_failure_is_left_alone_and_named(self) -> None:
        folder = self.projects / "brand-new"
        params = self.sparams(folder)

        def fail_after_a_file(*args: Any, **kwargs: Any) -> None:
            (folder / "mine.txt").write_text("someone's file\n")
            raise ConductorError("disk full")
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=fail_after_a_file):
            result = self.send(params, TARGET)
        self.assertIn("refused", result)
        self.assertEqual("someone's file\n", (folder / "mine.txt").read_text())
        self.assertFalse((folder / ".git").exists())
        state, _kind, reason, notice = self.rows()[0]
        self.assertEqual("abandoned", state)
        self.assertIn("could not be removed", reason)
        self.assertIn("device", notice)

    def test_a_crash_before_the_move_leaves_nothing_and_the_same_setup_runs_again(self) -> None:
        folder = self.projects / "brand-new"
        params = self.sparams(folder)
        with mock.patch.object(pi, "_hook", side_effect=lambda stage: (_ for _ in ()).throw(RuntimeError("crash")) if stage == "before-rename" else None):
            result = self.send(params, TARGET)
        self.assertIn("refused", result)
        self.assertFalse(folder.exists())
        self.assertEqual("abandoned", self.rows()[0][0])
        again = self.send(self.sparams(folder), TARGET)
        self.assertEqual("SUCCEEDED", again.get("outcome"), again)

    def test_a_link_and_the_other_refusals_make_nothing(self) -> None:
        target = self.projects / "elsewhere"
        target.mkdir()
        (self.projects / "link").symlink_to(target)
        for path in (self.projects / "link" / "inside", self.projects.parent / "outside" / "x", self.projects / "missing" / "x"):
            with self.assertRaises(ConductorError, msg=str(path)):
                self.plan(path, TARGET, setup=SETUP)
        self.assertEqual([], os.listdir(target))
        self.assertFalse((self.projects / "missing").exists())

    def test_a_folder_that_appears_between_the_plan_and_the_confirm_is_refused_and_left_alone(self) -> None:
        folder = self.projects / "brand-new"
        params = self.sparams(folder)
        folder.mkdir()
        (folder / "theirs.txt").write_text("x\n")
        before = self.durable()
        result = self.send(params, TARGET)
        self.assertIn("refused", result)
        self.assertEqual(before["registry"], self.registry_file.read_bytes())
        self.assertEqual(["theirs.txt"], sorted(os.listdir(folder)))


class ExistingFolders(SetupWorld):
    def test_a_folder_with_no_git_is_set_up_with_an_empty_commit_and_its_files_are_untouched(self) -> None:
        folder = self.projects / "plain"
        folder.mkdir()
        (folder / "a.txt").write_text("alpha\n")
        (folder / ".env").write_text("TOKEN=abc\n")
        result = self.ssend(folder)
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual("", git_out(folder, "ls-tree", "-r", "HEAD"))
        self.assertEqual("?? .env\n?? a.txt", git_out(folder, "status", "--porcelain"))
        self.assertEqual("alpha\n", (folder / "a.txt").read_text())
        self.assertEqual([], [name for name in os.listdir(folder) if name.startswith(".forgecommand-init-")])

    def test_an_initialized_repository_with_no_commit_gets_the_commit_and_is_added(self) -> None:
        folder = local_checkout(self.projects, "unborn", commit=False)
        (folder / "work.txt").write_text("not staged\n")
        before_config = (folder / ".git" / "config").read_bytes()
        result = self.ssend(folder)
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual("First commit", git_out(folder, "log", "-1", "--format=%s"))
        self.assertEqual("", git_out(folder, "ls-tree", "-r", "HEAD"))
        self.assertEqual("?? work.txt", git_out(folder, "status", "--porcelain"))
        self.assertEqual(before_config, (folder / ".git" / "config").read_bytes())
        self.assertEqual("main", self.registered()[TARGET]["default_branch"])
        self.assertEqual(("done", "init"), self.rows()[0][:2])

    def test_a_registry_failure_removes_only_the_branch_file_it_made(self) -> None:
        folder = local_checkout(self.projects, "unborn", commit=False)
        params = self.sparams(folder)
        before = self.durable()
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=ConductorError("disk full")):
            result = self.send(params, TARGET)
        self.assertIn("refused", result)
        self.assertFalse((folder / ".git" / "refs" / "heads" / "main").exists())
        self.assertTrue(folder.is_dir())
        self.assertEqual(before["registry"], self.registry_file.read_bytes())
        state, _kind, reason, _notice = self.rows()[0]
        self.assertEqual("abandoned", state)
        self.assertIn("first commit", reason)
        again = self.send(self.sparams(folder), TARGET)
        self.assertEqual("SUCCEEDED", again.get("outcome"), again)

    def test_a_repository_with_commits_runs_no_git_and_adds_as_before(self) -> None:
        folder = local_checkout(self.projects, "has-commits")
        head = git_out(folder, "rev-parse", "HEAD")
        params = self.sparams(folder)
        with mock.patch.object(pi, "_git", side_effect=AssertionError("Git ran")), mock.patch("forgecommand.folder_import.stream_commit", side_effect=AssertionError("a commit was stored")):
            result = self.send(params, TARGET)
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual(head, git_out(folder, "rev-parse", "HEAD"))

    def test_no_commit_with_a_remote_keeps_its_refusal(self) -> None:
        folder = local_checkout(self.projects, "remote", commit=False)
        subprocess.run(["git", "-C", str(folder), "remote", "add", "origin", "git@gitlab.example.test:example/remote.git"], check=True, capture_output=True, env=GIT_ENV)
        before = self.durable()
        with self.assertRaises(ConductorError) as caught:
            self.plan(folder, TARGET, setup=SETUP)
        self.assertIn("no commits", str(caught.exception).lower())
        self.assertEqual(before, self.durable())

    def test_without_the_choice_the_old_refusals_stay(self) -> None:
        folder = local_checkout(self.projects, "unborn", commit=False)
        with self.assertRaises(ConductorError) as caught:
            self.plan(folder, TARGET)
        self.assertIn("no commits", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()
