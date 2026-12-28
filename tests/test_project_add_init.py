"""FC-M2P2-PX1h-3a-ii: ``project.add`` Option A (ForgeCommand sets up Git in a folder with none), contract H5, F4r2, F5, F6r4, Invariant 1 r4.

Real temporary folders and real Git; discovery runs in its real child process.  No network, no live controller, no port.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import project_add as pa
from forgecommand import project_init as pi
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.test_project_add import GIT_ENV, AddWorld

OFFER = "This project doesn't have a Git repository yet. Would you like ForgeCommand to set it up for you, or would you rather set it up yourself?"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class InitWorld(AddWorld):
    def setUp(self) -> None:
        super().setUp()
        self.folder = self.projects / "fresh"
        self.folder.mkdir()
        (self.folder / "a.txt").write_text("alpha\n")
        (self.folder / "sub").mkdir()
        (self.folder / "sub" / "b.txt").write_text("beta\n")
        (self.folder / ".env").write_text("TOKEN=abc\n")

    def iplan(self, **more: Any) -> dict[str, Any]:
        return self.plan(self.folder, "local/fresh", init=True, **more)

    def iparams(self, **more: Any) -> dict[str, Any]:
        params = {"path": str(self.folder), "init": True, **more}
        params.setdefault("plan_digest", self.iplan()["digest"])
        return params

    def isend(self, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.send(params if params is not None else self.iparams(), "local/fresh", **kwargs)

    def commit_files(self) -> list[str]:
        out = subprocess.run(["git", "-C", str(self.folder), "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, env=GIT_ENV, check=True).stdout.decode()
        return out.split()

    def abandoned_init_rows(self) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM project_adds WHERE source_kind='init' AND state='abandoned'")[0][0])


class Plans(InitWorld):
    def test_plan_with_and_without_init(self) -> None:
        with self.assertRaises(ConductorError) as caught:
            self.plan(self.folder, "local/fresh")
        words = str(caught.exception)
        self.assertIn(OFFER, words)
        for command in (f"cd {self.folder}", "git init -b main", "git add <files>", 'git commit -m "First commit"'):
            self.assertIn(command, words)
        self.assertIn("secret", words)
        plan = self.iplan()
        self.assertEqual(plan["digest"], self.iplan()["digest"])
        self.assertEqual(("LOCAL_ONLY_PENDING_REVIEW", "main", "local"), (plan["entry"]["remote_url"], plan["entry"]["default_branch"], plan["entry"]["owner_or_namespace"]))
        self.assertEqual(2, plan["init"]["count"])
        self.assertEqual([".env"], [item["name"] for item in plan["init"]["secret_candidates"]])
        self.assertIn("init", pa.public(plan))
        (self.folder / "c.txt").write_text("more\n")
        self.assertNotEqual(plan["digest"], self.iplan()["digest"])      # the digest binds the init digest
        self.assertFalse((self.folder / ".git").exists())

    def test_read_plan_offers_both_options(self) -> None:
        answer = self.service.project_add_plan(self.ana["principal"], {"path": str(self.folder)})
        offer = answer["init_offer"]
        self.assertEqual(OFFER, offer["question"])
        self.assertEqual([f"cd {self.folder}", "git init -b main", "git add <files>", 'git commit -m "First commit"'], offer["option_b"]["commands"])
        self.assertTrue(offer["option_b"]["check_again"])
        self.assertEqual(2, answer["plan"]["init"]["count"])
        self.assertNotIn("init_offer", self.service.project_add_plan(self.ana["principal"], {"path": str(self.alpha)}))

    def test_a_folder_that_already_has_git_is_an_ordinary_add(self) -> None:
        plan = self.plan(self.alpha, "example/alpha", init=True)
        self.assertIsNone(plan["init"])

    def test_include_secret_needs_the_second_tick(self) -> None:
        for bad in ([{"name": ".env"}], [{"name": ".env", "secret_checked": False}], [".env"], {"name": ".env"}):
            with self.subTest(bad=bad):
                self.assertRegex(self.isend({**self.iparams(), "include_secret": bad})["refused"], "include_secret|secret_checked")
        self.assertIn("include_secret", self.send({"path": str(self.folder), "plan_digest": "0" * 64, "include_secret": [{"name": ".env", "secret_checked": True}]}, "local/fresh")["refused"])
        self.assertIn("refused", self.isend({**self.iparams(), "include_secret": [{"name": "nope", "secret_checked": True}]}))      # (not a candidate of the plan)
        self.assertFalse((self.folder / ".git").exists())


class Confirms(InitWorld):
    def test_success_writes_git_registers_and_journals(self) -> None:
        before = self.durable()
        result = self.isend()
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual(["a.txt", "sub/b.txt"], self.commit_files())      # the secret-looking file is left out
        self.assertEqual("main", git_out(self.folder, "symbolic-ref", "--short", "HEAD"))
        self.assertEqual(f"{self.ana['name']} <{self.ana['account_id']}@accounts.invalid>", git_out(self.folder, "log", "-1", "--format=%an <%ae>"))
        self.assertIn(".env", (self.folder / ".git" / "info" / "exclude").read_text())
        self.assertEqual("", git_out(self.folder, "status", "--porcelain"))
        self.assertEqual("TOKEN=abc\n", (self.folder / ".env").read_text())
        entry = json.loads(self.registry_file.read_text())["repositories"]["local/fresh"]
        self.assertEqual(("LOCAL_ONLY_PENDING_REVIEW", "main", str(self.folder)), (entry["remote_url"], entry["default_branch"], entry["local_checkout"]))
        now = self.durable()
        self.assertEqual(["local/fresh"], sorted(set(now["repos"]) - set(before["repos"])))
        self.assertEqual([("local/fresh", self.ana["account_id"])], [tuple(row)[:2] for row in self.db.query("SELECT project_id,account_id FROM project_owners WHERE project_id='local/fresh'")])
        rows = self.db.query("SELECT state,source_kind,parent_path,final_name,created_dev,moved_dev,moved_ino FROM project_adds")
        self.assertEqual(1, len(rows))
        state, kind, parent, final, created_dev, moved_dev, moved_ino = tuple(rows[0])
        self.assertEqual(("done", "init", str(self.folder), ".git"), (state, kind, parent, final))
        stat = (self.folder / ".git").stat()
        self.assertEqual((stat.st_dev, stat.st_ino), (moved_dev, moved_ino))
        self.assertEqual(["REPOSITORY_REGISTERED", "PROJECT_ADDED"], now["audit"][len(before["audit"]):])
        self.assertEqual([], [name for name in os.listdir(self.folder) if name.startswith(".forgecommand-init-")])

    def test_a_secret_looking_file_is_committed_only_when_chosen_and_checked(self) -> None:
        params = self.iparams(include_secret=[{"name": ".env", "secret_checked": True}])
        self.assertEqual("SUCCEEDED", self.isend(params).get("outcome"))
        self.assertEqual([".env", "a.txt", "sub/b.txt"], self.commit_files())

    def test_the_folder_changed_between_plan_and_confirm(self) -> None:
        params = self.iparams()
        (self.folder / "late.txt").write_text("late\n")
        before = self.durable()
        self.refused("PLAN_STALE", params, target="local/fresh")
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual([], [name for name in os.listdir(self.folder) if name.startswith(".forgecommand-init-")])
        self.assertEqual(before, self.durable())

    def test_a_git_that_appears_before_the_confirm_is_refused_and_left_alone(self) -> None:
        params = self.iparams()
        (self.folder / ".git").mkdir()
        (self.folder / ".git" / "mine").write_text("foreign\n")
        before = self.durable()
        result = self.isend(params)
        self.assertIn("refused", result)
        self.assertEqual("foreign\n", (self.folder / ".git" / "mine").read_text())
        self.assertEqual(["mine"], os.listdir(self.folder / ".git"))
        self.assertEqual(before, self.durable())

    def test_a_git_that_appears_during_the_setup_is_refused_and_left_alone(self) -> None:
        params = self.iparams()

        def plant(stage: str) -> None:
            if stage == "before-rename":
                (self.folder / ".git").mkdir()
                (self.folder / ".git" / "mine").write_text("foreign\n")
        with mock.patch.object(pi, "HOOK", plant):
            result = self.isend(params)
        self.assertIn("refused", result)
        self.assertEqual(["mine"], os.listdir(self.folder / ".git"))
        self.assertEqual([], [name for name in os.listdir(self.folder) if name.startswith(".forgecommand-init-")])
        self.assertEqual([("abandoned", "init")], [tuple(row) for row in self.db.query("SELECT state,source_kind FROM project_adds")])
        self.assertEqual([], [tuple(row) for row in self.db.query("SELECT * FROM project_owners WHERE project_id='local/fresh'")])

    def test_a_registry_failure_after_the_move_removes_git_and_abandons(self) -> None:
        params = self.iparams()
        before = self.durable()
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=ConductorError("disk full")):
            result = self.isend(params)
        self.assertIn("refused", result)
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual(before["registry"], self.registry_file.read_bytes())
        row = self.db.query("SELECT state,reason,notice FROM project_adds")[0]
        self.assertEqual("abandoned", row[0])
        self.assertIn("was removed", row[1])
        self.assertIsNone(row[2])
        self.assertEqual("TOKEN=abc\n", (self.folder / ".env").read_text())
        self.assertEqual(1, self.abandoned_init_rows())

    def test_a_refusal_in_the_locked_section_removes_git_too(self) -> None:
        params = self.iparams()
        real = pa.build_plan

        def revoked(*args: Any, **kwargs: Any) -> Any:      # the locked replan (the only call that carries the post-init state) refuses
            if kwargs.get("init_state") is not None:
                raise pa._no("NOT_ALLOWED_HERE", "Your account may no longer add projects from that location.", "it was revoked.", "ask an administrator.")
            return real(*args, **kwargs)
        with mock.patch.object(pa, "build_plan", revoked):
            result = self.isend(params)
        self.assertIn("NOT_ALLOWED_HERE", result["refused"])
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual([("abandoned", "init")], [tuple(row) for row in self.db.query("SELECT state,source_kind FROM project_adds")])
        self.assertEqual([], [tuple(row) for row in self.db.query("SELECT * FROM project_owners WHERE project_id='local/fresh'")])

    def test_removal_that_is_not_possible_names_the_path_and_identity(self) -> None:
        params = self.iparams()
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=ConductorError("disk full")), mock.patch.object(pi, "remove_moved", return_value="it could not be removed."):
            self.assertIn("refused", self.isend(params))
        row = self.db.query("SELECT state,notice,reason FROM project_adds")[0]
        stat = (self.folder / ".git").stat()
        self.assertEqual("abandoned", row[0])
        self.assertIn(str(self.folder), row[1])
        self.assertIn(f"device {stat.st_dev}, inode {stat.st_ino}", row[1])

    def test_a_failed_setup_is_journaled_abandoned_and_counts_toward_the_limit(self) -> None:
        params = self.iparams()
        with mock.patch.object(pi, "_build", side_effect=OSError(5, "boom")):
            self.assertIn("refused", self.isend(params))
        self.assertEqual(1, self.abandoned_init_rows())
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual([], [name for name in os.listdir(self.folder) if name.startswith(".forgecommand-init-")])

    def test_the_eleventh_failed_setup_is_refused_before_any_work_admins_too(self) -> None:
        for who, role in ((self.ana, "operator"), (self.account("Root", "admin", "session:root"), "admin")):
            for index in range(10):
                project_id = f"{role}/f{index}"
                self.db_row(who["account_id"], project_id)
            self.assertEqual(10, pa.failed_inits_today(self.db, who["account_id"]))
            params = {"path": str(self.folder), "init": True, "plan_digest": "0" * 64}
            before = self.durable()
            with mock.patch.object(pi, "perform", side_effect=AssertionError("no work")):
                result = self.send(params, "local/fresh", principal=who["principal"])
            self.assertIn("INIT_LIMIT", result["refused"])
            self.assertEqual(before, self.durable())

    def db_row(self, account_id: str, project_id: str) -> None:
        from forgecommand import project_adds
        path = str(self.folder)
        add_id = project_adds.start(self.db, account_id=account_id, plan_digest="d" * 8, source_kind="init", repository_id=project_id, path=path, parent_path=path, temp_name=".forgecommand-init-" + "0" * 32, final_name=".git")
        project_adds.abandoned(self.db, add_id, reason="test")

    def test_two_confirms_behind_a_barrier_one_wins(self) -> None:
        params = self.iparams()
        barrier = threading.Barrier(2)
        results: list[dict[str, Any]] = []

        def go() -> None:
            barrier.wait(timeout=30)
            results.append(self.isend(params))
        threads = [threading.Thread(target=go) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(1, sum(1 for item in results if item.get("outcome") == "SUCCEEDED"), results)
        self.assertEqual(["local/fresh"], [row[0] for row in self.db.query("SELECT project_id FROM project_owners WHERE project_id='local/fresh'")])
        self.assertEqual(["a.txt", "sub/b.txt"], self.commit_files())
        self.assertEqual([], [name for name in os.listdir(self.folder) if name.startswith(".forgecommand-init-")])


def git_out(folder: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(folder), *args], capture_output=True, env=GIT_ENV, check=True).stdout.decode().strip()


if __name__ == "__main__":
    unittest.main()
