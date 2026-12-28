"""PX-1h-3b-v: ``forgecommand repo add PATH --init`` (H5 Option A at the command line).

Temporary controller roots and folders only; the running-controller path uses a fake control socket.  No network, no live controller."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import project_add, repo_add_init, repo_register
from forgecommand.errors import ConductorError
from forgecommand.gitops import GitCoordinator
from forgecommand.repositories import RepositoryRegistry

from tests.test_repo_add_confirm import World
from tests.test_repo_add_local_only import make_local

ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}


def text(body: dict) -> str:
    return json.dumps(body)


def tracked(path: Path) -> list[str]:
    done = subprocess.run(["git", "-C", str(path), "ls-tree", "-r", "--name-only", "HEAD"], check=True, capture_output=True, env=ENV, text=True)
    return sorted(done.stdout.split())


class InitWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.folder = self.checkouts / "notes"
        self.folder.mkdir()
        (self.folder / "a.txt").write_text("alpha\n")
        (self.folder / "sub").mkdir()
        (self.folder / "sub" / "b.txt").write_text("bravo\n")
        (self.folder / ".env").write_text("TOKEN=example\n")
        self.seed = json.dumps({"schema_version": "1.0", "version": "v", "repositories": {}})
        self.registry.write_text(self.seed)

    def init_plan(self, *extra: str, path: Path | None = None) -> dict:
        status, body = self.run_cli("repo", "add", str(path or self.folder), "--init", "--plan", "--visibility", "private", *extra)
        self.assertEqual(4, status, body)
        return body

    def init_confirm(self, digest: str, *extra: str, path: Path | None = None) -> tuple[int, dict]:
        return self.run_cli("repo", "add", str(path or self.folder), "--init", "--confirm", digest, "--visibility", "private", *extra)

    def assert_untouched(self) -> None:
        self.assertEqual(self.seed, self.registry.read_text())
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual([".env", "a.txt", "sub"], sorted(p.name for p in self.folder.iterdir()))


class Plan(InitWorld):
    def test_plan_gives_the_facts_exits_4_and_writes_nothing_and_runs_no_git(self) -> None:
        with patch.object(GitCoordinator, "_git", side_effect=AssertionError("Git must not run")):
            plan = self.init_plan()
        init = plan["init"]
        self.assertEqual(2, init["count"])
        self.assertEqual(len("alpha\n") + len("bravo\n"), init["bytes"])
        self.assertEqual(2048, init["cap_mib"])
        self.assertEqual([".env"], [item["name"] for item in init["secret_candidates"]])
        self.assertEqual("local/notes", plan["repository_id"])
        self.assertEqual(project_add.LOCAL_ONLY_REMOTE, plan["entry"]["remote_url"])
        self.assertEqual("main", plan["entry"]["default_branch"])
        self.assertIn("--init --visibility private --confirm " + plan["digest"], text(plan["next"]))
        self.assert_untouched()

    def test_plan_is_the_default_without_a_mode_flag(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.folder), "--init", "--visibility", "private")
        self.assertEqual(4, status, body)
        self.assertEqual("PLAN", body["status"])
        self.assert_untouched()

    def test_id_flag_and_next_command_carry_the_includes(self) -> None:
        plan = self.init_plan("--id", "example/notes", "--include-secret-looking", ".env")
        self.assertEqual("example/notes", plan["repository_id"])
        self.assertEqual([".env"], plan["init"]["include_secret"])
        self.assertIn("--id example/notes", text(plan["next"]))
        self.assertIn("--include-secret-looking .env", text(plan["next"]))

    def test_visibility_is_required(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.folder), "--init", "--plan")
        self.assertEqual(1, status)
        self.assertIn("VISIBILITY", text(body))
        self.assert_untouched()

    def test_include_of_a_file_that_is_not_a_secret_candidate_is_refused(self) -> None:
        for name in ("a.txt", "absent.txt"):
            status, body = self.run_cli("repo", "add", str(self.folder), "--init", "--plan", "--visibility", "private", "--include-secret-looking", name)
            self.assertEqual(1, status, body)
            self.assertIn("NOT_SECRET_CANDIDATE", text(body))
            self.assertIn(".env", text(body))
        self.assert_untouched()

    def test_include_flag_needs_init(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.folder), "--plan", "--visibility", "private", "--include-secret-looking", ".env")
        self.assertEqual(1, status)
        self.assertIn("INIT_REQUIRED", text(body))

    def test_a_folder_that_has_git_is_refused_with_the_plain_next_step(self) -> None:
        local = make_local(self.checkouts, "has-git")
        for words in (("--plan",), ("--confirm", "0" * 64)):
            status, body = self.run_cli("repo", "add", str(local), "--init", "--visibility", "private", *words)
            self.assertEqual(1, status, body)
            self.assertIn("ALREADY_GIT", text(body))
            self.assertIn(f"repo add {local.resolve()} --plan --visibility private", text(body))
        self.assertEqual(self.seed, self.registry.read_text())

    def test_a_linked_path_is_refused_before_anything_is_opened(self) -> None:
        link = self.checkouts / "link"
        link.symlink_to(self.folder)
        status, body = self.run_cli("repo", "add", str(link), "--init", "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("PATH_NOT_ALLOWED", text(body))
        self.assert_untouched()


class DigestBinding(InitWorld):
    def test_digest_is_stable_and_moves_with_includes_files_and_the_cap(self) -> None:
        base = self.init_plan()["digest"]
        self.assertEqual(base, self.init_plan()["digest"])
        self.assertNotEqual(base, self.init_plan("--include-secret-looking", ".env")["digest"])
        self.assertNotEqual(self.init_plan("--id", "example/other")["digest"], base)
        (self.folder / "a.txt").write_text("changed\n")
        changed = self.init_plan()["digest"]
        self.assertNotEqual(base, changed)
        config = json.loads((self.root / "config" / "controller.json").read_text())
        (self.root / "config" / "controller.json").write_text(json.dumps({**config, "project_size_cap_mib": 1024}))
        self.assertNotEqual(changed, self.init_plan()["digest"])

    def test_confirm_with_a_digest_that_no_longer_matches_is_plan_stale_and_nothing_is_made(self) -> None:
        digest = self.init_plan()["digest"]
        (self.folder / "c.txt").write_text("new\n")
        status, body = self.init_confirm(digest)
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", text(body))
        self.assertFalse((self.folder / ".git").exists())
        self.assertEqual(self.seed, self.registry.read_text())

    def test_the_digest_of_a_plan_with_other_includes_does_not_confirm(self) -> None:
        digest = self.init_plan()["digest"]
        status, body = self.init_confirm(digest, "--include-secret-looking", ".env")
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", text(body))
        self.assert_untouched()


class ConfirmStopped(InitWorld):
    def test_confirm_makes_the_git_registers_the_entry_and_leaves_the_secret_file_out(self) -> None:
        digest = self.init_plan()["digest"]
        status, body = self.init_confirm(digest)
        self.assertEqual(0, status, body)
        self.assertEqual("ADDED", body["status"])
        self.assertTrue((self.folder / ".git").is_dir())
        self.assertEqual(["a.txt", "sub/b.txt"], tracked(self.folder))
        self.assertEqual("alpha\n", (self.folder / "a.txt").read_text())
        self.assertEqual("TOKEN=example\n", (self.folder / ".env").read_text())
        loaded = RepositoryRegistry(self.registry).repositories["local/notes"]
        self.assertEqual(self.folder.resolve(), loaded.local_checkout)
        self.assertEqual("main", loaded.default_branch)
        self.assertEqual(project_add.LOCAL_ONLY_REMOTE, loaded.remote_url)
        author = subprocess.run(["git", "-C", str(self.folder), "log", "-1", "--format=%ae"], check=True, capture_output=True, env=ENV, text=True).stdout.strip()
        self.assertTrue(author.endswith("@accounts.invalid"), author)

    def test_a_named_secret_file_is_included(self) -> None:
        digest = self.init_plan("--include-secret-looking", ".env")["digest"]
        status, body = self.init_confirm(digest, "--include-secret-looking", ".env")
        self.assertEqual(0, status, body)
        self.assertEqual([".env", "a.txt", "sub/b.txt"], tracked(self.folder))

    def test_a_register_failure_after_the_move_removes_only_our_git(self) -> None:
        digest = self.init_plan()["digest"]
        with patch("forgecommand.repo_add_init.apply", side_effect=ConductorError("the registry could not be written")):
            status, body = self.init_confirm(digest)
        self.assertEqual(1, status, body)
        self.assertIn("removed the .git it had made", text(body))
        self.assert_untouched()
        self.assertEqual("alpha\n", (self.folder / "a.txt").read_text())
        self.assertEqual("bravo\n", (self.folder / "sub" / "b.txt").read_text())

    def test_the_remove_refuses_when_the_git_is_not_the_one_made(self) -> None:
        digest = self.init_plan()["digest"]

        def swap(*_args: object, **_kwargs: object) -> None:
            shutil.move(self.folder / ".git", self.folder / ".git-ours")
            (self.folder / ".git").mkdir()
            (self.folder / ".git" / "theirs").write_text("not ours")
            raise ConductorError("the registry could not be written")
        with patch("forgecommand.repo_add_init.apply", side_effect=swap):
            status, body = self.init_confirm(digest)
        self.assertEqual(1, status, body)
        self.assertIn("still there", text(body))
        self.assertIn("Something else is now named .git", text(body))
        self.assertEqual("not ours", (self.folder / ".git" / "theirs").read_text())
        self.assertEqual(self.seed, self.registry.read_text())

    def test_an_entry_that_differs_after_the_init_is_refused_and_removed(self) -> None:
        digest = self.init_plan()["digest"]
        real = repo_add_init.build

        def other(*args: object, **kwargs: object) -> dict:
            built = real(*args, **kwargs)
            built["entry"] = {**built["entry"], "default_branch": "other"}
            return built
        with patch("forgecommand.repo_add_init.build", other):
            status, body = self.init_confirm(digest)
        self.assertEqual(1, status, body)
        self.assertIn("ENTRY_CHANGED", text(body))
        self.assert_untouched()

    def test_confirm_runs_no_git_in_the_folder_before_the_init(self) -> None:
        digest = self.init_plan()["digest"]
        seen: list[bool] = []
        real = repo_add_init.project_init.perform

        def watch(*args: object, **kwargs: object) -> tuple[int, int]:
            seen.append((self.folder / ".git").exists())
            return real(*args, **kwargs)
        with patch("forgecommand.repo_add_init.project_init.perform", watch):
            status, body = self.init_confirm(digest)
        self.assertEqual(0, status, body)
        self.assertEqual([False], seen)


class RunningController(InitWorld):
    """The controller holds its lock as ``serve`` and has a control socket (faked): the init runs without the lock and registers through the socket."""

    def run_through_socket(self, post: tuple[int, dict] | Exception) -> tuple[int, dict, list[tuple[str, str]]]:
        digest = self.init_plan()["digest"]
        calls: list[tuple[str, str]] = []

        def fake_socket(_path: str, method: str, url: str, payload: dict | None = None) -> tuple[int, dict]:
            calls.append((method, url.split("?")[0]))
            if method == "GET":
                return 200, {"precondition_digest": "p" * 64}
            if isinstance(post, Exception):
                raise post
            return post

        def held(_settings: object, purpose: str = "repo add") -> object:
            refusal = repo_register._no("CONTROLLER_RUNNING", "A controller holds the lock: process 1 (serve).", "A running controller reads the registry once.", "stop it.")
            refusal.holder_purpose = "serve"      # type: ignore[attr-defined]
            raise refusal
        with patch("forgecommand.repo_add_init._hold_controller_lock", held), patch("forgecommand.service.read_control_socket_record", return_value="/fake/control.sock"), \
                patch("forgecommand.repo_register._socket_call", fake_socket):
            status, body = self.init_confirm(digest)
        return status, body, calls

    def test_success_keeps_the_git_and_says_it_registered_through_the_controller(self) -> None:
        status, body, calls = self.run_through_socket((200, {"outcome": "SUCCEEDED", "result": {"registry_file": "r", "backup": None, "record": "rec"}}))
        self.assertEqual(0, status, body)
        self.assertEqual("ADDED", body["status"])
        self.assertEqual([("GET", "/api/v1/intents/precondition"), ("POST", "/api/v1/intents")], calls)
        self.assertTrue((self.folder / ".git").is_dir())
        self.assertEqual(["a.txt", "sub/b.txt"], tracked(self.folder))
        self.assertIn("running controller", text(body["next"]))

    def test_a_definite_refusal_removes_the_git_it_made(self) -> None:
        status, body, _calls = self.run_through_socket((200, {"outcome": "FAILED", "error": {"code": "POLICY_REFUSED", "message": "the policy does not allow it"}}))
        self.assertEqual(1, status, body)
        self.assertIn("POLICY_REFUSED", text(body))
        self.assertIn("removed the .git it had made", text(body))
        self.assert_untouched()

    def test_an_unknown_outcome_keeps_the_git_and_says_what_to_check(self) -> None:
        for post in (repo_register._no("CONTROLLER_UNREACHABLE", "The socket did not answer.", "No reply.", "check it."), (500, {})):
            with self.subTest(post=str(post)):
                status, body, _calls = self.run_through_socket(post)
                self.assertEqual(1, status, body)
                self.assertIn("OUTCOME_UNKNOWN", text(body))
                self.assertIn("kept that .git", text(body))
                self.assertIn("repo list", text(body))
                self.assertIn("repo add", text(body))
                self.assertIn("--plan", text(body))
                self.assertTrue((self.folder / ".git").is_dir())
                shutil.rmtree(self.folder / ".git")      # the next case starts from a folder with no Git

    def test_a_stale_digest_makes_nothing(self) -> None:
        digest = self.init_plan()["digest"]
        (self.folder / "c.txt").write_text("new\n")

        def held(_settings: object, purpose: str = "repo add") -> object:
            refusal = repo_register._no("CONTROLLER_RUNNING", "A controller holds the lock.", "why", "next")
            refusal.holder_purpose = "serve"      # type: ignore[attr-defined]
            raise refusal
        with patch("forgecommand.repo_add_init._hold_controller_lock", held), patch("forgecommand.service.read_control_socket_record", return_value="/fake/control.sock"):
            status, body = self.init_confirm(digest)
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", text(body))
        self.assertFalse((self.folder / ".git").exists())

    def test_a_running_controller_without_a_socket_makes_nothing(self) -> None:
        digest = self.init_plan()["digest"]

        def held(_settings: object, purpose: str = "repo add") -> object:
            refusal = repo_register._no("CONTROLLER_RUNNING", "A controller holds the lock.", "why", "next")
            refusal.holder_purpose = "serve"      # type: ignore[attr-defined]
            raise refusal
        with patch("forgecommand.repo_add_init._hold_controller_lock", held), patch("forgecommand.service.read_control_socket_record", return_value=None):
            status, body = self.init_confirm(digest)
        self.assertEqual(1, status)
        self.assertIn("NO_CONTROL_SOCKET", text(body))
        self.assert_untouched()


class Words(World):
    def setUp(self) -> None:
        super().setUp()
        self.seed = json.dumps({"schema_version": "1.0", "version": "v", "repositories": {}})
        self.registry.write_text(self.seed)

    def test_no_git_option_a_names_the_exact_command_on_every_command_line_form(self) -> None:
        bare = self.checkouts / "plainfolder"
        bare.mkdir()
        expected = f"forgecommand --root {self.root} repo add {bare.resolve()} --init --plan --visibility private"
        for words in ((), ("--plan", "--visibility", "private"), ("--confirm", "0" * 64, "--visibility", "private")):
            status, body = self.run_cli("repo", "add", str(bare), *words)
            self.assertEqual(1, status, body)
            self.assertEqual("NO_GIT", body["error"]["code"])
            self.assertIn(expected, body["error"]["message"])
            self.assertNotIn("Add a project page", body["error"]["message"])

    def test_plain_form_on_git_with_no_remote_says_local_only_and_gives_the_plan_command(self) -> None:
        local = make_local(self.checkouts, "gamma")
        status, body = self.run_cli("repo", "add", str(local))
        self.assertEqual(0, status, body)
        self.assertNotIn("origin", text(body.get("next", [])).replace("authoritative_remote", ""))
        self.assertIn("local-only", text(body["next"]))
        self.assertIn(f"forgecommand --root {self.root} repo add {local.resolve()} --plan --visibility private", text(body["next"]))
        self.assertEqual(project_add.LOCAL_ONLY_REMOTE, body["remote_url"])
        self.assertEqual(self.seed, self.registry.read_text())

    def test_plain_form_on_git_with_remotes_but_no_origin_gets_the_no_origin_words(self) -> None:
        local = make_local(self.checkouts, "delta")
        subprocess.run(["git", "-C", str(local), "remote", "add", "upstream", "git@gitlab.example.test:example/delta.git"], check=True, capture_output=True, env=ENV)
        status, body = self.run_cli("repo", "add", str(local))
        self.assertEqual(1, status, body)
        self.assertEqual("NO_ORIGIN", body["error"]["code"])
        self.assertNotIn("no remote named", text(body))

    def test_the_page_wording_is_kept_for_the_running_controllers_plan(self) -> None:
        bare = self.checkouts / "plainfolder"
        bare.mkdir()
        from forgecommand.config import Settings
        with self.assertRaises(repo_register.mc.ModelChangeRefusal) as caught:
            repo_register.build_live(Settings.from_root(self.root), {"path": str(bare), "visibility": "private"})
        self.assertIn("Add a project page", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
