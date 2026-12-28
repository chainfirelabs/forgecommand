"""PX-1h-3b-iv: ``repo add`` on a folder with no Git gives the H5 offer, and a checkout with Git and no remote registers as a local-only entry.

Temporary controller roots and local checkouts only; no network, no live controller."""
from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import project_add, repo_register
from forgecommand.config import Settings
from forgecommand.gitops import GitCoordinator
from forgecommand.repositories import RepositoryRegistry, discover_repository

from tests.test_repo_add_confirm import World, make_checkout

ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=ENV)


def make_local(parent: Path, name: str, branch: str = "main", commit: bool = True) -> Path:
    path = parent / name
    path.mkdir()
    git(path, "init", "-q", "-b", branch)
    if commit:
        git(path, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "start")
    return path


def words(body: dict) -> str:
    return json.dumps(body)


class NoGit(World):
    def setUp(self) -> None:
        super().setUp()
        self.bare = self.checkouts / "plainfolder"
        self.bare.mkdir()
        (self.bare / "notes.txt").write_text("hello")
        self.seed = json.dumps({"schema_version": "1.0", "version": "v", "repositories": {}})
        self.registry.write_text(self.seed)       # the plain form starts the controller, which reads the registry

    def assert_offer(self, status: int, body: dict) -> None:
        self.assertEqual(1, status, body)
        self.assertEqual("NO_GIT", body["error"]["code"])
        text = body["error"]["message"]
        self.assertIn(project_add.H5_QUESTION, text)
        offer = project_add.init_offer(str(self.bare.resolve()))
        for command in offer["option_b"]["commands"]:
            self.assertIn(command, text)
        self.assertIn(offer["option_b"]["warning"], text)
        self.assertIn(f"forgecommand --root {self.root} repo add {self.bare.resolve()} --init --plan --visibility private", text)
        self.assertNotIn("later version", text)

    def assert_untouched(self) -> None:
        self.assertEqual(self.seed, self.registry.read_text())
        self.assertEqual(["notes.txt"], sorted(p.name for p in self.bare.iterdir()))

    def test_plain_plan_and_confirm_give_the_offer_and_write_nothing_and_run_no_git(self) -> None:
        with patch.object(GitCoordinator, "_git", side_effect=AssertionError("Git must not run")) as fake:
            self.assert_offer(*self.run_cli("repo", "add", str(self.bare)))
            self.assert_offer(*self.run_cli("repo", "add", str(self.bare), "--plan", "--visibility", "private"))
            self.assert_offer(*self.run_cli("repo", "add", str(self.bare), "--confirm", "0" * 64, "--visibility", "private"))
        fake.assert_not_called()
        self.assert_untouched()

    def test_offer_comes_before_the_layout_check(self) -> None:
        with patch("forgecommand.checkout_layout.check_checkout", side_effect=AssertionError("layout check must not run first")):
            self.assert_offer(*self.run_cli("repo", "add", str(self.bare), "--plan", "--visibility", "private"))

    def test_build_and_build_live_give_the_offer(self) -> None:
        settings = Settings.from_root(self.root)
        with patch.object(GitCoordinator, "_git", side_effect=AssertionError("Git must not run")):
            with self.assertRaises(repo_register.mc.ModelChangeRefusal) as caught:
                repo_register.build(settings, path=str(self.bare), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
            self.assertEqual("NO_GIT", caught.exception.code)
            self.assertIn(project_add.H5_QUESTION, str(caught.exception))
            with self.assertRaises(repo_register.mc.ModelChangeRefusal) as live:
                repo_register.build_live(settings, {"path": str(self.bare), "visibility": "private"})
            self.assertEqual("NO_GIT", live.exception.code)
            self.assertIn("Add a project page", str(live.exception))
        self.assert_untouched()

    def test_missing_folder_is_not_offered_git(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.checkouts / "absent"), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertNotIn("NO_GIT", words(body))


class LocalOnly(World):
    def setUp(self) -> None:
        super().setUp()
        self.local = make_local(self.checkouts, "gamma")

    def test_plan_and_confirm_round_trip_with_the_controller_stopped(self) -> None:
        status, plan = self.run_cli("repo", "add", str(self.local), "--plan", "--visibility", "private")
        self.assertEqual(4, status, plan)
        self.assertFalse(self.registry.exists())
        entry = plan["entry"]
        self.assertEqual("local/gamma", plan["repository_id"])
        self.assertEqual(project_add.LOCAL_ONLY_REMOTE, entry["remote_url"])
        self.assertEqual("local", entry["owner_or_namespace"])
        self.assertEqual("main", entry["default_branch"])
        self.assertEqual("origin", entry["authoritative_remote"])
        self.assertEqual("none", entry["network_requirement"])
        self.assertEqual("none", entry["credential_profile"])
        self.assertEqual("change_request", entry["integration_strategy"])
        self.assertEqual(repo_register.SUPPORTED_PROVIDERS[0], entry["provider"])
        status, done = self.confirm(plan["digest"], self.local)
        self.assertEqual(0, status, done)
        loaded = RepositoryRegistry(self.registry).repositories["local/gamma"]
        self.assertEqual(self.local.resolve(), loaded.local_checkout)
        self.assertEqual("main", loaded.default_branch)
        self.assertEqual(project_add.LOCAL_ONLY_REMOTE, loaded.remote_url)

    def test_branch_is_the_checkouts_own_and_id_and_provider_flags_apply(self) -> None:
        trunk = make_local(self.checkouts, "delta", branch="trunk")
        status, plan = self.run_cli("repo", "add", str(trunk), "--plan", "--visibility", "internal", "--id", "example/delta", "--provider", repo_register.SUPPORTED_PROVIDERS[-1])
        self.assertEqual(4, status, plan)
        self.assertEqual("trunk", plan["entry"]["default_branch"])
        self.assertEqual("example/delta", plan["repository_id"])
        self.assertEqual(repo_register.SUPPORTED_PROVIDERS[-1], plan["entry"]["provider"])

    def test_provider_follows_an_existing_entry(self) -> None:
        self.confirm(self.plan()["digest"])      # alpha has a gitlab remote
        status, plan = self.run_cli("repo", "add", str(self.local), "--plan", "--visibility", "private")
        self.assertEqual(4, status, plan)
        self.assertEqual("gitlab", plan["entry"]["provider"])

    def test_digest_binds_the_entry(self) -> None:
        status, plan = self.run_cli("repo", "add", str(self.local), "--plan", "--visibility", "private")
        git(self.local, "switch", "-q", "-c", "other")
        status, body = self.confirm(plan["digest"], self.local)
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", words(body))
        self.assertFalse(self.registry.exists())

    def test_unborn_head_is_refused_in_words(self) -> None:
        empty = make_local(self.checkouts, "empty", commit=False)
        status, body = self.run_cli("repo", "add", str(empty), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("NO_COMMITS", words(body))
        self.assertIn("first commit", words(body))
        self.assertFalse(self.registry.exists())

    def test_detached_head_is_refused_in_words(self) -> None:
        git(self.local, "checkout", "-q", "--detach")
        status, body = self.run_cli("repo", "add", str(self.local), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("NO_BRANCH", words(body))
        self.assertIn("detached", words(body))

    def test_remotes_without_origin_are_refused(self) -> None:
        git(self.local, "remote", "add", "upstream", "git@gitlab.example.test:example/gamma.git")
        status, body = self.run_cli("repo", "add", str(self.local), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("NO_ORIGIN", words(body))

    def test_remote_checks_still_apply_to_checkouts_that_have_remotes(self) -> None:
        bad = make_checkout(self.checkouts, "bad", remote="http://example.test/{name}.git")
        status, body = self.run_cli("repo", "add", str(bad), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertNotEqual(0, status)
        self.assertFalse(self.registry.exists())


class OriginUnchanged(World):
    def test_entry_and_digest_are_those_of_the_discovery_and_the_documented_formula(self) -> None:
        plan = self.plan()
        found = discover_repository(str(self.one))
        expected = {key: found[key] for key in ("provider", "remote_url", "authoritative_remote", "local_checkout", "default_branch", "network_requirement", "integration_strategy")}
        expected.update({"visibility": "private", "owner_or_namespace": "example", "credential_profile": "none", "policy_profile": "personal_private", "publication_targets": []})
        self.assertEqual(expected, plan["entry"])
        self.assertEqual("git@gitlab.example.test:example/alpha.git", plan["entry"]["remote_url"])
        self.assertEqual("gitlab", plan["entry"]["provider"])
        self.assertEqual("main", plan["entry"]["default_branch"])
        digest = repo_register._sha(repo_register._canonical({"before_sha256": plan["before"]["sha256"], "after_sha256": plan["after"]["sha256"], "inputs": plan["inputs"],
                                                               "registry": plan["registry_file"], "checkout_binding": plan["checkout_binding"]}))
        self.assertEqual(digest, plan["digest"])
        self.assertEqual(plan["digest"], self.plan()["digest"])

    def test_plain_repo_add_with_origin_is_unchanged(self) -> None:
        self.registry.write_text(json.dumps({"schema_version": "1.0", "version": "v", "repositories": {}}))
        status, body = self.run_cli("repo", "add", str(self.one))
        self.assertEqual(0, status, body)
        self.assertEqual("REVIEW_REQUIRED", body["policy_profile"])


if __name__ == "__main__":
    unittest.main()
