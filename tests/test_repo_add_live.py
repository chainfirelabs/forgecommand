"""FC-REPO-ADD-LIVE b1: ``admin.repos.add`` registers an existing checkout while the controller runs (workstation only).

A temporary controller root and local git checkouts; no network, no live controller.  Covers acceptance A2, A4, A5, A6 and A7 and the principals that are refused.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import repo_register
from forgecommand.controller import Controller
from forgecommand.intents import IntentError, Principal
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.policy_helpers import change_policies
from tests.test_repo_add_confirm import make_checkout

INTENT = "admin.repos.add"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class LiveWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        self.registry_file = self.root / "config" / "repositories.json"
        self.checkouts = Path(self.temp.name) / "checkouts"
        self.checkouts.mkdir()
        self.alpha = make_checkout(self.checkouts, "alpha")

    def params(self, path: Path | str | None = None, **more: Any) -> dict[str, Any]:
        return {"path": str(path or self.alpha), "visibility": "private", **more}

    def plan_digest(self, params: dict[str, Any], target: str) -> str:
        """The command line's digest: ``repo_register.build`` with the same inputs (``0``s when there is no plan)."""
        try:
            return repo_register.build(self.controller.settings, path=str(params.get("path")), repository_id=target, policy_profile=params.get("policy_profile"),
                                       credential_profile=params.get("credential_profile"), provider=params.get("provider"), visibility=params.get("visibility"))["digest"]
        except Exception:  # noqa: BLE001
            return "0" * 64

    def send(self, params: dict[str, Any], target: str = "example/alpha", principal: Principal | None = None, digest: str | None = None) -> dict[str, Any]:
        """The result of the intent, or the refusal's text under ``refused`` (a refusal before the change and a failure of the change read alike)."""
        who = principal or self.local
        params = {**params}
        if "plan_digest" not in params:
            params["plan_digest"] = self.plan_digest(params, target)
        try:
            bound = digest if digest is not None else self.service.precondition_digest(INTENT, target, params, principal=who)
            result = self.service.submit(who, self.service.new_envelope(INTENT, target, params, idempotency_key="k-" + os.urandom(6).hex(), precondition_digest=bound))
        except IntentError as exc:
            return {"refused": str(exc)}
        if result.get("outcome") == "FAILED":
            return {"refused": json.dumps(result)}
        return result

    def refused(self, params: dict[str, Any], words: str, **kwargs: Any) -> None:
        before = self.registry_file.read_bytes()
        in_memory = dict(self.controller.registry.repositories)
        result = self.send(params, **kwargs)
        self.assertIn("refused", result, result)
        self.assertIn(words, result["refused"])
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertEqual(in_memory, dict(self.controller.registry.repositories))

    def ids(self) -> set[str]:
        return set(json.loads(self.registry_file.read_text())["repositories"])


class Adds(LiveWorld):
    def test_a_checkout_is_registered_and_used_from_now_on(self) -> None:
        result = self.send(self.params())
        self.assertNotIn("refused", result, result)
        self.assertEqual("SUCCEEDED", result["outcome"])
        self.assertIn("example/alpha", self.ids())
        self.assertIn("example/alpha", self.controller.registry.repositories)
        rows = self.db.query("SELECT local_checkout,visibility FROM repositories WHERE repository_id='example/alpha'")
        self.assertEqual([(str(self.alpha.resolve()), "private")], [(row[0], row[1]) for row in rows])

    def test_the_precondition_is_the_command_lines_digest_and_confirm_may_carry_it(self) -> None:
        plan = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id="example/alpha", policy_profile=None, credential_profile=None, provider=None, visibility="private")
        facts = self.service.precondition(INTENT, "example/alpha", {**self.params(), "plan_digest": plan["digest"]}, principal=self.local)["facts"]
        self.assertEqual(plan["digest"], facts["digest"])
        result = self.send({**self.params(), "plan_digest": plan["digest"]})      # (the exact digest the command line's --plan printed)
        self.assertEqual("SUCCEEDED", result["outcome"], result)
        self.assertEqual(plan["digest"], result["result"]["plan_digest"])

    def test_a_changed_registry_makes_the_digest_stale(self) -> None:
        digest = self.plan_digest(self.params(), "example/alpha")
        make_other = make_checkout(self.checkouts, "beta")
        self.assertNotIn("refused", self.send(self.params(make_other), "example/beta"))
        self.refused(self.params(plan_digest=digest), "PLAN_STALE", digest=self.service.precondition_digest(INTENT, "example/alpha", self.params(plan_digest=digest), principal=self.local))

    # ---- A5
    def test_audit_record_and_backup_are_written(self) -> None:
        before = self.registry_file.read_bytes()
        result = self.send(self.params())
        done = result["result"]
        rows = self.audit("REPOSITORY_REGISTERED")
        self.assertEqual("example/alpha", rows[-1]["repository_id"])
        self.assertEqual("repo add", json.loads(rows[-1]["details_json"])["source"])
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual("repo add", record["action"])
        self.assertEqual(done["backup"], record["backup"])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertEqual(sha(self.registry_file), record["after_sha256"])
        self.assertEqual(0o600, Path(done["record"]).stat().st_mode & 0o777 & 0o600)

    # ---- A7
    def test_the_new_repository_has_no_cloud_access(self) -> None:
        self.send(self.params())
        self.assertNotIn("example/alpha", self.service.admin.cloud.granted_ids())

    # ---- A6
    def test_a_concurrent_new_project_and_add_both_survive(self) -> None:
        entry = {key: value for key, value in json.loads(self.registry_file.read_text())["repositories"][next(iter(json.loads(self.registry_file.read_text())["repositories"]))].items()}
        entry = {**entry, "local_checkout": str(self.alpha.parent / "other")}
        errors: list[BaseException] = []
        gate = threading.Barrier(2)

        def register() -> None:
            try:
                gate.wait(5)
                self.controller.register_repository("local/other", entry, actor="t", reason="r")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        thread = threading.Thread(target=register)
        thread.start()
        gate.wait(5)
        result = self.send(self.params())
        thread.join(30)
        self.assertEqual([], errors)
        self.assertIn("refused", result) if "refused" in result else self.assertEqual("SUCCEEDED", result["outcome"])
        if "refused" in result:      # a plan made before the other writer finished is stale; the second try (a fresh plan) succeeds
            self.assertNotIn("refused", self.send(self.params()))
        self.assertTrue({"local/other", "example/alpha"} <= self.ids())
        self.assertTrue({"local/other", "example/alpha"} <= set(self.controller.registry.repositories))


class Refusals(LiveWorld):
    # ---- A2
    def test_a_stale_digest(self) -> None:
        self.refused(self.params(plan_digest="0" * 64), "PLAN_STALE")

    def test_a_precondition_that_moved_is_refused(self) -> None:
        other = make_checkout(self.checkouts, "beta")
        self.assertNotIn("refused", self.send(self.params(other), "example/beta"))
        self.refused(self.params(), "changed since this request was prepared", digest="f" * 64)

    def test_a_duplicate_id_and_a_duplicate_path(self) -> None:
        self.refused(self.params(), "DUPLICATE_ID", target="example/forgecommand")
        self.assertNotIn("refused", self.send(self.params()))
        self.refused(self.params(), "DUPLICATE_PATH", target="example/again")

    def test_visibility_and_profile(self) -> None:
        self.refused({"path": str(self.alpha)}, "VISIBILITY")
        self.refused(self.params(policy_profile="no-such-profile"), "POLICY_PROFILE")

    def test_path_reasons_each_in_their_own_words(self) -> None:
        link = self.checkouts / "link"
        link.symlink_to(self.alpha)
        inner = self.alpha / "sub"
        inner.mkdir()
        runtime = Path(self.controller.settings.runtime_dir)
        runtime.mkdir(parents=True, exist_ok=True)
        cases = [
            ("alpha", "relative/path", "not an absolute path"),
            ("slash", "/", "root of the file system"),
            ("missing", str(self.checkouts / "missing"), "could not be read"),
            ("file", str(self.registry_file), "not a folder"),
            ("link", str(link), "symbolic link"),
            ("linked-part", str(link / "sub"), "symbolic link"),
            ("root", str(self.root), "controller's root folder"),
            ("above-root", self.temp.name, "controller's root folder"),
            ("runtime", str(runtime), "controller's"),
            ("inside", str(inner), "inside the registered checkout"),
        ]
        for name, path, words in cases:
            with self.subTest(name):
                if name == "inside":
                    self.assertNotIn("refused", self.send(self.params(), "example/alpha"))
                self.refused(self.params(path), "PATH_NOT_ALLOWED" if name != "file" else "PATH_NOT_ALLOWED", target=f"example/{name}")
                self.refused(self.params(path), words, target=f"example/{name}")

    def test_above_a_registered_checkout_and_a_managed_folder_and_a_grant_root(self) -> None:
        self.assertNotIn("refused", self.send(self.params()))
        self.refused(self.params(self.checkouts), "above the registered checkout", target="example/parent")
        managed = make_checkout(self.checkouts / ".." / "checkouts", "managed")
        body = json.loads(self.registry_file.read_text())
        body["repositories"]["local/folder-one"] = {**body["repositories"]["example/alpha"], "local_checkout": str(managed.resolve())}
        self.registry_file.write_text(json.dumps(body))
        self.refused(self.params(managed), "managed folder", target="example/managed")
        grant = make_checkout(self.checkouts, "grant")
        settings = self.controller.settings
        with patch.object(type(settings), "directory_grant_roots", (str(grant),), create=True) if False else patch.object(repo_register, "read_registry", wraps=repo_register.read_registry):
            from dataclasses import replace
            self.controller.settings = replace(settings, directory_grant_roots=(str(grant.resolve()),))
            self.refused(self.params(grant), "shared directory root", target="example/grant")

    def test_a_folder_the_controller_does_not_own(self) -> None:
        with patch("os.geteuid", return_value=os.geteuid() + 1):
            self.refused(self.params(), "not owned by the account", target="example/alpha")

    def test_a_read_only_controller(self) -> None:
        self.controller.read_only = True
        self.refused(self.params(), "CONTROLLER_READ_ONLY")

    def test_the_path_is_judged_before_git_runs(self) -> None:
        link = self.checkouts / "link"
        link.symlink_to(self.alpha)
        with patch.object(repo_register, "discover_repository", side_effect=AssertionError("git ran")) as git:
            self.refused(self.params(link, plan_digest="0" * 64), "symbolic link")
            git.assert_not_called()

    # ---- A4
    def test_a_failed_read_back_rolls_back_and_the_registry_is_not_swapped(self) -> None:
        before = self.registry_file.read_bytes()
        in_memory = dict(self.controller.registry.repositories)
        real = repo_register.RepositoryRegistry
        calls = {"n": 0}

        def broken(path: Any) -> Any:
            calls["n"] += 1
            registry = real(path)
            if "example/alpha" in registry.repositories:      # the controller's read-back
                registry.repositories.pop("example/alpha")
            return registry
        with patch("forgecommand.controller.RepositoryRegistry", side_effect=broken):
            result = self.send(self.params())
        self.assertIn("refused", result)
        self.assertIn("WRITE_CHECK", result["refused"])
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertEqual(in_memory, dict(self.controller.registry.repositories))
        self.assertEqual([], self.audit("REPOSITORY_REGISTERED"))

    # ---- who may send it
    def test_every_principal_but_the_workstation_is_refused(self) -> None:
        cases = {
            "emergency": (Principal("emergency-admin", "human", frozenset({"read"}), "emergency", "k" * 64), "EMERGENCY"),
            "automation": (Principal("bot", "automation", frozenset({"read"}), "token", "t1"), "AUTOMATION"),
            "device": (Principal("phone", "human", frozenset({"read"}), "token", "t2"), "NOT_WORKSTATION"),
        }
        direct = self.service.admin.intents[INTENT]
        for name, (principal, code) in cases.items():
            with self.subTest(name):
                self.refused(self.params(), "", principal=principal)                  # (the pipeline's own admin checks may speak first; the registry is unchanged either way)
                self.assertIn(code, self.service.admin.extra_refusal(INTENT, self.params(), principal, "example/alpha"))
                with self.assertRaises(Exception) as caught:                           # applied again when the change is carried out
                    direct.execute(principal, "example/alpha", self.params())
                self.assertIn(code, str(caught.exception))
                self.assertIn("Nothing was changed", str(caught.exception))
        self.assertIsNone(self.service.admin.extra_refusal(INTENT, self.params(), self.local, "example/alpha"))
        self.assertNotIn("example/alpha", self.ids())


class NoGitBeforeAuthority(LiveWorld):
    """S2: validate is shape-only; who asks and the path are judged before Git runs, on the precondition path too."""

    def git_calls(self, work: Any) -> int:
        with patch("forgecommand.gitops.GitCoordinator._git", side_effect=AssertionError("git ran")) as git:
            try:
                work()
            except AssertionError as exc:
                if "git ran" in str(exc):
                    raise
            return git.call_count

    def test_refused_principals_cause_no_git_call(self) -> None:
        device = Principal("phone", "human", frozenset({"read"}), "token", "t2")
        emergency = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", "k" * 64)
        params = self.params(plan_digest="0" * 64)
        for who in (device, emergency, None):
            with self.subTest(str(getattr(who, "auth_method", None))):
                self.assertEqual(0, self.git_calls(lambda who=who: self.service.precondition_digest(INTENT, "example/alpha", params, principal=who)))
                if who is not None:
                    self.assertEqual(0, self.git_calls(lambda who=who: self.send(params, principal=who)))

    def test_a_path_that_is_not_allowed_causes_no_git_call(self) -> None:
        link = self.checkouts / "link"
        link.symlink_to(self.alpha)
        params = self.params(link, plan_digest="0" * 64)
        self.assertEqual(0, self.git_calls(lambda: self.service.precondition_digest(INTENT, "example/alpha", params, principal=self.local)))
        self.assertEqual(0, self.git_calls(lambda: self.send(params)))

    def test_validate_touches_no_file_and_runs_no_git(self) -> None:
        spec = self.service.admin.intents[INTENT]
        self.assertEqual(0, self.git_calls(lambda: spec.validate("example/alpha", {"path": "/does/not/exist", "plan_digest": "0" * 64})))


class HostileAndSwapped(LiveWorld):
    """S3 and S7 through the intent: a hostile checkout is refused with zero Git calls; a checkout, its settings or the policies changed after the plan make confirm refuse PLAN_STALE."""

    def test_hostile_checkouts_are_refused_with_no_git_call(self) -> None:
        gitfile = self.checkouts / "gitfile"
        gitfile.mkdir()
        (gitfile / ".git").write_text(f"gitdir: {self.alpha / '.git'}\n")
        fsmonitor = make_checkout(self.checkouts, "fsm")
        with open(fsmonitor / ".git" / "config", "a") as handle:
            handle.write("[core]\n\tfsmonitor = run\n")
        included = make_checkout(self.checkouts, "inc")
        with open(included / ".git" / "config", "a") as handle:
            handle.write("[include]\n\tpath = ../other\n")
        alternates = make_checkout(self.checkouts, "alt")
        (alternates / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (alternates / ".git" / "objects" / "info" / "alternates").write_text("/x\n")
        for name, checkout, words in (("gitfile", gitfile, "is a file"), ("fsmonitor", fsmonitor, "core.fsmonitor"), ("include", included, "[include]"), ("alternates", alternates, "alternates")):
            with self.subTest(name), patch("forgecommand.gitops.GitCoordinator._git", side_effect=AssertionError("git ran")) as git, \
                    patch("forgecommand.gitops.GitCoordinator._run_hardened", side_effect=AssertionError("git ran")) as hardened:
                self.refused(self.params(checkout, plan_digest="0" * 64), words, target=f"example/{name}")
                self.refused(self.params(checkout), "CHECKOUT_LAYOUT", target=f"example/{name}")
                git.assert_not_called()
                hardened.assert_not_called()

    def test_an_ext_or_promisor_remote_is_refused_before_any_git_runs_and_no_helper_runs(self) -> None:
        marker = self.checkouts / "helper.marker"
        helper = self.checkouts / "helper.sh"
        helper.write_text(f"#!/bin/sh\ntouch {marker}\n")
        helper.chmod(0o755)
        ext = make_checkout(self.checkouts, "extorigin", f"ext::{helper} x")
        promisor = make_checkout(self.checkouts, "promisor")
        with open(promisor / ".git" / "config", "a") as handle:
            handle.write(f'[remote "lazy"]\n\turl = ext::{helper} y\n\tpromisor = true\n[extensions]\n\tpartialclone = lazy\n')
        for name, checkout in (("ext", ext), ("promisor", promisor)):
            with self.subTest(name), patch("forgecommand.gitops.GitCoordinator._git", side_effect=AssertionError("git ran")), \
                    patch("forgecommand.gitops.GitCoordinator._run_hardened", side_effect=AssertionError("git ran")), \
                    patch("subprocess.run", side_effect=AssertionError("a process ran")):
                self.refused(self.params(checkout, plan_digest="0" * 64), "not an https://", target=f"example/{name}")
            self.assertFalse(marker.exists())

    def test_a_bad_remote_scheme_is_refused_and_provider_does_not_relabel_it(self) -> None:
        for number, remote in enumerate(("file:///tmp/x.git", "/tmp/x.git", "ext::sh -c id", "git://gitlab.example.test/example/x.git", "http://gitlab.example.test/example/x.git")):
            checkout = make_checkout(self.checkouts, f"bad{number}", remote)
            for extra in ({}, {"provider": "gitlab"}):
                with self.subTest(remote, **extra):
                    self.refused(self.params(checkout, **extra), "REMOTE_SCHEME", target=f"example/bad{number}")
        self.assertNotIn("example/bad0", self.ids())

    def stale_after(self, change: Any) -> None:
        digest = self.plan_digest(self.params(), "example/alpha")
        change()
        self.refused(self.params(plan_digest=digest), "PLAN_STALE", digest=self.service.precondition_digest(INTENT, "example/alpha", self.params(plan_digest=digest), principal=self.local))
        self.assertNotIn("example/alpha", self.ids())
        self.assertNotIn("example/alpha", self.controller.registry.repositories)

    def test_a_checkout_replaced_by_a_copy_is_stale(self) -> None:
        def swap() -> None:
            away = self.checkouts / "alpha-away"
            self.alpha.rename(away)
            shutil.copytree(away, self.alpha, symlinks=True)
        self.stale_after(swap)

    def test_a_rewritten_config_is_stale(self) -> None:
        def rewrite() -> None:
            with open(self.alpha / ".git" / "config", "a") as handle:
                handle.write("# harmless\n")
        self.stale_after(rewrite)

    def test_changed_policies_are_stale(self) -> None:
        self.stale_after(lambda: change_policies(self.db, lambda policies: policies["check_catalog"]["checks"].__setitem__("example/other", {"argv": ["python3", "-m", "compileall", "src"]})))

    def test_nothing_changed_still_adds(self) -> None:
        self.assertEqual("SUCCEEDED", self.send(self.params())["outcome"])


class RepairsB4(LiveWorld):
    """FC-REPO-ADD-LIVE b4 on the live route: S1 (reused id), S5 (path rechecked) and S6 (no sign-in part in a remote)."""
    SECRET = "s3cretvalue"

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(path.read_text()) for path in sorted(Path(self.controller.settings.runtime_dir).glob("repo-add/*/record.json"))]

    def seed_old_ledger(self, repository_id: str, *, cloud: bool = False, assignment: bool = False) -> None:
        with self.db.transaction() as connection:
            if cloud:
                connection.execute("INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES(?,?,?,?)", (repository_id, "GRANTED", "2026-01-01T00:00:00+00:00", "earlier-admin"))
            if assignment:
                connection.execute("INSERT INTO repository_profile_assignments(repository_id,version,profile,was_profile,based_on,policies_version,via_group,assigned_at,assigned_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   (repository_id, 1, "open_example", None, 0, 0, None, "2026-01-01T00:00:00+00:00", "earlier-admin", "an earlier assignment"))

    def test_an_id_with_an_old_cloud_grant_is_refused_with_no_registry_change(self) -> None:
        self.seed_old_ledger("example/alpha", cloud=True)
        self.assertEqual([], self.db.query("SELECT 1 FROM repositories WHERE repository_id='example/alpha'"))
        for params in (self.params(), self.params(plan_digest="0" * 64)):
            self.refused(params, "REUSED_ID")
        result = self.send(self.params())
        for words in ("was used before", "cloud-access", "would silently apply again", "choose a new id"):
            self.assertIn(words, result["refused"])
        self.assertNotIn("example/alpha", self.service.admin.cloud.granted_ids())
        self.assertEqual([], self.db.query("SELECT 1 FROM repositories WHERE repository_id='example/alpha'"))
        self.assertEqual([], self.records())

    def test_an_id_with_an_old_profile_assignment_is_refused_and_a_weaker_profile_never_reapplies(self) -> None:
        beta = make_checkout(self.checkouts, "beta")
        self.seed_old_ledger("example/beta", assignment=True)
        self.refused(self.params(beta), "REUSED_ID", target="example/beta")
        self.assertIn("policy profile assignment", self.send(self.params(beta), "example/beta")["refused"])
        self.assertNotIn("example/beta", self.ids())

    def test_both_old_records_together_and_a_new_id_still_works(self) -> None:
        self.seed_old_ledger("example/alpha", cloud=True, assignment=True)
        self.assertIn("and", self.send(self.params())["refused"].split("controller holds", 1)[1].split("for it", 1)[0])
        self.assertEqual("SUCCEEDED", self.send(self.params(), "example/alpha-two")["outcome"])
        self.assertIn("example/alpha-two", self.ids())

    def test_an_unreadable_history_refuses(self) -> None:
        import sqlite3
        import types

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("disk I/O error")
        with patch("forgecommand.repo_register.sqlite3", types.SimpleNamespace(connect=broken, Error=sqlite3.Error, OperationalError=sqlite3.OperationalError)):
            self.refused(self.params(), "REUSED_ID")
        self.assertNotIn("example/alpha", self.ids())

    def test_a_remote_with_a_password_or_sign_in_part_is_refused_and_the_secret_is_never_shown(self) -> None:
        remotes = ("https://user:{s}@gitlab.example.test/example/x.git", "https://{s}@gitlab.example.test/example/x.git", "ssh://git:{s}@gitlab.example.test/example/x.git",
                   "https://user:pa/{s}@gitlab.example.test/example/x.git", "https://user:@gitlab.example.test/example/x.git")
        for number, remote in enumerate(remotes):
            checkout = make_checkout(self.checkouts, f"cred{number}", remote.format(s=self.SECRET))
            for extra in ({}, {"provider": "gitlab"}):
                with self.subTest(remote, **extra):
                    result = self.send(self.params(checkout, **extra), f"example/cred{number}")
                    self.assertIn("REMOTE_SCHEME", result["refused"])
                    self.assertNotIn(self.SECRET, result["refused"])
                    with self.assertRaises(Exception) as caught:
                        repo_register.build(self.controller.settings, path=str(checkout), repository_id=f"example/cred{number}", policy_profile=None, credential_profile=None, provider=None, visibility="private")
                    self.assertEqual("REMOTE_SCHEME", getattr(caught.exception, "code", None))
                    self.assertNotIn(self.SECRET, str(caught.exception))
                    self.assertNotIn(self.SECRET, repr(caught.exception))
        self.assertEqual(set(), {name for name in self.ids() if name.startswith("example/cred")})
        everything = self.registry_file.read_bytes() + b"".join(path.read_bytes() for path in (self.root / "runtime").rglob("*") if path.is_file() and path.suffix in (".json", ".before"))
        self.assertNotIn(self.SECRET.encode(), everything)

    def test_a_login_name_without_a_password_on_ssh_is_still_accepted(self) -> None:
        checkout = make_checkout(self.checkouts, "sshok", "ssh://git@gitlab.example.test/example/sshok.git")
        self.assertEqual("SUCCEEDED", self.send(self.params(checkout), "example/sshok")["outcome"])

    def swap_for_symlink(self, checkout: Path) -> Path:
        moved = checkout.with_name(checkout.name + "-moved")
        checkout.rename(moved)
        decoy = make_checkout(self.checkouts, "decoy")
        os.symlink(decoy, checkout)
        return moved

    def test_a_path_swapped_for_a_link_between_plan_and_execute_is_refused(self) -> None:
        params = self.params()
        digest = self.plan_digest(params, "example/alpha")
        self.assertNotEqual("0" * 64, digest)
        before = self.registry_file.read_bytes()
        self.swap_for_symlink(self.alpha)
        settings = self.controller.settings
        with self.assertRaises(Exception) as caught:        # execute re-plans under the registry lock; that re-plan applies the path checks again
            self.controller.add_planned_repository(digest, lambda: repo_register.build_live(settings, self._inputs("example/alpha", params)), actor="t")
        self.assertEqual("PATH_NOT_ALLOWED", getattr(caught.exception, "code", None), str(caught.exception))
        self.assertIn("symbolic link", str(caught.exception))
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertEqual([], self.records())
        self.refused({**params, "plan_digest": digest}, "symbolic link")

    @staticmethod
    def _inputs(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"path": params["path"], "repository_id": target, "visibility": params.get("visibility"), "policy_profile": params.get("policy_profile"),
                "credential_profile": params.get("credential_profile"), "provider": params.get("provider")}

    def test_a_path_swapped_after_the_first_check_is_caught_by_the_check_just_before_discovery(self) -> None:
        real = repo_register.check_live_path
        calls: list[str] = []

        def swapping(settings: Any, path: str) -> Path:
            calls.append(path)
            result = real(settings, path)
            if len(calls) == 1:                      # the first check passed; now the folder is replaced by a link
                self.swap_for_symlink(self.alpha)
            return result
        with patch("forgecommand.repo_register.check_live_path", swapping), patch("forgecommand.gitops.GitCoordinator._git", side_effect=AssertionError("git ran")) as git, \
                patch("forgecommand.gitops.GitCoordinator._run_hardened", side_effect=AssertionError("git ran")) as hardened:
            with self.assertRaises(Exception) as caught:
                repo_register.build_live(self.controller.settings, self._inputs("example/alpha", self.params()))
        self.assertEqual("PATH_NOT_ALLOWED", getattr(caught.exception, "code", None), str(caught.exception))
        self.assertEqual(2, len(calls))
        git.assert_not_called()
        hardened.assert_not_called()
        self.assertNotIn("example/alpha", self.ids())


class Transport(LiveWorld):
    """S4: the human-only decision keeps FR-11: a local identity adds a repository only while the configured transport is acp."""

    def test_acp_adds_and_another_transport_is_refused_with_the_existing_message(self) -> None:
        before = self.registry_file.read_bytes()
        with patch.object(self.service, "_configured_transport", return_value="herdr-tui"):
            result = self.send(self.params())
        self.assertIn("needs a human decision", result["refused"])
        self.assertEqual(before, self.registry_file.read_bytes())
        with patch.object(self.service, "_configured_transport", return_value="acp"):
            self.assertEqual("SUCCEEDED", self.send(self.params())["outcome"])


class FailureAfterWrite(LiveWorld):
    """S6: a fault at any step ends with the file, the memory and the database rows as before, and the record says ``rolled_back``."""

    def state(self) -> tuple[bytes, dict[str, Any], list[str]]:
        return (self.registry_file.read_bytes(), dict(self.controller.registry.repositories), [row[0] for row in self.db.query("SELECT repository_id FROM repositories ORDER BY 1")])

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(path.read_text()) for path in sorted(Path(self.controller.settings.runtime_dir).glob("repo-add/*/record.json"))]

    def assert_never_half(self, fault: Any, states: list[str]) -> None:
        before = self.state()
        result = self.send(self.params())
        self.assertIn("refused", result, result)
        self.assertEqual(before, self.state())
        self.assertEqual([], self.audit("REPOSITORY_REGISTERED"))
        self.assertEqual(states, [record["state"] for record in self.records()])

    def test_a_fault_before_the_rename(self) -> None:
        real = repo_register._write
        registry_file = self.registry_file

        def write(path: Any, data: bytes, mode: int) -> None:
            if Path(path) == registry_file:
                raise OSError("disk full")
            real(path, data, mode)
        with patch.object(repo_register, "_write", write):
            self.assert_never_half(real, ["rolled_back"])

    def test_a_fault_at_the_read_back(self) -> None:
        with patch("forgecommand.controller.RepositoryRegistry", side_effect=ValueError("unreadable")):
            self.assert_never_half(None, ["rolled_back"])

    def test_a_fault_when_the_memory_is_swapped(self) -> None:
        with patch("forgecommand.controller.load_object", side_effect=OSError("cannot load")):
            self.assert_never_half(None, ["rolled_back"])

    def test_a_fault_in_the_synchronization(self) -> None:
        controller = self.controller
        real = type(controller)._sync_configuration
        calls = {"n": 0}

        def flaky(this: Any, **kwargs: Any) -> None:
            calls["n"] += 1
            inner = kwargs.get("within")

            def fail(connection: Any) -> None:
                if inner is not None:
                    inner(connection)       # the rows and the audit are written ...
                raise sqlite_error()        # ... and then it fails, inside the same transaction
            real(this, **({"within": fail} if calls["n"] == 1 else kwargs))
        with patch.object(type(controller), "_sync_configuration", flaky):
            self.assert_never_half(None, ["rolled_back"])

    def test_a_fault_in_the_audit(self) -> None:
        real = type(self.db).audit

        def audit(this: Any, connection: Any, **kwargs: Any) -> Any:
            if kwargs.get("event_type") == "REPOSITORY_REGISTERED":
                raise RuntimeError("audit failed")
            return real(this, connection, **kwargs)
        with patch.object(type(self.db), "audit", audit):
            before = self.state()
            result = self.send(self.params())
        self.assertIn("refused", result)
        self.assertEqual(before, self.state())
        self.assertEqual(["rolled_back"], [record["state"] for record in self.records()])

    def seed_history(self) -> dict[str, Any]:
        """A repositories row for the id that the registry file no longer holds, with values unlike the new entry's."""
        self.assertEqual([], self.db.query("SELECT 1 FROM repositories WHERE repository_id='example/alpha'"))
        with self.db.transaction() as connection:
            template = connection.execute("SELECT * FROM repositories LIMIT 1")
            columns = [column[0] for column in template.description]
            row = dict(zip(columns, template.fetchone(), strict=True))
            row.update(repository_id="example/alpha", remote_url="git@old.example.test:old/alpha.git", default_branch="old-branch", local_checkout="/old/alpha")
            connection.execute(f"INSERT INTO repositories({','.join(columns)}) VALUES({','.join('?' * len(columns))})", tuple(row[name] for name in columns))  # noqa: S608
        return dict(self.db.query("SELECT * FROM repositories WHERE repository_id='example/alpha'")[0])

    def audit_fault(self) -> Any:
        real = type(self.db).audit

        def audit(this: Any, connection: Any, **kwargs: Any) -> Any:
            if kwargs.get("event_type") == "REPOSITORY_REGISTERED":
                raise RuntimeError("audit failed")
            return real(this, connection, **kwargs)
        return patch.object(type(self.db), "audit", audit)

    def test_a_row_from_an_earlier_registration_survives_a_failed_add(self) -> None:
        old = self.seed_history()
        self.assertNotIn("example/alpha", self.ids())
        with self.audit_fault():
            result = self.send(self.params())
        self.assertIn("refused", result)
        self.assertNotIn("example/alpha", self.ids())
        self.assertEqual(old, dict(self.db.query("SELECT * FROM repositories WHERE repository_id='example/alpha'")[0]))

    def test_a_row_from_an_earlier_registration_survives_a_failed_register_repository(self) -> None:
        old = self.seed_history()
        entry = json.loads(self.registry_file.read_text())["repositories"]
        entry = {**next(iter(entry.values())), "local_checkout": str(self.alpha)}
        with self.audit_fault(), self.assertRaises(Exception) as caught:
            self.controller.register_repository("example/alpha", entry, actor="t", reason="r")
        self.assertIn("nothing was registered", str(caught.exception))
        self.assertNotIn("example/alpha", self.ids())
        self.assertEqual(old, dict(self.db.query("SELECT * FROM repositories WHERE repository_id='example/alpha'")[0]))

    def test_a_published_record_says_so(self) -> None:
        self.assertEqual("SUCCEEDED", self.send(self.params())["outcome"])
        self.assertEqual(["published"], [record["state"] for record in self.records()])


class Restart(LiveWorld):
    """S4: a stop after the registry file was written leaves a record in ``planned`` or ``written``; the next start settles it.

    The stop is simulated by leaving the disk and the database exactly as a stop at that point would (the writes are the product's own), then starting a second controller.
    """

    def stopped_after_write(self, *, synchronized: bool = False, corrupt: bool = False, written: bool = True) -> Path:
        plan = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id="example/alpha", policy_profile=None, credential_profile=None, provider=None, visibility="private")
        if corrupt:      # (the record binds the bytes this write was going to put there)
            plan = {**plan, "_after": b"{ not json", "after": {"sha256": hashlib.sha256(b"{ not json").hexdigest()}}
        directory, _backup, _current, _status = repo_register.write_records(self.controller.settings, plan, actor="test")
        if written:
            repo_register._write(self.registry_file, plan["_after"], 0o600)
            repo_register.mark_record(directory, "written")
            if synchronized:
                registry = repo_register.RepositoryRegistry(self.registry_file)
                self.controller.registry = registry
                self.controller._sync_configuration()
        return directory

    def restart(self) -> Controller:
        controller = Controller.from_root(self.root)
        controller.herdr.health = lambda: {"healthy": False, "reason": "test offline"}
        return controller

    def state_of(self, directory: Path) -> str:
        return str(json.loads((directory / "record.json").read_text())["state"])

    def rows(self) -> list[str]:
        return [row[0] for row in self.db.query("SELECT repository_id FROM repositories WHERE repository_id='example/alpha'")]

    def assert_consistent(self, controller: Controller) -> None:
        self.assertIn("example/alpha", self.ids())
        self.assertIn("example/alpha", controller.registry.repositories)
        self.assertEqual(["example/alpha"], self.rows())
        self.assertEqual(["example/alpha"], [row["repository_id"] for row in self.audit("REPOSITORY_REGISTERED")])

    def test_a_stop_after_the_file_was_written_and_before_the_sync_is_completed(self) -> None:
        directory = self.stopped_after_write()
        self.assertEqual([], self.rows())
        self.assertEqual("written", self.state_of(directory))
        with self.assertLogs("forgecommand.repo_register", level="WARNING") as logged:
            controller = self.restart()
        self.assertIn("written to the registry before the controller stopped", "\n".join(logged.output))
        self.assert_consistent(controller)
        self.assertEqual("published", self.state_of(directory))
        self.assertTrue((directory / "repositories.json.before").exists())

    def test_a_stop_after_the_sync_and_before_the_audit_is_completed_once(self) -> None:
        directory = self.stopped_after_write(synchronized=True)
        self.assertEqual(["example/alpha"], self.rows())
        self.assertEqual([], self.audit("REPOSITORY_REGISTERED"))
        controller = self.restart()
        self.assert_consistent(controller)
        self.assertEqual("published", self.state_of(directory))
        self.restart()      # a second start adds nothing more
        self.assertEqual(1, len(self.audit("REPOSITORY_REGISTERED")))

    def test_a_written_file_that_does_not_read_back_is_replaced_by_the_backup(self) -> None:
        before = self.registry_file.read_bytes()
        directory = self.stopped_after_write(corrupt=True)
        with self.assertLogs("forgecommand.repo_register", level="WARNING") as logged:
            controller = self.restart()
        self.assertIn("did not read back", "\n".join(logged.output))
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertNotIn("example/alpha", controller.registry.repositories)
        self.assertEqual([], self.rows())
        self.assertEqual([], self.audit("REPOSITORY_REGISTERED"))
        self.assertEqual("rolled_back", self.state_of(directory))
        self.assertEqual(before, (directory / "repositories.json.before").read_bytes())

    def test_a_record_whose_file_was_never_written_is_rolled_back_and_the_file_left_alone(self) -> None:
        before = self.registry_file.read_bytes()
        directory = self.stopped_after_write(written=False)
        self.assertEqual("planned", self.state_of(directory))
        controller = self.restart()
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertNotIn("example/alpha", controller.registry.repositories)
        self.assertEqual("rolled_back", self.state_of(directory))
        self.assertTrue((directory / "repositories.json.before").exists())

    def test_a_file_that_is_neither_version_is_left_alone(self) -> None:
        directory = self.stopped_after_write(written=False)
        changed = self.registry_file.read_bytes() + b"\n"
        self.registry_file.write_bytes(changed)
        with self.assertLogs("forgecommand.repo_register", level="WARNING") as logged:
            self.restart()
        self.assertIn("neither the one before nor the one after", "\n".join(logged.output))
        self.assertEqual(changed, self.registry_file.read_bytes())
        self.assertEqual("planned", self.state_of(directory))

    def test_a_record_that_cannot_be_read_stays_and_the_start_goes_on(self) -> None:
        directory = self.stopped_after_write(written=False)
        (directory / "record.json").write_text("{ broken")
        with self.assertLogs("forgecommand.repo_register", level="WARNING") as logged:
            controller = self.restart()
        self.assertIn("could not be read", "\n".join(logged.output))
        self.assertEqual("{ broken", (directory / "record.json").read_text())
        self.assertNotIn("example/alpha", controller.registry.repositories)
        self.assertTrue((directory / "repositories.json.before").exists())


class UsedWithoutRestart(LiveWorld):
    """S8: work can be submitted to a repository added while the controller runs, with no restart."""

    def test_a_task_is_accepted_for_a_repository_added_live(self) -> None:
        self.assertNotIn("example/alpha", self.controller.registry.repositories)
        with self.assertRaises(Exception):
            self.controller.add_task(task_id="L0", repository_id="example/alpha", objective="before the add", risk_class="LOW")
        self.assertEqual("SUCCEEDED", self.send(self.params())["outcome"])
        self.controller.add_task(task_id="L1", repository_id="example/alpha", objective="after the add", risk_class="LOW")
        rows = self.db.query("SELECT repository_id FROM tasks WHERE task_id='L1'")
        self.assertEqual(["example/alpha"], [row[0] for row in rows])


def sqlite_error() -> Exception:
    import sqlite3
    return sqlite3.OperationalError("synchronization failed")


class BuildRefusals(LiveWorld):
    """S8: every refusal ``build`` can raise is reachable through the intent and leaves the registry as it was."""

    def test_each_build_refusal(self) -> None:
        cases = [
            ("PROVIDER", self.params(provider="not-a-provider"), "example/alpha"),
            ("CREDENTIAL_PROFILE", self.params(credential_profile="bad name!"), "example/alpha"),
            ("REPOSITORY_ID", self.params(), "example/al..pha"),
            ("VISIBILITY", {"path": str(self.alpha)}, "example/alpha"),
            ("POLICY_PROFILE", self.params(policy_profile="nope"), "example/alpha"),
            ("DUPLICATE_ID", self.params(), "example/forgecommand"),
        ]
        for code, params, target in cases:
            with self.subTest(code):
                if code == "REPOSITORY_ID":      # the shape check refuses before anything is read
                    self.assertIn("refused", self.send(params, target=target))
                    continue
                self.refused(params, code, target=target)

    def test_a_checkout_without_a_remote(self) -> None:
        bare = self.checkouts / "noremote"
        bare.mkdir()
        os.system(f"git -C {bare} init -q")
        # PX1h-3b-iv: a checkout with no remote is a local-only entry; this one has no commit yet, so it is refused in words (the accepted local-only path: test_repo_add_local_only)
        self.refused(self.params(bare), "has no commits yet", target="example/noremote")

    def test_an_unknown_registry_form_or_unreadable_registry(self) -> None:
        original = self.registry_file.read_bytes()
        body = json.loads(original)
        body["extra"] = 1
        self.registry_file.write_text(json.dumps(body))
        self.refused(self.params(), "REGISTRY_UNKNOWN_FORM")
        body = json.loads(original)
        body["repositories"][next(iter(body["repositories"]))]["surprise"] = 1
        self.registry_file.write_text(json.dumps(body))
        self.refused(self.params(), "REGISTRY_UNKNOWN_FIELDS")
        self.registry_file.write_text("{not json")
        self.refused(self.params(), "REGISTRY_UNREADABLE")


if __name__ == "__main__":
    unittest.main()


class ThroughTheControlSocket(LiveWorld):
    """FC-REPO-ADD-LIVE b2: ``repo add --confirm`` while the controller runs (its lock held as ``serve``) registers through the control socket."""

    def setUp(self) -> None:
        super().setUp()
        import contextlib
        import io
        import subprocess
        import sys
        import tempfile
        from forgecommand import cli
        from forgecommand.service import BackgroundServer, build_control_socket_server, write_control_socket_record
        self._cli, self._io, self._contextlib = cli, io, contextlib
        self.socket_dir = Path(tempfile.mkdtemp(prefix="fc-sock-"))
        self.addCleanup(shutil.rmtree, self.socket_dir, True)
        os.chmod(self.socket_dir, 0o700)
        server = build_control_socket_server(self.socket_dir / "c.sock", database_path=str(self.db.path), safe_settings={}, intents=self.service, state_dir=self.state_dir)
        self.addCleanup(BackgroundServer(server, "test-control-socket").start().stop)
        self.write_record = lambda: write_control_socket_record(self.state_dir, str(self.socket_dir / "c.sock"))
        code = ("import sys\nfrom forgecommand.controller_lock import acquire_controller_lock\n"
                "lock = acquire_controller_lock(sys.argv[1], purpose=sys.argv[2])\nprint('HELD', flush=True)\nsys.stdin.read()\n")
        self.holders: list[Any] = []

        def hold(purpose: str) -> None:
            child = subprocess.Popen([sys.executable, "-c", code, str(self.state_dir), purpose], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     env={**os.environ, "PYTHONPATH": str(Path(repo_register.__file__).parents[1])})
            self.assertEqual("HELD", child.stdout.readline().strip())
            self.holders.append(child)
            self.addCleanup(child.wait, 30)
            self.addCleanup(child.stdin.close)
            self.addCleanup(child.stdout.close)
        self.hold = hold

    def cli_run(self, *words: str) -> tuple[int, dict[str, Any]]:
        out, err = self._io.StringIO(), self._io.StringIO()
        with self._contextlib.redirect_stdout(out), self._contextlib.redirect_stderr(err):
            status = self._cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue() or err.getvalue()
        return status, (json.loads(text) if text.strip().startswith("{") else {"raw": text})

    def test_a_socket_bound_at_the_runtime_directory_fallback_is_found_from_a_long_root_state_directory(self) -> None:
        from forgecommand.service import BackgroundServer, build_control_socket_server, read_control_socket_record, write_control_socket_record
        from forgecommand.workstation_setup import control_socket_argument
        long_state = self.socket_dir / ("a" * 90) / ".runtime" / "state"
        long_state.mkdir(parents=True)
        runtime = self.socket_dir / "run"
        runtime.mkdir(mode=0o700)
        runtime.chmod(0o700)
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}):
            argument = control_socket_argument(long_state.parent.parent)
        self.assertTrue(argument.startswith("%t/"))
        socket_path = runtime / argument[3:]
        server = build_control_socket_server(socket_path, database_path=str(self.db.path), safe_settings={}, intents=self.service, state_dir=long_state)
        self.addCleanup(BackgroundServer(server, "test-control-socket-fallback").start().stop)
        write_control_socket_record(long_state, str(socket_path))
        self.assertEqual(str(socket_path), read_control_socket_record(long_state))

    def test_the_plan_names_the_control_socket_when_there_is_one_and_the_restart_text_when_there_is_not(self) -> None:
        status, body = self.cli_run("repo", "add", str(self.alpha), "--plan", "--visibility", "private")
        self.assertEqual(4, status, body)
        self.assertIn("reads the registry once when it starts", json.dumps(body["next"]))
        self.write_record()
        body = self.plan()
        second = body["next"][1]
        self.assertIn("running controller will register it through its control socket", second)
        self.assertIn("no stop or start", second)
        self.assertNotIn("stop it first", second)

    def plan(self, path: Path | None = None) -> dict[str, Any]:
        status, body = self.cli_run("repo", "add", str(path or self.alpha), "--plan", "--visibility", "private")
        self.assertEqual(4, status, body)
        return body

    def confirm(self, digest: str, path: Path | None = None) -> tuple[int, dict[str, Any]]:
        return self.cli_run("repo", "add", str(path or self.alpha), "--confirm", digest, "--visibility", "private")

    def test_confirm_registers_through_the_socket_and_the_controller_lists_it(self) -> None:
        digest = self.plan()["digest"]
        self.hold("serve")
        self.write_record()
        status, body = self.confirm(digest)
        self.assertEqual(0, status, body)
        self.assertEqual("ADDED", body["status"])
        self.assertIn("The running controller uses it from the next dispatch cycle.", body["next"])
        self.assertNotIn("stop", json.dumps(body["next"]).lower())
        self.assertIn("example/alpha", self.ids())
        self.assertIn("example/alpha", self.controller.registry.repositories)
        self.assertEqual(digest, json.loads(Path(body["record"]).read_text())["plan_digest"])
        listed = self.cli_run("repo", "list")
        self.assertIn("example/alpha", json.dumps(listed[1]))

    def test_a_stale_digest_over_the_socket_is_plan_stale_and_the_registry_is_untouched(self) -> None:
        digest = self.plan()["digest"]
        self.assertNotIn("refused", self.send(self.params(make_checkout(self.checkouts, "beta")), "example/beta"))   # the registry moves after the plan
        self.hold("serve")
        self.write_record()
        before = self.registry_file.read_bytes()
        status, body = self.confirm(digest)
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", json.dumps(body))
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertNotIn("example/alpha", self.ids())

    def test_the_controller_refuses_a_digest_it_did_not_plan(self) -> None:
        from forgecommand import repo_register as rr
        plan = rr.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        before = self.registry_file.read_bytes()
        with self.assertRaises(Exception) as caught:
            rr.add_through_controller(str(self.socket_dir / "c.sock"), plan, "0" * 64)
        self.assertEqual("PLAN_STALE", getattr(caught.exception, "code", None), str(caught.exception))
        self.assertEqual(before, self.registry_file.read_bytes())

    def test_a_transport_that_is_not_acp_is_refused_with_the_stopped_controller_route(self) -> None:
        digest = self.plan()["digest"]
        self.hold("serve")
        self.write_record()
        before = self.registry_file.read_bytes()
        with patch.object(self.service, "_configured_transport", return_value="herdr-tui"):
            status, body = self.confirm(digest)
        text = json.dumps(body)
        self.assertEqual(1, status, body)
        self.assertIn("needs a human decision", text)
        self.assertIn("stop the controller, run this command again with --confirm, then start the controller", text)
        self.assertEqual(before, self.registry_file.read_bytes())

    def test_a_serving_controller_without_a_socket_keeps_the_refusal_and_says_how_to_get_one(self) -> None:
        digest = self.plan()["digest"]
        self.hold("serve")
        status, body = self.confirm(digest)
        text = json.dumps(body)
        self.assertEqual(1, status)
        self.assertIn("NO_CONTROL_SOCKET", text)
        self.assertIn("(serve)", text)
        self.assertIn("or start the controller with --control-socket and run this again", text)
        self.assertNotIn("example/alpha", self.ids())

    def test_a_lock_held_by_anything_else_is_unchanged(self) -> None:
        digest = self.plan()["digest"]
        self.hold("restore")
        self.write_record()
        status, body = self.confirm(digest)
        self.assertEqual(1, status)
        self.assertIn("CONTROLLER_RUNNING", json.dumps(body))
        self.assertNotIn("NO_CONTROL_SOCKET", json.dumps(body))
        self.assertNotIn("example/alpha", self.ids())

    # ---- b4 S1 on the stopped-controller route (the same database the running controller uses)
    def test_the_stopped_route_refuses_a_reused_id_too(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES(?,?,?,?)", ("example/alpha", "GRANTED", "2026-01-01T00:00:00+00:00", "earlier-admin"))
            connection.execute("INSERT INTO repository_profile_assignments(repository_id,version,profile,was_profile,based_on,policies_version,via_group,assigned_at,assigned_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               ("example/alpha", 1, "open_example", None, 0, 0, None, "2026-01-01T00:00:00+00:00", "earlier-admin", "an earlier assignment"))
        before = self.registry_file.read_bytes()
        for words in (("--plan",), ("--confirm", "0" * 64)):
            status, body = self.cli_run("repo", "add", str(self.alpha), "--visibility", "private", *words)
            text = json.dumps(body)
            self.assertEqual(1, status, body)
            self.assertIn("REUSED_ID", text)
            self.assertIn("choose a new id", text)
        self.assertEqual(before, self.registry_file.read_bytes())
        self.assertEqual([], list((Path(self.controller.settings.runtime_dir) / "repo-add").glob("*/record.json")) if (Path(self.controller.settings.runtime_dir) / "repo-add").exists() else [])

    # ---- b4 S7: the key comes from the plan, and an answer that is not a definite refusal never says "not changed"
    def drop_reply_after_send(self) -> Any:
        real = repo_register._socket_call

        def call(path: str, method: str, url: str, payload: Any = None) -> Any:
            answer = real(path, method, url, payload)
            if method == "POST":                      # the controller carried the request out; the reply is lost
                raise repo_register._no("CONTROLLER_UNREACHABLE", "The running controller's control socket did not answer.", "Nothing was changed, so the repository is not registered.", "check it.")
            return answer
        return patch("forgecommand.repo_register._socket_call", call)

    def test_the_key_is_derived_from_the_plan(self) -> None:
        first = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        again = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        other = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id="example/other", policy_profile=None, credential_profile=None, provider=None, visibility="private")
        self.assertEqual(repo_register.idempotency_key(first), repo_register.idempotency_key(again))
        self.assertNotEqual(repo_register.idempotency_key(first), repo_register.idempotency_key(other))
        self.assertRegex(repo_register.idempotency_key(first), r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

    def test_a_lost_reply_after_the_controller_executed_says_the_outcome_is_unknown(self) -> None:
        digest = self.plan()["digest"]
        self.hold("serve")
        self.write_record()
        with self.drop_reply_after_send():
            status, body = self.confirm(digest)
        text = json.dumps(body)
        self.assertEqual(1, status, body)
        self.assertIn("outcome unknown: run `forgecommand repo list`", text)
        self.assertNotIn("The registry was not changed", text)
        self.assertNotIn("Nothing was changed", text)
        self.assertIn("example/alpha", self.ids())             # it really was carried out, so "not changed" would have been false

    def test_replies_that_are_not_a_definite_refusal_say_the_outcome_is_unknown(self) -> None:
        plan = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        real = repo_register._socket_call
        for name, answer in (("an answer that is not understood", (200, {"unexpected": True})), ("a server error", (500, {"error": {"code": "internal", "message": "boom"}})),
                             ("a half-finished outcome", (200, {"outcome": "PENDING"}))):
            def call(path: str, method: str, url: str, payload: Any = None, _answer: Any = answer) -> Any:
                return _answer if method == "POST" else real(path, method, url, payload)      # (the request is not carried out here: only the reply is judged)
            with self.subTest(name), patch("forgecommand.repo_register._socket_call", call), self.assertRaises(Exception) as caught:
                repo_register.add_through_controller(str(self.socket_dir / "c.sock"), plan, plan["digest"])
            self.assertEqual("OUTCOME_UNKNOWN", getattr(caught.exception, "code", None), str(caught.exception))
            self.assertIn("outcome unknown: run `forgecommand repo list`", str(caught.exception))
            self.assertNotIn("The registry was not changed", str(caught.exception))

    def test_a_definite_refusal_still_says_the_registry_was_not_changed(self) -> None:
        plan = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        before = self.registry_file.read_bytes()
        with self.assertRaises(Exception) as caught:
            repo_register.add_through_controller(str(self.socket_dir / "c.sock"), plan, "0" * 64)
        self.assertEqual("PLAN_STALE", getattr(caught.exception, "code", None))
        self.assertIn("The registry was not changed.", str(caught.exception))
        self.assertNotIn("outcome unknown", str(caught.exception))
        self.assertEqual(before, self.registry_file.read_bytes())

    def test_a_retry_with_the_same_plan_is_idempotent(self) -> None:
        plan = repo_register.build(self.controller.settings, path=str(self.alpha), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        socket_path = str(self.socket_dir / "c.sock")
        first = repo_register.add_through_controller(socket_path, plan, plan["digest"])
        registry = self.registry_file.read_bytes()
        audits = len(self.audit("REPOSITORY_REGISTERED"))
        records = len(list((Path(self.controller.settings.runtime_dir) / "repo-add").glob("*/record.json")))
        again = repo_register.add_through_controller(socket_path, plan, plan["digest"])
        self.assertEqual(first, again)
        self.assertEqual(registry, self.registry_file.read_bytes())
        self.assertEqual(audits, len(self.audit("REPOSITORY_REGISTERED")))
        self.assertEqual(records, len(list((Path(self.controller.settings.runtime_dir) / "repo-add").glob("*/record.json"))))
        self.assertEqual(1, len([row for row in self.intent_rows() if row["intent_type"] == "admin.repos.add"]))
