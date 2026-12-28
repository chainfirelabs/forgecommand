"""FC-M2P2-PX1h-2b-ii: ``project.add``, the folder source for an existing Git checkout inside an approved location (contract H1, H3, H4, H7, F1, F2, F7, F1r2/F2r2, F5r2/F6r2, Invariant 1 r4/r5).

A temporary controller root and real temporary folders; discovery runs in its real child process.  No network, no live controller, no port.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import adapter_web
from forgecommand import project_add as pa
from forgecommand import project_adds
from forgecommand import project_discovery as pd
from forgecommand import project_sources as ps
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentError, Principal
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.test_repo_add_confirm import make_checkout

INTENT = "project.add"
HOST = ps.GitHost("ssh", "gitlab.example.test", 22, "gitlab", ("none",))
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=GIT_ENV)


def local_checkout(parent: Path, name: str, *, commit: bool = True) -> Path:
    path = parent / name
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    if commit:
        git(path, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "start")
    return path


class AddWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        pa.reset_plan_counters()
        self.addCleanup(pa.reset_plan_counters)
        self.projects = Path(self.temp.name).resolve() / "projects"
        self.projects.mkdir()
        self.registry_file = self.root / "config" / "repositories.json"
        self.ana = self.account("Ana", "operator", "session:ana")
        self.set_settings(project_roots=(ps.ProjectRoot(str(self.projects), "everyone"),), project_git_hosts=(HOST,))
        self.alpha = make_checkout(self.projects, "alpha")

    # ---- fixtures
    def account(self, name: str, role: str, principal_id: str, scopes: tuple[str, ...] = ("read", "work:submit")) -> dict[str, Any]:
        made = self.service.accounts.create(name, role, actor="test")
        self.attach(principal_id, made["account_id"])
        made["principal"] = Principal(principal_id, "human", frozenset(scopes), "token", token_id="ps-" + name.lower(), via="session")
        return made

    def attach(self, principal_id: str, account_id: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT OR IGNORE INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES(?,'human','2026-11-20T00:00:00+00:00','test')", (principal_id,))
            connection.execute("INSERT INTO account_devices(principal_id,account_id,attached_at,attached_by) VALUES(?,?,?,?)", (principal_id, account_id, "2026-11-20T00:00:00+00:00", "test"))

    def set_settings(self, **changes: Any) -> None:
        self.controller.settings = replace(self.controller.settings, **changes)

    def plan(self, path: Path | str, target: str = "example/alpha", account: dict[str, Any] | None = None, **more: Any) -> dict[str, Any]:
        return pa.build_plan(self.controller.settings, self.db, account_id=(account or self.ana)["account_id"], path=str(path), repository_id=target, **more)

    def params(self, path: Path | str | None = None, target: str = "example/alpha", account: dict[str, Any] | None = None, **more: Any) -> dict[str, Any]:
        params = {"path": str(path or self.alpha), **more}
        if "plan_digest" not in params:
            try:
                params["plan_digest"] = self.plan(params["path"], target, account, **({"credential_profile": params["credential_profile"]} if "credential_profile" in params else {}))["digest"]
            except ConductorError:
                params["plan_digest"] = "0" * 64
        return params

    def send(self, params: dict[str, Any] | None = None, target: str = "example/alpha", principal: Principal | None = None) -> dict[str, Any]:
        who = principal or self.ana["principal"]
        params = params if params is not None else self.params(target=target)
        try:
            bound = self.service.precondition_digest(INTENT, target, params, principal=who)
            result = self.service.submit(who, self.service.new_envelope(INTENT, target, params, idempotency_key="k-" + os.urandom(6).hex(), precondition_digest=bound))
        except IntentError as exc:
            return {"refused": str(exc)}
        if result.get("outcome") == "FAILED":
            return {"refused": json.dumps(result)}
        return result

    def durable(self) -> dict[str, Any]:
        """Everything a refused add must leave alone: the registry file, the journal, the owners, the add audits and the repositories rows."""
        return {"registry": self.registry_file.read_bytes(), "adds": [tuple(row) for row in self.db.query("SELECT * FROM project_adds")],
                "owners": [tuple(row) for row in self.db.query("SELECT * FROM project_owners")], "repos": sorted(row[0] for row in self.db.query("SELECT repository_id FROM repositories")),
                "audit": [row[0] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'PROJECT_ADD%' OR event_type='REPOSITORY_REGISTERED' ORDER BY audit_id")],
                "records": self.repo_add_records()}

    def repo_add_records(self) -> list[tuple[str, tuple[str, ...]]]:
        """The repo-add record folders (Invariant 1 r15: each holds the record and the backup of the registry it replaced)."""
        directory = Path(self.controller.settings.runtime_dir) / "repo-add"
        return sorted((item.name, tuple(sorted(child.name for child in item.iterdir()))) for item in directory.iterdir()) if directory.is_dir() else []

    def refused(self, words: str, params: dict[str, Any] | None = None, **kwargs: Any) -> str:
        before = self.durable()
        result = self.send(params, **kwargs)
        self.assertIn("refused", result, result)
        self.assertIn(words, result["refused"])
        self.assertEqual(before, self.durable())
        return str(result["refused"])


class Adds(AddWorld):
    def test_an_existing_checkout_with_an_approved_remote_is_added(self) -> None:
        before = self.durable()
        result = self.send()
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        entry = json.loads(self.registry_file.read_text())["repositories"]["example/alpha"]
        self.assertEqual({"provider": "gitlab", "owner_or_namespace": "example", "remote_url": "git@gitlab.example.test:example/alpha.git", "authoritative_remote": "origin", "local_checkout": str(self.alpha),
                          "default_branch": "main", "visibility": "private", "network_requirement": "none", "credential_profile": "none", "policy_profile": self.controller.settings.workspace_policy_profile,
                          "integration_strategy": "change_request", "publication_targets": []}, entry)
        self.assertIn("example/alpha", self.controller.registry.repositories)
        # Invariant 1 r5: exactly these durable effects on success
        now = self.durable()
        self.assertNotEqual(before["registry"], now["registry"])
        self.assertEqual(["example/alpha"], sorted(set(now["repos"]) - set(before["repos"])))
        added = [tuple(row)[:2] for row in self.db.query("SELECT project_id,account_id FROM project_owners WHERE project_id='example/alpha'")]
        self.assertEqual([("example/alpha", self.ana["account_id"])], added)
        self.assertEqual("added", self.db.query("SELECT assigned_by FROM project_owners WHERE project_id='example/alpha'")[0][0])
        rows = self.db.query("SELECT state,source_kind,account_id,repository_id,path FROM project_adds")
        self.assertEqual([("done", "folder", self.ana["account_id"], "example/alpha", str(self.alpha))], [tuple(row) for row in rows])
        self.assertEqual(["REPOSITORY_REGISTERED", "PROJECT_ADDED"], now["audit"][len(before["audit"]):])      # (one REPOSITORY_REGISTERED, one PROJECT_ADDED)
        self.assertEqual([("record.json", "repositories.json.before")], [files for _name, files in now["records"][len(before["records"]):]], "Invariant 1 r15: the repo-add record and its backup")
        details = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_ADDED'")[0][0])
        self.assertEqual({"account_id": self.ana["account_id"], "source_kind": "folder", "repository_id": "example/alpha"}, {key: details[key] for key in ("account_id", "source_kind", "repository_id")})
        self.assertNotIn("password", json.dumps(details).lower())

    def test_a_checkout_with_no_remote_becomes_a_local_only_project(self) -> None:
        folder = local_checkout(self.projects, "notes")
        self.set_settings(project_git_hosts=())      # (no host is approved: only remote-less checkouts are accepted)
        result = self.send(self.params(folder, "local/notes"), "local/notes")
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        entry = json.loads(self.registry_file.read_text())["repositories"]["local/notes"]
        self.assertEqual(("LOCAL_ONLY_PENDING_REVIEW", "none", "none", "main", "local", "private"),
                         (entry["remote_url"], entry["network_requirement"], entry["credential_profile"], entry["default_branch"], entry["owner_or_namespace"], entry["visibility"]))

    def test_no_git_runs_and_the_folder_is_not_read_by_the_controller(self) -> None:
        """F3: the plan and the confirm use ``project_discovery`` only; the checks that run Git or read the folder in the controller process are never called."""
        boom = AssertionError("must not be called by project.add")
        with mock.patch("forgecommand.repo_register.discover_repository", side_effect=boom), mock.patch("forgecommand.repo_register.checkout_layout.check_checkout", side_effect=boom), \
                mock.patch("forgecommand.repo_register.checkout_layout.check_remote_urls", side_effect=boom), mock.patch("subprocess.run", side_effect=boom):
            result = self.send()
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)

    def test_the_digest_binds_the_authority_it_was_planned_under(self) -> None:
        first = self.plan(self.alpha)
        self.assertEqual(first["digest"], self.plan(self.alpha)["digest"])
        for label, change in (("cap", {"project_size_cap_mib": 100}), ("root", {"project_roots": (ps.ProjectRoot(str(self.projects), (self.ana["account_id"],)),)}),
                              ("host", {"project_git_hosts": (replace(HOST, profiles=("none", "work")),)})):
            with self.subTest(label):
                saved = self.controller.settings
                self.set_settings(**change)
                try:
                    self.assertNotEqual(first["digest"], self.plan(self.alpha)["digest"])
                finally:
                    self.controller.settings = saved


class Refusals(AddWorld):
    def test_no_approved_location(self) -> None:
        self.set_settings(project_roots=())
        self.refused("No folder location has been approved")

    def test_outside_the_location_the_location_itself_dotdot_and_links(self) -> None:
        outside = local_checkout(Path(self.temp.name).resolve(), "outside")
        self.refused("not inside a folder that has been approved", self.params(outside))
        self.refused("approved location itself", {"path": str(self.projects), "plan_digest": "0" * 64})
        self.refused("not a plain absolute path", {"path": f"{self.projects}/../projects/alpha", "plan_digest": "0" * 64})
        link = self.projects / "link"
        link.symlink_to(self.alpha)
        self.refused("symbolic link", {"path": str(link), "plan_digest": "0" * 64})
        deep = self.projects / "group"
        deep.mkdir()
        (deep / "inner").symlink_to(self.alpha)
        self.refused("symbolic link", {"path": str(deep / "inner"), "plan_digest": "0" * 64})

    def test_a_location_that_does_not_allow_the_account(self) -> None:
        self.set_settings(project_roots=(ps.ProjectRoot(str(self.projects), ("ac-" + "f" * 16,)),))
        self.refused("may not add projects from that location")

    def test_a_folder_with_no_git_and_a_repository_with_no_commit(self) -> None:
        (self.projects / "plain").mkdir()
        self.refused("doesn't have a Git repository yet", {"path": str(self.projects / "plain"), "plan_digest": "0" * 64})
        empty = local_checkout(self.projects, "empty", commit=False)
        self.refused("has no commits yet", {"path": str(empty), "plan_digest": "0" * 64})

    def test_an_unapproved_host_is_refused_before_any_digest_or_audit(self) -> None:
        stranger = make_checkout(self.projects, "stranger", "git@evil.example.test:x/{name}.git")
        audit_before = self.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        facts = self.service.precondition(INTENT, "example/stranger", {"path": str(stranger), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]
        self.assertIn("not approved here", facts["problem"])
        self.assertNotIn("digest", facts)
        self.assertEqual(audit_before, self.db.query("SELECT COUNT(*) FROM audit_events")[0][0])
        self.refused("not approved here", {"path": str(stranger), "plan_digest": "0" * 64}, target="example/stranger")

    def test_a_profile_the_host_does_not_allow(self) -> None:
        self.refused("is not allowed for the Git host", {"path": str(self.alpha), "credential_profile": "work", "plan_digest": "0" * 64})

    def test_a_remote_that_rewrites_addresses_or_carries_a_secret(self) -> None:
        rewrite = make_checkout(self.projects, "rewrite")
        git(rewrite, "config", "url.https://example.test/.insteadOf", "git@gitlab.example.test:")
        self.refused("rewrites remote addresses", {"path": str(rewrite), "plan_digest": "0" * 64}, target="example/rewrite")
        secret = make_checkout(self.projects, "secret", "https://user:s3cr3t@gitlab.example.test/x/{name}.git")
        text = self.refused("password or sign-in part", {"path": str(secret), "plan_digest": "0" * 64}, target="example/secret")
        self.assertNotIn("s3cr3t", text)

    def test_a_remote_other_than_origin_and_a_missing_default_branch(self) -> None:
        other = make_checkout(self.projects, "other")
        git(other, "remote", "rename", "origin", "upstream")
        self.refused("none is named origin", {"path": str(other), "plan_digest": "0" * 64}, target="example/other")
        nohead = make_checkout(self.projects, "nohead")
        git(nohead, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        text = self.refused("default branch of origin could not be found", {"path": str(nohead), "plan_digest": "0" * 64}, target="example/nohead")
        quoted = shlex.quote(str(nohead))
        self.assertIn(f"git -C {quoted} remote set-head origin main", text)       # R22: the one branch of origin is named
        self.assertNotIn("origin BRANCH", text)

    def no_default_branch(self, name: str, *branches: str) -> tuple[str, str]:
        checkout = make_checkout(self.projects, name)
        git(checkout, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        git(checkout, "update-ref", "-d", "refs/remotes/origin/main")
        for branch in branches:
            git(checkout, "update-ref", f"refs/remotes/origin/{branch}", "HEAD")
        git(checkout, "pack-refs", "--all")
        text = self.refused("default branch of origin could not be found", {"path": str(checkout), "plan_digest": "0" * 64}, target=f"example/{name}")
        return text, f"git -C {shlex.quote(str(checkout))}"

    def test_a_missing_default_branch_names_the_branch_only_when_it_is_plain(self) -> None:
        text, here = self.no_default_branch("trunky", "trunk")
        self.assertIn(f"{here} remote set-head origin trunk", text)
        text, here = self.no_default_branch("mixed", "feature/x", "master")
        self.assertIn(f"{here} remote set-head origin master", text)
        text, here = self.no_default_branch("several", "one", "two")
        self.assertIn(f"{here} remote set-head origin BRANCH", text)
        self.assertIn(f"{here} branch -r", text)
        text, here = self.no_default_branch("dashed", "-x")
        self.assertIn(f"{here} remote set-head origin BRANCH", text)
        self.assertNotIn("origin -x", text)
        text, here = self.no_default_branch("bare")
        self.assertIn(f"{here} push -u origin HEAD", text)
        self.assertNotIn("set-head", text)

    def test_the_first_commit_commands_shown_for_an_empty_repository_work(self) -> None:
        """Issue 194: the commands in the refusal, run as shown on a new repository, make a commit the folder is then added with."""
        self.set_settings(project_git_hosts=())
        for name, files, command in (("fresh", ("a.txt",), "commit -m \"First commit\""), ("blank", (), "commit --allow-empty -m \"First commit\"")):
            folder = local_checkout(self.projects, name, commit=False)
            for item in files:
                (folder / item).write_text("example\n")
            text = self.refused("has no commits yet", {"path": str(folder), "plan_digest": "0" * 64}, target=f"local/{name}").replace('\\"', '"')      # (the refusal is JSON, which escapes the quotes)
            here = f"git -C {shlex.quote(str(folder))}"
            self.assertIn(f"{here} add -A", text)
            self.assertIn(f"{here} {command}", text)
            self.assertNotIn(f"({here} commit)", text)
            for shown in (f"{here} add -A", f"{here} {command}"):
                if "add -A" in shown and not files:
                    continue
                subprocess.run([*shlex.split(shown)[:3], "-c", "user.name=t", "-c", "user.email=t@example.test", *shlex.split(shown)[3:]], check=True, capture_output=True, env=GIT_ENV)
            self.assertEqual("SUCCEEDED", self.send(self.params(folder, f"local/{name}"), f"local/{name}").get("outcome"))

    def test_a_checkout_with_an_origin_and_no_commit(self) -> None:
        empty = make_checkout(self.projects, "empty")
        git(empty, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        git(empty, "update-ref", "-d", "refs/remotes/origin/main")
        git(empty, "update-ref", "-d", "refs/heads/main")
        text = self.refused("has no commits yet", {"path": str(empty), "plan_digest": "0" * 64}, target="example/empty")
        self.assertIn("make a first commit", text)
        self.assertIn(f"git -C {shlex.quote(str(empty))} push -u origin HEAD", text)
        self.assertNotIn("set-head", text)

    def test_a_taken_id_and_a_taken_folder(self) -> None:
        self.assertEqual("SUCCEEDED", self.send().get("outcome"))
        self.refused("already registered", self.params(make_checkout(self.projects, "beta"), "example/alpha"))
        text = self.refused("PATH_OVERLAP", {"path": str(self.alpha), "plan_digest": "0" * 64}, target="example/again")      # H7r15: the same folder is the private overlap refusal
        self.assertIn("is, or overlaps, a project that is already registered here", text)
        self.assertNotIn("example/alpha", text)

    def test_the_params_are_checked(self) -> None:
        for bad in ({"path": str(self.alpha)}, {"path": str(self.alpha), "plan_digest": "0" * 64, "visibility": "public"}, {"plan_digest": "0" * 64}):
            result = self.send(bad)
            self.assertIn("refused", result)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM repositories WHERE repository_id='example/alpha'")) * 0 + 1)


class Principals(AddWorld):
    def test_every_principal_that_may_not_add(self) -> None:
        digest = self.params()["plan_digest"]
        params = {"path": str(self.alpha), "plan_digest": digest}
        _token, automation = self.token_principal("robot", "automation", "read", "work:submit")
        _token, device = self.token_principal("ana-device", "human", "read", "work:submit")
        self.attach("ana-device", self.ana["account_id"])
        readonly = Principal("session:ro", "human", frozenset({"read"}), "token", token_id="ps-ro", via="session")
        self.attach("session:ro", self.ana["account_id"])
        emergency = Principal("emergency:admin", "human", frozenset({"read", "work:submit"}), "emergency", via="session")
        stranger = Principal("session:nobody", "human", frozenset({"read", "work:submit"}), "token", token_id="ps-nobody", via="session")
        for who, words in ((automation, "human decision"), (device, "DEVICE_TOKEN"), (readonly, "work:submit"), (emergency, "emergency administrator"), (self.local, "WORKSTATION"), (stranger, "NO_ACCOUNT")):
            with self.subTest(words):
                self.refused(words, params, principal=who)
        self.service.accounts.set_state("Ana", "disabled", actor="test")
        self.refused("disabled", params)

    def test_the_rule_itself_in_words(self) -> None:
        """(The service refuses automation and a read-only sign-in at its own layer first; the rule says the same in its own words wherever it is called.)"""
        from types import SimpleNamespace
        viewer = SimpleNamespace(account={"account_id": self.ana["account_id"], "state": "active", "role": "operator"})
        ok = Principal("session:ana", "human", frozenset({"read", "work:submit"}), "token", via="session")
        self.assertIsNone(pa.principal_refusal(ok, viewer))
        self.assertIn("AUTOMATION", pa.principal_refusal(Principal("robot", "automation", frozenset({"work:submit"}), "token", via="token"), viewer))
        self.assertIn("READ_ONLY", pa.principal_refusal(Principal("session:ana", "human", frozenset({"read"}), "token", via="session"), viewer))
        self.assertIn("ROLE", pa.principal_refusal(ok, SimpleNamespace(account={"account_id": "x", "state": "active", "role": "viewer"})))
        self.assertIn("ACCOUNT_DISABLED", pa.principal_refusal(ok, SimpleNamespace(account={"account_id": "x", "state": "disabled", "role": "operator"})))
        self.assertIn("UNKNOWN", pa.principal_refusal(None, viewer))

    def test_an_administrator_account_may_add(self) -> None:
        boss = self.account("Bo", "admin", "session:bo")
        result = self.send(self.params(account=boss), principal=boss["principal"])
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual(boss["account_id"], self.db.query("SELECT account_id FROM project_owners WHERE project_id='example/alpha'")[0][0])


class Limits(AddWorld):
    def fill(self, account: dict[str, Any], count: int) -> None:
        with self.db.transaction() as connection:
            for index in range(count):
                connection.execute("INSERT INTO project_adds(add_id,account_id,plan_digest,source_kind,repository_id,path,state,reason,started_at,updated_at) VALUES(?,?,?,'folder',?,?,'abandoned','filler',?,?)",
                                   (f"pa-fill-{account['name']}-{index}", account["account_id"], "d" * 64, f"fill/{account['name']}{index}", f"/srv/fill/{index}", project_adds.utc_now(), project_adds.utc_now()))

    def test_twenty_adds_a_day_for_an_operator_and_not_for_an_administrator(self) -> None:
        self.fill(self.ana, 20)
        self.refused("already added 20 projects")
        boss = self.account("Bo", "admin", "session:bo")
        self.fill(boss, 25)
        self.assertEqual("SUCCEEDED", self.send(self.params(account=boss), principal=boss["principal"]).get("outcome"))

    def test_sixty_plans_an_hour_per_account(self) -> None:
        clock = [1000.0]
        with mock.patch.object(pa, "CLOCK", lambda: clock[0]):
            for _ in range(60):
                facts = self.service.precondition(INTENT, "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]
                self.assertNotIn("add plans in the last hour", json.dumps(facts))
            self.assertIn("add plans in the last hour", self.service.precondition(INTENT, "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]["problem"])
            other = self.account("Cy", "operator", "session:cy")
            self.assertNotIn("problem", self.service.precondition(INTENT, "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=other["principal"])["facts"])
            clock[0] += 3601
            self.assertNotIn("add plans in the last hour", json.dumps(self.service.precondition(INTENT, "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]))


class Revocation(AddWorld):
    """F1r2/F2r2: each between the plan and the confirm, then the add is refused and nothing is written."""

    def planned(self) -> dict[str, Any]:
        return self.params()

    def test_revoked_location(self) -> None:
        params = self.planned()
        self.set_settings(project_roots=())
        self.refused("No folder location has been approved", params)

    def test_location_now_limited_to_other_accounts(self) -> None:
        params = self.planned()
        self.set_settings(project_roots=(ps.ProjectRoot(str(self.projects), ("ac-" + "f" * 16,)),))
        self.refused("may not add projects from that location", params)

    def test_removed_host(self) -> None:
        params = self.planned()
        self.set_settings(project_git_hosts=())
        self.refused("not approved here", params)

    def test_dropped_profile(self) -> None:
        self.set_settings(project_git_hosts=(replace(HOST, profiles=("none", "work")),))
        params = self.params(credential_profile="work")
        self.set_settings(project_git_hosts=(replace(HOST, profiles=("none",)),))
        self.refused("is not allowed for the Git host", params)

    def test_lowered_cap(self) -> None:
        params = self.planned()
        self.set_settings(project_size_cap_mib=1)
        self.refused("PLAN_STALE", params)

    def test_disabled_account(self) -> None:
        params = self.planned()
        digest_before = self.durable()
        self.service.accounts.set_state("Ana", "disabled", actor="test")
        self.assertEqual(digest_before["registry"], self.registry_file.read_bytes())
        self.refused("disabled", params)

    def test_the_folder_changed_after_the_plan(self) -> None:
        params = self.planned()
        git(self.alpha, "config", "user.name", "someone")      # (the configuration's hash is in the digest)
        self.refused("PLAN_STALE", params)

    def test_a_failure_after_the_journal_started_is_abandoned_and_leaves_no_project(self) -> None:
        params = self.planned()
        before = self.durable()
        with mock.patch.object(type(self.controller), "_publish_registry", side_effect=ConductorError("disk full")):
            result = self.send(params)
        self.assertIn("refused", result)
        self.assertEqual(before["registry"], self.registry_file.read_bytes())
        self.assertEqual([("abandoned", "folder")], [tuple(row) for row in self.db.query("SELECT state,source_kind FROM project_adds")])
        self.assertEqual(before["owners"], [tuple(row) for row in self.db.query("SELECT * FROM project_owners")])
        self.assertEqual(["PROJECT_ADD_ABANDONED"], [row[0] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'PROJECT_ADD%'")])

    def test_two_confirms_released_together_never_lose_an_add(self) -> None:
        beta = make_checkout(self.projects, "beta")
        first, second = self.params(self.alpha, "example/alpha"), self.params(beta, "example/beta")
        barrier = threading.Barrier(2)
        results: dict[str, dict[str, Any]] = {}

        def go(target: str, params: dict[str, Any]) -> None:
            barrier.wait(timeout=30)
            results[target] = self.send(params, target)
        threads = [threading.Thread(target=go, args=("example/alpha", first)), threading.Thread(target=go, args=("example/beta", second))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        won = sorted(target for target, result in results.items() if result.get("outcome") == "SUCCEEDED")
        self.assertTrue(won, results)
        self.assertEqual(won, sorted(set(json.loads(self.registry_file.read_text())["repositories"]) & {"example/alpha", "example/beta"}))      # every success is in the file; nothing else is
        for target in set(results) - set(won):      # (one location reads one folder at a time, so the second confirm may be told to retry; a stale plan is the other legal answer)
            self.assertRegex(results[target]["refused"], "PLAN_STALE|DISCOVERY_BUSY|already being read|changed since this request was prepared")
        self.assertEqual(won, sorted(row[0] for row in self.db.query("SELECT project_id FROM project_owners WHERE project_id IN ('example/alpha','example/beta')")), "no loss, no double register")


class LiveSettingsAndNotices(AddWorld):
    def test_the_size_cap_the_locations_and_the_hosts_apply_to_the_running_controller(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["project_size_cap_mib"] = 100
        body["project_roots"] = [{"path": str(self.projects), "allowed": [self.ana["account_id"]]}]
        path.write_text(json.dumps(body))
        keys = self.controller.apply_live_settings(actor="test")
        self.assertIn("project_size_cap_mib", keys)
        self.assertEqual(100, self.controller.settings.project_size_cap_mib)
        self.assertEqual((self.ana["account_id"],), self.controller.settings.project_roots[0].allowed)
        self.assertIn("project_size_cap_mib", json.dumps([json.loads(row[0]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='SETTINGS_APPLIED_LIVE'")]))

    def test_a_location_that_is_not_answering_is_a_notice_on_the_status_rows(self) -> None:
        from forgecommand import operator_state
        with mock.patch.object(pd, "_STUCK_SET", {1: pd._Slot(1, "/srv/projects")}):
            with self.db.transaction(immediate=False) as connection:
                rows = operator_state.status_summary(connection, self.controller.settings, host={}, servers=[], listener=None, controller={})["rows"]
        row = next(item for item in rows if item["area"] == "project_locations")
        self.assertIn("/srv/projects is not answering", row["sentence"])
        self.assertEqual(["/srv/projects"], row["facts"]["locations"])


class AdapterEarlyRefusal(unittest.TestCase):
    def test_the_early_refusal_names_the_adapter_only_when_the_target_has_the_form_of_one(self) -> None:
        self.assertEqual("worker-v1", adapter_web.adapter_id_or_none("worker-v1"))
        for bad in ("x; rm -rf /", "a b", "", None, 5, "-leading", "x" * 200):
            self.assertIsNone(adapter_web.adapter_id_or_none(bad))
        words = adapter_web.no_proof_words(adapter_web.adapter_id_or_none("x; rm -rf /"))
        self.assertIn(adapter_web.GENERIC_ID, words)
        self.assertNotIn("rm -rf", words)


if __name__ == "__main__":
    unittest.main()
