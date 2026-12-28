"""FC-37.13c1: asking for work on a person's own folder (``work.submit`` param ``folder``), local only.

Everything runs over the intent route as the dashboard sends it, against a throwaway controller, a real database and real Git; no port but the test's own, no network, no model.
* Plan and confirm: a folder without Git and one with Git are planned against a scratch import, confirming imports for real and reaches the plan's commit, the person's folder is byte-identical afterwards,
  a later request imports anew, an unchanged one adds nothing, and a folder that changed between the plan and the confirmation refuses.
* Who: another person's entry, an administrator (at submission and at confirmation), a second account's reading, a plan template, and the id of a folder's repository are each refused.
* What a folder request is not: a repository, a group, a question, a job or a non-person; a cloud choice needs the digest of a check (tests/test_folder_cloud.py).
* Cloud: who may choose it on a folder's repository, the request records the local receipt without a digest, and the card says to run the check.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand.config import Settings
from forgecommand import work_plans
from forgecommand import writable_folders as wf
from forgecommand.cloud_access import CloudAccessError
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_request_flow import RequestWorld, sorted_as

GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def snapshot(folder: Path) -> dict[str, tuple[str, int]]:
    """Every file and folder under ``folder`` with its content hash and mode, so "byte-identical" is a comparison."""
    found: dict[str, tuple[str, int]] = {}
    for current, names, files in os.walk(folder):
        for name in [*names, *files]:
            path = Path(current) / name
            relative = str(path.relative_to(folder))
            found[relative] = ("" if path.is_dir() else hashlib.sha256(path.read_bytes()).hexdigest(), path.lstat().st_mode)
    return found


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=Ana", "-c", "user.email=ana@example.test", "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, env=GIT_ENV, timeout=60, text=True).stdout.strip()


class FolderWorld(RequestWorld):
    def setUp(self) -> None:
        super().setUp()
        self.people = Path(self.temp.name).resolve() / "people"
        self.ana_dir, self.bob_dir = self.people / "ana", self.people / "bob"
        self.ana_dir.mkdir(parents=True)
        self.bob_dir.mkdir()
        self.tokens_by_name: dict[str, str] = {}
        accounts = self.service.accounts
        for device, name, role in (("root-phone", "Root", "admin"), ("ana-phone", "Ana", "operator"), ("bob-phone", "Bob", "operator")):
            self.tokens_by_name[name], _ = self.token_principal(device, "human", *ACTION_SCOPES)
            accounts.create(name, role, actor="test")
            accounts.attach(device, name, actor="test")
        ids = {row["name"]: row["account_id"] for row in self.db.query("SELECT account_id,name FROM accounts")}
        self.ana, self.bob = ids["Ana"], ids["Bob"]
        self.folders = (wf.WritableFolder(str(self.ana_dir), self.ana), wf.WritableFolder(str(self.bob_dir), self.bob))
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["writable_folders"] = [{"path": item.path, "account": item.account} for item in self.folders]
        path.write_text(json.dumps(body))
        self.controller.settings = Settings.from_root(self.root)
        self.folder_id = fi.folder_repository_id(str(self.ana_dir))

    # ---- helpers
    def put(self, folder: Path, relative: str, data: bytes = b"hello\n") -> None:
        (folder / relative).parent.mkdir(parents=True, exist_ok=True)
        (folder / relative).write_bytes(data)

    def submit(self, who: str, **params: object) -> tuple[int, dict]:
        body = {"request": "Tidy the notes", "risk": "LOW", **params}
        status, _h, answer = self.act("work.submit", "work", body, self.tokens_by_name[who])
        return status, answer

    def asked(self, who: str = "Ana", folder: Path | None = None, **params: object) -> tuple[str, dict]:
        status, answer = self.submit(who, folder=str(folder or self.ana_dir), **params)
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        request_id = answer["result"]["request_id"]
        status, _h, body = self.get(f"/api/v1/requests/{request_id}", self.tokens_by_name[who])
        self.assertEqual(200, status, body)
        return request_id, body["request"]

    def view(self, request_id: str, who: str = "Ana") -> dict:
        status, _h, body = self.get(f"/api/v1/requests/{request_id}", self.tokens_by_name[who])
        self.assertEqual(200, status, body)
        return body["request"]

    def intent(self, name: str, target: str, params: dict | None = None, who: str = "Ana") -> tuple[int, dict]:
        status, _h, body = self.act(name, target, params or {}, self.tokens_by_name[who])
        return status, body

    def stored(self, plan_id: str) -> dict:
        return json.loads((work_plans.plans_root(self.controller.settings) / f"{plan_id}.json").read_text())

    def confirm(self, view: dict, who: str = "Ana") -> tuple[int, dict]:
        status, _h, body = self.act("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]}, self.tokens_by_name[who])
        return status, body

    def words(self, body: object) -> str:
        return json.dumps(body)

    def managed(self, folder: Path | None = None) -> Path:
        return self.workspace / fi.folder_name(str(folder or self.ana_dir))

    def nothing_was_made(self) -> None:
        self.assertEqual([], self.service.requests._all())
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertFalse(self.managed().exists())

    def make_git_folder(self) -> str:
        git(self.ana_dir, "init", "-q", "-b", "main")
        self.put(self.ana_dir, "notes.md", b"# Notes\n")
        self.put(self.ana_dir, "src/app.txt", b"one\n")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, "commit", "-q", "-m", "first")
        return git(self.ana_dir, "rev-parse", "HEAD")

    def confirmed(self, who: str = "Ana") -> tuple[str, dict]:
        request_id, view = self.asked(who)
        self.assertEqual("PLAN_READY", view["state"], view)
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.confirm(view, who)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return request_id, view


class PlanAndConfirmTests(FolderWorld):
    def test_a_folder_without_git_is_planned_in_scratch_and_only_confirming_imports_it(self) -> None:
        self.put(self.ana_dir, "notes.md", b"# Notes\n")
        self.put(self.ana_dir, "docs/guide.md", b"guide\n")
        self.put(self.ana_dir, ".env", b"TOKEN=not-for-anyone\n")
        before = snapshot(self.ana_dir)
        request_id, view = self.asked()
        self.assertEqual(("PLAN_READY", "WORK"), (view["state"], view["kind"]))
        plan = view["plan"]
        folder = plan["view"]["folder"]
        self.assertEqual({"path", "repository_id", "words"}, set(folder))
        self.assertEqual((str(self.ana_dir), self.folder_id), (folder["path"], folder["repository_id"]))
        for phrase in ("2 files", "No file in your folder is changed by this", ".env", "secrets", "private working copy"):
            self.assertIn(phrase, folder["words"])
        self.assertTrue(plan["view"]["dispatch"].startswith(folder["words"]))
        self.assertNotRegex(self.words(plan), r"\"(device|inode)\"")
        self.assertNotIn("device", folder["words"].lower())
        self.nothing_was_made_but_the_request(request_id)
        record = self.stored(plan["plan_id"])
        self.assertEqual(record["folder"]["commit"], record["prepared"]["run_evidence"]["base_sha"])        # the planner read exactly the commit confirming imports
        self.assertFalse(record["folder"]["git"])
        scratch = work_plans.plans_root(self.controller.settings) / "scratch"
        self.assertEqual([], list(scratch.iterdir()) if scratch.exists() else [])
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.confirm(view)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual({"repository_id": self.folder_id, "created": True, "commit": record["folder"]["commit"], "unchanged": False}, body["result"]["folder"])
        self.assertIn(self.folder_id, self.controller.registry.repositories)
        self.assertEqual(record["folder"]["commit"], git(self.managed(), "rev-parse", "main"))
        self.assertEqual({"notes.md", "docs/guide.md"}, set(git(self.managed(), "ls-files").splitlines()))
        self.assertEqual(before, snapshot(self.ana_dir))                                                    # the person's folder is byte-identical
        self.assertEqual({self.folder_id}, {row["repository_id"] for row in self.db.query("SELECT repository_id FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")})
        receipt = self.db.query("SELECT repository_id,choice FROM request_cloud_events WHERE request_id=?", (request_id,))
        self.assertEqual([(self.folder_id, "LOCAL")], [(row["repository_id"], row["choice"]) for row in receipt])

    def nothing_was_made_but_the_request(self, request_id: str) -> None:
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertFalse(self.managed().exists())
        self.assertEqual([], self.db.query("SELECT 1 FROM folder_bindings"))
        self.assertEqual((4, 0, 0), self.counts())

    def test_a_folder_with_git_is_imported_at_its_commit_and_uncommitted_changes_are_named(self) -> None:
        head = self.make_git_folder()
        self.put(self.ana_dir, "src/app.txt", b"two\n")                                                     # not committed
        before = snapshot(self.ana_dir)
        request_id, view = self.asked()
        folder = view["plan"]["view"]["folder"]
        self.assertIn(head[:12], folder["words"])
        self.assertIn("not committed", folder["words"])
        self.assertIn("src/app.txt", folder["words"])
        record = self.stored(view["plan"]["plan_id"])
        self.assertEqual((True, head, head), (record["folder"]["git"], record["folder"]["commit"], record["prepared"]["run_evidence"]["base_sha"]))
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.confirm(view)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(head, git(self.managed(), "rev-parse", "main"))
        self.assertEqual("one\n", (self.managed() / "src" / "app.txt").read_text())
        self.assertEqual(before, snapshot(self.ana_dir))

    def test_a_later_request_imports_anew_and_an_unchanged_one_adds_nothing(self) -> None:
        self.put(self.ana_dir, "notes.md", b"one\n")
        self.confirmed()
        first = git(self.managed(), "rev-parse", "main")
        self.put(self.ana_dir, "notes.md", b"two\n")
        request_id, view = self.asked()
        record = self.stored(view["plan"]["plan_id"])
        self.assertEqual((False, first, False), (record["folder"]["first"], record["folder"]["parent"], record["folder"]["unchanged"]))
        self.assertIn("adds the folder's present state", view["plan"]["view"]["folder"]["words"])
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.assertEqual("SUCCEEDED", self.confirm(view)[1]["outcome"])
        second = git(self.managed(), "rev-parse", "main")
        self.assertEqual((record["folder"]["commit"], 2), (second, len(git(self.managed(), "rev-list", "main").splitlines())))
        request_id, view = self.asked()                                                                     # nothing changed since: the planner reads the same commit, and nothing is added
        record = self.stored(view["plan"]["plan_id"])
        self.assertEqual((True, second, second), (record["folder"]["unchanged"], record["folder"]["commit"], record["prepared"]["run_evidence"]["base_sha"]))
        self.assertIn("adds no new commit", view["plan"]["view"]["folder"]["words"])
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.assertEqual("SUCCEEDED", self.confirm(view)[1]["outcome"])
        self.assertEqual(second, git(self.managed(), "rev-parse", "main"))

    def test_a_folder_that_changed_between_the_plan_and_the_confirmation_refuses_and_starts_nothing(self) -> None:
        self.put(self.ana_dir, "notes.md", b"one\n")
        request_id, view = self.asked()
        self.put(self.ana_dir, "notes.md", b"changed after the plan\n")
        status, body = self.confirm(view)
        self.assertNotEqual(200, status, body)
        self.assertIn("The folder changed since the plan was made", self.words(body))
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertFalse(self.managed().exists())
        self.assertEqual((4, 0, 0), self.counts())

    def test_a_full_disk_while_planning_is_said_in_plain_words(self) -> None:
        self.put(self.ana_dir, "notes.md", b"one\n")
        with mock.patch.object(fi, "_prepare_scratch", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            request_id, view = self.asked()
        self.assertEqual("FAILED", view["state"])
        self.assertIn("no space left on the disk", self.words(view))
        self.assertIn("Nothing in the folder was touched", self.words(view))

    def test_a_re_plan_keeps_the_folder_reads_it_again_and_the_digest_follows_the_facts(self) -> None:
        self.put(self.ana_dir, "notes.md", b"one\n")
        request_id, view = self.asked()
        first = view["plan"]
        self.put(self.ana_dir, "extra.md", b"more\n")
        status, body = self.intent("request.direction", request_id, {"direction": "Keep the notes short."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        again = self.view(request_id)
        self.assertEqual("PLAN_READY", again["state"], again)
        self.assertNotEqual(first["plan_id"], again["plan"]["plan_id"])
        self.assertEqual(2, self.stored(again["plan"]["plan_id"])["folder"]["count"])                      # it imported again: the new file is in the facts
        self.assertIn("2 files", again["plan"]["view"]["folder"]["words"])
        record = self.stored(again["plan"]["plan_id"])
        digest = work_plans.plan_digest(record)
        self.assertEqual(record["plan_digest"], digest)
        self.assertNotEqual(digest, work_plans.plan_digest({**record, "folder": {**record["folder"], "count": 3}}))
        without = {key: value for key, value in record.items() if key != "folder"}
        self.assertEqual(work_plans.plan_digest(without), work_plans.plan_digest({**without, "folder": None}))      # a plan without a folder is digested as it always was


class RefusalTests(FolderWorld):
    def test_each_thing_a_folder_request_is_not_is_refused_in_plain_words_and_creates_nothing(self) -> None:
        self.put(self.ana_dir, "notes.md")
        cases = (({"repository_id": REPOSITORY}, "cannot be sent with params.repository_id"), ({"group_id": "example-group"}, "cannot be sent with params.repository_id"),
                 ({"kind": "QUESTION"}, "cannot be QUESTION"), ({"allow_cloud": True}, "only with params.folder_digest"),
                 ({"folder": "notes"}, "absolute path"))
        for extra, phrase in cases:
            with self.subTest(extra=extra):
                params = {"folder": str(self.ana_dir), **extra}
                status, answer = self.submit("Ana", **params)
                self.assertNotEqual(200, status, answer)
                self.assertIn(phrase, self.words(answer))
                self.nothing_was_made()

    def test_a_job_and_a_sign_in_that_is_not_a_person_cannot_ask_for_work_on_a_folder(self) -> None:
        self.put(self.ana_dir, "notes.md")
        requests = self.service.requests
        job = {"job_id": "job-0123456789abcdef", "principal_id": "token:job", "template_id": "t", "template_version": 1, "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        for kwargs in ({"job": job, "human": False}, {"human": False}):
            with self.subTest(kwargs=sorted(kwargs)):
                with self.assertRaisesRegex(ConductorError, "Only a person can ask for work on a folder"):
                    requests.submit("token:job", "Tidy", None, "LOW", folder=str(self.ana_dir), **kwargs)
        agent, _ = self.token_principal("agent-phone", "automation", *ACTION_SCOPES)
        status, _h, body = self.act("work.submit", "work", {"request": "Tidy", "folder": str(self.ana_dir)}, agent)
        self.assertNotEqual(200, status, body)
        self.nothing_was_made()

    def test_another_persons_folder_is_refused_and_so_is_the_administrator_at_submission(self) -> None:
        self.put(self.bob_dir, "notes.md")
        self.put(self.ana_dir, "notes.md")
        for who, folder in (("Ana", self.bob_dir), ("Bob", self.ana_dir), ("Root", self.ana_dir), ("Root", self.bob_dir)):
            with self.subTest(who=who, folder=folder.name):
                status, answer = self.submit(who, folder=str(folder))
                self.assertNotEqual(200, status, answer)
                self.assertIn("folder", self.words(answer).lower())
                self.assertEqual([], self.service.requests._all())
                self.assertEqual([], self.db.query("SELECT 1 FROM folder_bindings"))

    def test_the_administrator_is_refused_at_the_confirmation_of_another_persons_plan_and_the_plan_stays_ready(self) -> None:
        self.put(self.ana_dir, "notes.md")
        request_id, view = self.asked()
        status, body = self.confirm(view, "Root")
        self.assertNotEqual(200, status, body)
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertFalse(self.managed().exists())
        status, _h, seen = self.get(f"/api/v1/requests/{request_id}", self.tokens_by_name["Root"])
        self.assertEqual(200, status, seen)                                                                 # an administrator keeps today's read
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.assertEqual("SUCCEEDED", self.confirm(view)[1]["outcome"])                                 # and the person herself still can

    def test_a_plan_template_never_confirms_a_folder_plan(self) -> None:
        self.put(self.ana_dir, "notes.md")
        request_id, view = self.asked()
        record = self.service.requests._load(request_id)
        binding = {"job_id": "job-0123456789abcdef", "principal_id": record["principal_id"], "request_id": request_id, "risk": "LOW", "template_id": "t", "target": {"repository_id": self.folder_id}}
        templates = SimpleNamespace(judge=lambda *args, **kwargs: [], latest=lambda *args, **kwargs: None)
        result = self.service.work_plans.confirm_for_job(view["plan_id"], binding, templates)
        self.assertEqual("HELD", result["outcome"], result)
        self.assertIn("one for a person's own folder", " ".join(result["refusals"]))
        self.assertEqual((4, 0, 0), self.counts())
        with self.assertRaisesRegex(ConductorError, "never under a plan template"):
            self.service.work_plans._confirm_loaded(self.stored(view["plan_id"]), view["plan_id"], "token:job", view["plan"]["plan_digest"])

    def test_a_second_account_cannot_read_the_request_or_its_plan(self) -> None:
        self.put(self.ana_dir, "notes.md")
        request_id, view = self.asked()
        status, _h, body = self.get(f"/api/v1/requests/{request_id}", self.tokens_by_name["Bob"])
        self.assertEqual(404, status, body)
        status, _h, body = self.get(f"/api/v1/work-plans/{view['plan_id']}", self.tokens_by_name["Bob"])
        self.assertEqual(404, status, body)
        status, _h, body = self.get(f"/api/v1/work-plans/{view['plan_id']}", self.tokens_by_name["Ana"])
        self.assertEqual(200, status, body)                                                                 # the asker reads her own before the first import: the repository is not registered yet
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)

    def test_the_id_of_a_folders_repository_is_refused_and_says_to_type_the_path(self) -> None:
        for repository_id in (self.folder_id, "local/folder-0123456789abcdef"):
            with self.assertRaisesRegex(ConductorError, "Type the folder's path"):
                self.service.work_plans.submit("local:uid:1", "Tidy", repository_id, "LOW")
        status, answer = self.submit("Root", repository_id=self.folder_id)
        self.assertNotEqual(200, status, answer)
        self.assertIn("Type the folder's path", self.words(answer))
        self.nothing_was_made()

    def test_a_switch_of_a_folder_request_is_refused(self) -> None:
        self.put(self.ana_dir, "notes.md")
        request_id, _view = self.asked()
        for params in ({"kind": "QUESTION"}, {"kind": "WORK", "new_project": "my-notes"}):
            status, body = self.intent("request.switch_kind", request_id, params)
            self.assertNotEqual(200, status, body)
            self.assertIn("for a folder you typed", self.words(body))
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])


class RepositoryChoiceTests(FolderWorld):
    def test_a_sole_registered_folder_repository_is_not_chosen_and_not_given_to_the_sorter(self) -> None:
        self.put(self.ana_dir, "notes.md")
        self.confirmed()
        entry = self.controller.registry.repositories[self.folder_id]
        requests = self.service.requests
        both = dict(self.controller.registry.repositories)
        self.assertEqual([REPOSITORY], requests._choosable_repositories())
        with mock.patch.object(self.controller.registry, "repositories", {self.folder_id: entry}):
            self.assertEqual([], requests._choosable_repositories())
            with self.assertRaisesRegex(ConductorError, "Name the repository"):
                work_plans.WorkPlans._repository(self.controller, None)
            status, answer = self.submit("Root", kind="WORK")                                               # no repository named, and the only registered one is a folder's: it is not chosen
            self.assertNotEqual(200, status, answer)
            self.assertIn("Registered repositories: none", self.words(answer))
            self.sort_content = sorted_as("WORK")
            status, answer = self.submit("Root", kind="AUTO")                                               # sorted as work, still without a repository: the person is asked to choose
            self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
            asked = self.view(answer["result"]["request_id"], "Root")
            self.assertEqual("NEEDS_CHOICE", asked["state"], asked)
            self.assertEqual([], asked["needs_choice"]["repositories"])
        listed: list[list[str]] = []
        real = self.model.sort
        self.model.sort = lambda text, repositories, **kwargs: listed.append(list(repositories)) or real(text, repositories, **kwargs)
        with mock.patch.object(self.controller.registry, "repositories", both):
            self.sort_content = json.dumps({"kind": "QUESTION", "reason": "because", "repository": None, "new_project": None})
            self.submit("Root", kind="AUTO")
        self.assertEqual([[REPOSITORY]], listed)

    def test_cloud_on_a_folders_repository_is_for_its_own_person_or_the_workstation_and_the_card_says_to_run_the_check(self) -> None:
        self.put(self.ana_dir, "notes.md")
        request_id, view = self.asked()
        self.assertEqual("PLAN_READY", view["state"])
        authority = self.service.requests.authority()
        workstation = authority.viewer("local:uid:1", is_local=True, is_human=True)
        administrator = authority.viewer("root-phone", is_local=False, is_human=True)
        person = authority.viewer("ana-phone", is_local=False, is_human=True)
        for label, viewer in (("workstation", workstation), ("administrator", administrator), ("the person", person)):
            with self.subTest(who=label):
                self.assertFalse(viewer.may_grant_cloud(self.folder_id), label)      # no asker, no answer
                self.assertFalse(viewer.may_grant_cloud(self.folder_id, new_project=True), label)
        self.assertTrue(workstation.may_grant_cloud(self.folder_id, asker="ana-phone"))
        self.assertTrue(person.may_grant_cloud(self.folder_id, asker="ana-phone"))
        self.assertFalse(person.may_grant_cloud(self.folder_id, asker="bob-phone"))
        self.assertFalse(administrator.may_grant_cloud(self.folder_id, asker="ana-phone"))      # being an administrator does not make another person's folder yours
        self.assertTrue(administrator.may_grant_cloud(REPOSITORY))      # (the rule for other repositories is unchanged)
        fix = self.view(request_id)["cloud_fix"]
        self.assertEqual(("allow", True, self.folder_id), (fix["offer"], fix["folder_check"], fix["project"]))
        self.assertIn("run the check", fix["words"])
        self.assertEqual(str(self.ana_dir), fix["folder"])      # FC-37.13c3: the card names the folder so the page can run the check for the person
        other = self.view(request_id, "Root")["cloud_fix"]      # an administrator is offered no choice, and no path
        self.assertEqual("ask", other["offer"])
        self.assertNotIn("folder", other)
        self.assertNotIn("folder_check", other)
        status, body = self.intent("request.allow_cloud", request_id, {})
        self.assertNotEqual(200, status, body)
        self.assertIn("run the check", self.words(body))
        self.assertEqual([], self.db.query("SELECT 1 FROM request_cloud_events WHERE choice='ALLOW'"))


class CloudGrantTests(FolderWorld):
    def ledger(self) -> tuple[list, list]:
        return (self.db.query("SELECT repository_id,action FROM repository_cloud_events ORDER BY event_id"),
                self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'CLOUD_ACCESS%'"))

    def cli(self, *args: str, answers: list[str] | None = None) -> tuple[int, str, str]:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from forgecommand import cli
        out, err, asked = io.StringIO(), io.StringIO(), []
        with mock.patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}), mock.patch("forgecommand.qualification_run._default_ask", lambda question: asked.append(question) or "y"), \
                mock.patch("forgecommand.qualification_run.interactive_terminal", lambda: bool(answers)), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def test_the_grant_itself_refuses_a_folders_repository_writes_nothing_and_revoke_still_works(self) -> None:
        self.put(self.ana_dir, "notes.md")
        self.confirmed()
        self.assertIn(self.folder_id, self.controller.registry.repositories)
        access = self.service.admin.cloud
        before = self.ledger()
        for names in ([self.folder_id], [REPOSITORY, self.folder_id]):
            with self.subTest(names=names):
                with self.assertRaises(CloudAccessError) as caught:
                    access.grant(names, actor="test")
                self.assertIn("chosen on each request", str(caught.exception))
                self.assertIn("nothing was changed", str(caught.exception))
                self.assertEqual(before, self.ledger())
        self.assertEqual("REVOKED", access.revoke([self.folder_id], actor="test")["status"])
        self.assertEqual("GRANTED", access.grant([REPOSITORY], actor="test")["status"])
        self.assertIn(REPOSITORY, access.granted_ids())
        self.assertNotIn(self.folder_id, access.granted_ids())

    def test_the_command_line_refuses_a_folders_repository_plainly_before_asking(self) -> None:
        self.put(self.ana_dir, "notes.md")
        self.confirmed()
        before = self.ledger()
        for extra in ([], ["--yes"]):
            code, out, err = self.cli("repo", "cloud", "grant", self.folder_id, *extra, answers=["y"] if not extra else None)
            self.assertEqual(1, code, out + err)
            self.assertIn("chosen on each request", out + err)
            self.assertNotIn("Traceback", out + err)
            self.assertEqual([], self.asked)
        self.assertEqual(before, self.ledger())


class SweepTests(FolderWorld):
    def test_the_sweep_removes_real_scratch_folders_and_leaves_a_link_and_other_names_alone(self) -> None:
        workspace = Path(self.temp.name) / "sweep"
        keep_target = workspace / "kept-target"
        for name in (".folder-import-aaaa/inner", "projects-one", ".folder-import-bbbb/deeper/file"):
            (workspace / name).mkdir(parents=True, exist_ok=True)
        (workspace / ".folder-import-bbbb" / "deeper" / "file" / "x").write_text("x")
        keep_target.mkdir()
        (keep_target / "precious").write_text("keep")
        os.symlink(keep_target, workspace / ".folder-import-link")
        (workspace / ".folder-import-file").write_text("a file, not a folder")
        (workspace / ".folder-importer").mkdir()
        (workspace / "folder-import-nodot").mkdir()
        self.assertEqual(2, fi.sweep_scratch(workspace))
        self.assertEqual({".folder-import-link", ".folder-import-file", ".folder-importer", "folder-import-nodot", "projects-one", "kept-target"}, set(os.listdir(workspace)))
        self.assertEqual("keep", (keep_target / "precious").read_text())
        self.assertEqual(0, fi.sweep_scratch(workspace / "missing"))


class AnalysisHoldTests(FolderWorld):
    def test_a_folder_request_held_for_analysis_and_resumed_plans_the_folder_again_and_judges_rule_2(self) -> None:
        self.put(self.ana_dir, "notes.md")
        flow = self.service.requests
        with mock.patch.object(type(flow.documents), "needs_reading", return_value={"pictures": 1, "unread": 0}):
            request_id, view = self.asked()
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", view["state"], view)
        self.assertEqual(str(self.ana_dir), flow._load(request_id)["folder_path"])
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        judged: list[str] = []
        real = flow._judge_folder
        with mock.patch.object(flow, "_judge_folder", side_effect=lambda folder, who: judged.append(folder) or real(folder, who)):
            flow.continue_without_analysis("ana-phone", False, request_id, human=True)
        self.assertEqual([str(self.ana_dir)] * 2, judged)      # (rule 2 before the record moves, and again when the folder is planned)
        after = self.view(request_id)
        self.assertEqual("PLAN_READY", after["state"], after)
        self.assertEqual(self.folder_id, after["repository_id"])
