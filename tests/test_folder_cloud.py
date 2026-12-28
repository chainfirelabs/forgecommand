"""FC-37.13c2b: a person's folder request may choose cloud only by carrying the digest of a check they ran, and the import refuses if the list differs.

Everything runs over the intent route as the dashboard sends it, against a throwaway controller, a real database and real Git; no port but the test's own, no network, no model.
* The choice: ``work.submit`` with ``allow_cloud`` needs ``folder_digest``; ``request.allow_cloud`` on a folder's request needs it too; each records ``ALLOW`` for the folder's id; a request with no digest records ``LOCAL``.
* The list: a file changed after the check refuses at the plan and at the confirmation, with nothing imported, for a folder with and without Git; a later import's digest is the check's.
* Who and what: no digest, a malformed digest, a digest with no folder, an administrator on another person's folder, ``cloud.grant`` on a folder, and the transport without a sandbox are each refused.
* The hold (FC-37.13c2c): a folder request held for its attachments has a card that never offers cloud and says to run the check; the alternative plans locally and records nothing; rule 2 is judged before anything moves.
* What a committed link reaches: the view an agent works in holds no link.
"""
from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from unittest import mock

from forgecommand import folder_import as fi
from forgecommand.cloud_access import CloudAccessError
from forgecommand.projects import WorkProjectError
from forgecommand.runtime.workspace_view import select_view_files
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_folder_check import CheckWorld
from tests.test_folder_request import git


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CloudWorld(CheckWorld):
    def digest(self, path: Path | None = None) -> str:
        return str(self.checked(path)["digest"])

    def receipts(self, request_id: str) -> list[tuple[str, str, int]]:
        rows = self.db.query("SELECT repository_id,choice,prospective FROM request_cloud_events WHERE request_id=? ORDER BY event_id", (request_id,))
        return [(row["repository_id"], row["choice"], row["prospective"]) for row in rows]

    def git_folder(self) -> None:
        git(self.ana_dir, "init", "-q", "-b", "main")
        self.put(self.ana_dir, "notes.md", b"# Notes\n")
        self.put(self.ana_dir, "src/app.txt", b"one\n")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, "commit", "-q", "-m", "first")

    def plain_folder(self) -> None:
        self.put(self.ana_dir, "notes.md", b"# Notes\n")
        self.put(self.ana_dir, "src/app.txt", b"one\n")

    def change_after_the_check(self, git_kind: bool) -> None:
        """The list of files differs: another commit (Git, where an uncommitted change is not in the list) or another file (no Git)."""
        self.put(self.ana_dir, "added-later.txt", b"new\n")
        if git_kind:
            git(self.ana_dir, "add", "-A")
            git(self.ana_dir, "commit", "-q", "-m", "second")

    def no_import(self) -> None:
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertFalse(self.managed().exists())
        self.assertEqual([], self.db.query("SELECT 1 FROM folder_bindings"))

    def confirm_it(self, view: dict) -> None:
        with mock.patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.confirm(view)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)


class ChoosingCloud(CloudWorld):
    def run_first_use(self, git_kind: bool) -> None:
        (self.git_folder if git_kind else self.plain_folder)()
        digest = self.digest()
        request_id, view = self.asked(allow_cloud=True, folder_digest=digest)
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual([(self.folder_id, "ALLOW", 1)], self.receipts(request_id))      # the first use is prospective, as for a new project
        self.assertEqual(digest, self.stored(view["plan"]["plan_id"])["folder_digest"])
        self.assertEqual(digest, self.stored(view["plan"]["plan_id"])["folder"]["digest"])
        self.no_import()
        self.confirm_it(view)
        self.assertIn(self.folder_id, self.controller.registry.repositories)
        self.assertEqual([self.ana], [row["account_id"] for row in self.db.query("SELECT account_id FROM project_owners WHERE project_id=?", (self.folder_id,))])      # the asker owns it
        decision = self.service.admin.cloud.decision(self.folder_id, request_id=request_id)
        self.assertEqual(("REQUEST_ALLOWED", True), (decision.code, decision.allowed))
        self.assertNotIn(self.folder_id, self.service.admin.cloud.granted_ids())      # a request's choice, never a standing grant on the folder

    def test_a_folder_without_git_may_choose_cloud_with_the_digest_of_its_check(self) -> None:
        self.run_first_use(False)

    def test_a_folder_with_git_may_choose_cloud_with_the_digest_of_its_check(self) -> None:
        self.run_first_use(True)

    def test_a_request_that_was_local_may_be_allowed_later_with_the_digest_and_is_planned_again(self) -> None:
        self.plain_folder()
        request_id, view = self.asked()
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))
        digest = self.digest()
        status, body = self.intent("request.allow_cloud", request_id, {"folder_digest": digest})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([(self.folder_id, "LOCAL", 0), (self.folder_id, "ALLOW", 1)], self.receipts(request_id))
        again = self.view(request_id)
        self.assertEqual("PLAN_READY", again["state"], again)
        self.assertEqual(digest, self.stored(again["plan"]["plan_id"])["folder_digest"])
        self.confirm_it(again)
        self.assertIn(self.folder_id, self.controller.registry.repositories)

    def test_a_later_request_without_a_digest_records_local_even_when_the_repository_holds_a_standing_grant(self) -> None:
        self.plain_folder()
        self.confirm_it(self.asked(allow_cloud=True, folder_digest=self.digest())[1])
        with self.db.transaction() as connection:      # (a standing grant cannot be made on a folder by any route, so this is the state a bug or an old record would leave)
            connection.execute("INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES(?,?,?,?)", (self.folder_id, "GRANTED", "2026-11-04T00:00:00+00:00", "test"))
        self.put(self.ana_dir, "second.txt", b"two\n")
        request_id, view = self.asked()
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))      # nobody checked this list, so it is not inherited
        self.assertFalse(self.service.admin.cloud.decision(self.folder_id, request_id=request_id).allowed)

    def test_a_later_request_with_the_digest_of_the_new_list_is_allowed_on_the_registered_repository(self) -> None:
        self.plain_folder()
        self.confirm_it(self.asked()[1])
        self.put(self.ana_dir, "second.txt", b"two\n")
        request_id, view = self.asked(allow_cloud=True, folder_digest=self.digest())
        self.assertEqual([(self.folder_id, "ALLOW", 0)], self.receipts(request_id))
        self.assertEqual("PLAN_READY", view["state"])
        self.confirm_it(view)
        self.assertTrue(self.service.admin.cloud.decision(self.folder_id, request_id=request_id).allowed)


class WhenTheListDiffers(CloudWorld):
    def planning_refuses(self, git_kind: bool) -> None:
        (self.git_folder if git_kind else self.plain_folder)()
        digest = self.digest()
        self.change_after_the_check(git_kind)
        request_id, view = self.asked(allow_cloud=True, folder_digest=digest)
        self.assertEqual("FAILED", view["state"], view)
        self.assertIn("not the files you checked", self.words(view))
        self.assertIn("Nothing was imported", self.words(view))
        self.assertIn("send the request again", self.words(view))
        self.no_import()
        self.assertEqual((4, 0, 0), self.counts())

    def confirmation_refuses(self, git_kind: bool) -> None:
        (self.git_folder if git_kind else self.plain_folder)()
        digest = self.digest()
        request_id, view = self.asked(allow_cloud=True, folder_digest=digest)
        self.assertEqual("PLAN_READY", view["state"], view)
        self.change_after_the_check(git_kind)
        status, body = self.confirm(view)
        self.assertNotEqual(200, status, body)
        self.assertIn("changed since the plan", self.words(body))
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])
        self.no_import()
        self.assertEqual((4, 0, 0), self.counts())
        plan = self.stored(view["plan"]["plan_id"])
        other = "0" * 64
        with self.assertRaises(fi.FolderChanged) as caught:      # the import itself judges the digest, whatever the plan record says
            fi.confirm_import(self.controller, plan["folder"], self.folders, self.service.viewer(self.tokens.authenticate("Bearer " + self.tokens_by_name["Ana"])),
                              actor="test", expected_digest=other)
        self.assertIn("not the files you checked", str(caught.exception))
        self.assertIn("Nothing was imported", str(caught.exception))
        self.no_import()

    def test_a_file_changed_after_the_check_refuses_the_plan_for_a_folder_without_git(self) -> None:
        self.planning_refuses(False)

    def test_a_commit_made_after_the_check_refuses_the_plan_for_a_folder_with_git(self) -> None:
        self.planning_refuses(True)

    def test_a_file_changed_after_the_plan_refuses_the_confirmation_for_a_folder_without_git(self) -> None:
        self.confirmation_refuses(False)

    def test_a_commit_made_after_the_plan_refuses_the_confirmation_for_a_folder_with_git(self) -> None:
        self.confirmation_refuses(True)

    def test_a_re_plan_reuses_the_stored_digest_so_a_changed_folder_fails_it(self) -> None:
        self.plain_folder()
        digest = self.digest()
        request_id, view = self.asked(allow_cloud=True, folder_digest=digest)
        self.assertEqual("PLAN_READY", view["state"])
        self.change_after_the_check(False)
        status, body = self.intent("request.allow_cloud", request_id, {"folder_digest": "f" * 64})      # a digest that is not the folder's: the plan made again refuses
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        again = self.view(request_id)
        self.assertEqual("FAILED", again["state"], again)
        self.assertIn("not the files you checked", self.words(again))
        self.no_import()

    def digest_of_a_later_import(self, git_kind: bool) -> None:
        (self.git_folder if git_kind else self.plain_folder)()
        self.confirm_it(self.asked()[1])
        self.change_after_the_check(git_kind)
        self.assertEqual(self.digest(), self.plan()["digest"])      # the check of a folder that is imported already reports the digest the next plan reports
        request_id, view = self.asked(allow_cloud=True, folder_digest=self.digest())
        self.assertEqual(("PLAN_READY", [(self.folder_id, "ALLOW", 0)]), (view["state"], self.receipts(request_id)))

    def test_the_digest_of_the_check_is_the_digest_of_a_later_import_without_git(self) -> None:
        self.digest_of_a_later_import(False)

    def test_the_digest_of_the_check_is_the_digest_of_a_later_import_with_git(self) -> None:
        self.digest_of_a_later_import(True)


class Refusals(CloudWorld):
    def test_cloud_without_a_digest_is_refused_in_plain_words_at_both_doors_and_records_nothing(self) -> None:
        self.plain_folder()
        status, answer = self.submit("Ana", folder=str(self.ana_dir), allow_cloud=True)
        self.assertNotEqual(200, status, answer)
        self.assertIn("only with params.folder_digest", self.words(answer))
        self.assertIn("Run the check", self.words(answer))
        self.nothing_was_made()
        request_id, _view = self.asked()      # (a request with no cloud choice: the card offers the check, and the choice without the digest is refused)
        status, body = self.intent("request.allow_cloud", request_id, {})
        self.assertNotEqual(200, status, body)
        self.assertIn("run the check", self.words(body))
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM request_cloud_events WHERE choice='ALLOW'"))

    def test_a_malformed_digest_is_refused_at_both_doors(self) -> None:
        self.plain_folder()
        good = self.digest()
        for bad in (good.upper(), good[:-1], good + "0", "g" * 64, "", 12, ["a" * 64]):
            with self.subTest(digest=bad):
                status, answer = self.submit("Ana", folder=str(self.ana_dir), allow_cloud=True, folder_digest=bad)
                self.assertNotEqual(200, status, answer)
                self.assertIn("64 lowercase letters and digits", self.words(answer))
                self.nothing_was_made()
        request_id, _view = self.asked()
        for bad in (good.upper(), good[:-1], "g" * 64):
            with self.subTest(allow=bad):
                status, body = self.intent("request.allow_cloud", request_id, {"folder_digest": bad})
                self.assertNotEqual(200, status, body)
                self.assertIn("64 lowercase letters and digits", self.words(body))
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))

    def test_a_digest_with_no_folder_or_no_cloud_choice_is_refused_and_so_is_one_on_another_request(self) -> None:
        self.plain_folder()
        digest = self.digest()
        for params, phrase in (({"folder_digest": digest}, "cannot be sent without a folder"),
                               ({"repository_id": REPOSITORY, "folder_digest": digest, "allow_cloud": True}, "cannot be sent without a folder"),
                               ({"folder": str(self.ana_dir), "folder_digest": digest}, "only with params.allow_cloud true")):
            with self.subTest(params=params):
                status, answer = self.submit("Ana", **params)
                self.assertNotEqual(200, status, answer)
                self.assertIn(phrase, self.words(answer))
                self.nothing_was_made()
        status, answer = self.submit("Ana", request="Tidy the notes", folder_digest=digest)
        self.assertNotEqual(200, status, answer)
        self.assertEqual([], self.service.requests._all())
        status, answer = self.submit("Root", repository_id=REPOSITORY)      # a request that is not a folder's takes no digest when allowing cloud either
        self.assertEqual(200, status, answer)
        other = answer["result"]["request_id"]
        status, body = self.intent("request.allow_cloud", other, {"folder_digest": digest}, who="Root")
        self.assertNotEqual(200, status, body)
        self.assertIn("only with a request for work on a folder", self.words(body))

    def test_an_administrator_cannot_choose_cloud_for_another_persons_folder_request_and_cloud_grant_still_refuses_it(self) -> None:
        self.plain_folder()
        digest = self.digest()
        status, answer = self.submit("Root", folder=str(self.ana_dir), allow_cloud=True, folder_digest=digest)
        self.assertNotEqual(200, status, answer)
        self.nothing_was_made()
        request_id, _view = self.asked()
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=request.allow_cloud&target={request_id}", self.tokens_by_name["Root"])
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope("request.allow_cloud", request_id, {"folder_digest": digest}, idempotency_key="ui-root-1", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.tokens_by_name["Root"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("ask", self.words(body).lower())
        status, _h, body = self.get(f"/api/v1/intents/precondition?type=request.allow_cloud&target={request_id}", self.tokens_by_name["Bob"])      # another person cannot even read it
        self.assertEqual(403, status, body)
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM request_cloud_events WHERE choice='ALLOW'"))
        self.confirm_it(self.view(request_id))
        before = self.db.query("SELECT repository_id,action FROM repository_cloud_events ORDER BY event_id")
        with self.assertRaises(CloudAccessError):
            self.service.admin.cloud.grant([self.folder_id], actor="test")
        self.assertEqual(before, self.db.query("SELECT repository_id,action FROM repository_cloud_events ORDER BY event_id"))
        params = {"repositories": [self.folder_id]}      # the intent route as well, as the workstation sends it: refused, and nothing is granted
        envelope = self.service.new_envelope("cloud.grant", "cloud", params, idempotency_key="ui-grant-1", precondition_digest=self.service.precondition_digest("cloud.grant", "cloud", params))
        outcome = self.service.submit(self.local, envelope)
        self.assertNotEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(before, self.db.query("SELECT repository_id,action FROM repository_cloud_events ORDER BY event_id"))

    def test_the_transport_without_a_sandbox_refuses_cloud_for_a_folder_at_both_doors(self) -> None:
        self.plain_folder()
        digest = self.digest()
        local_id, _view = self.asked()
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
        status, answer = self.submit("Ana", folder=str(self.ana_dir), allow_cloud=True, folder_digest=digest)
        self.assertNotEqual(200, status, answer)
        self.assertIn("without the sandbox", self.words(answer))
        self.assertEqual([local_id], [item["request_id"] for item in self.service.requests._all()])
        status, body = self.intent("request.allow_cloud", local_id, {"folder_digest": digest})
        self.assertNotEqual(200, status, body)
        self.assertIn("without the sandbox", self.words(body))
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(local_id))
        status, answer = self.submit("Ana", folder=str(self.ana_dir))      # keeping the folder local still works on that transport
        self.assertEqual(200, status, answer)


class WhatALinkReaches(CloudWorld):
    def test_the_view_an_agent_works_in_holds_no_committed_link_to_a_file_or_a_folder_outside(self) -> None:
        outside = Path(self.temp.name).resolve() / "outside"
        (outside / "inner").mkdir(parents=True)
        (outside / "secret.txt").write_bytes(b"not for any agent\n")
        (outside / "inner" / "deeper.txt").write_bytes(b"nor this\n")
        self.git_folder()
        os.symlink(outside / "secret.txt", self.ana_dir / "shortcut")
        os.symlink(outside / "inner", self.ana_dir / "shortcut-folder")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, "commit", "-q", "-m", "links")
        check = self.checked()
        self.assertEqual({"shortcut", "shortcut-folder"}, {item["name"] for item in check["links_named"]})
        self.confirm_it(self.asked(allow_cloud=True, folder_digest=check["digest"])[1])
        managed = self.managed()
        self.assertTrue((managed / "shortcut").is_symlink())      # the import keeps the links as links, holding their target's path text
        self.assertEqual(str(outside / "secret.txt"), os.readlink(managed / "shortcut"))
        for scope in (["**"], ["shortcut", "shortcut-folder", "shortcut-folder/deeper.txt"], ["notes.md", "src/**", "shortcut", "shortcut-folder/**"]):
            with self.subTest(scope=scope):
                selected = {relative for _path, relative in select_view_files(managed, scope)}
                self.assertNotIn("shortcut", selected)
                self.assertFalse({name for name in selected if name.startswith("shortcut-folder")})
                self.assertNotIn("secret.txt", {Path(name).name for name in selected})
                self.assertNotIn("deeper.txt", {Path(name).name for name in selected})
        self.assertEqual({"notes.md", "src/app.txt"}, {relative for _path, relative in select_view_files(managed, ["**"])})


class HeldForAttachments(CloudWorld):
    """A folder request held for the choice about its attachments is answered on its decision card; cloud reading needs the check's digest, which the card cannot send."""

    def held(self) -> str:
        self.plain_folder()
        with mock.patch.object(type(self.service.requests.documents), "needs_reading", return_value={"pictures": 1, "unread": 0}):
            request_id, view = self.asked()
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", view["state"], view)
        return request_id

    def card(self, request_id: str) -> dict:
        with mock.patch.object(self.service, "_analysis_options", return_value={"cloud": "on", "route": True}):      # (cloud is on with a route, so only the folder keeps cloud off the card)
            self.service.project_projector.run_once()
        rows = self.db.query("SELECT decision_id,prompt,recommended_json,alternative_json,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state "
                             "FROM decisions d WHERE source='cloud_analysis' AND source_ref=?", (request_id,))
        self.assertEqual(1, len(rows))
        return dict(rows[0])

    def decision_state(self, decision_id: str) -> str:
        return str(self.db.query("SELECT state FROM decision_events WHERE decision_id=? ORDER BY event_id DESC LIMIT 1", (decision_id,))[0]["state"])

    def answer(self, decision_id: str, choice: str, who: str = "Ana") -> tuple[int, dict]:
        return self.intent("decision.answer", decision_id, {"choice": choice}, who)

    def still_held(self, request_id: str, decision_id: str) -> None:
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.view(request_id)["state"])
        self.assertEqual("PENDING", self.decision_state(decision_id))
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))
        self.no_import()

    def test_the_owners_card_never_offers_cloud_and_says_to_run_the_check(self) -> None:
        card = self.card(self.held())
        self.assertIsNone(card["recommended_json"])
        self.assertIn("run the check on the folder", card["prompt"])
        self.assertEqual(1, card["prompt"].count("sends nothing to the cloud"))   # FC-37.13c6: said once
        self.assertIsNotNone(card["alternative_json"])

    def test_the_owner_continues_without_analysis_and_the_request_plans_locally_with_nothing_sent(self) -> None:
        request_id = self.held()
        decision_id = self.card(request_id)["decision_id"]
        status, body = self.answer(decision_id, "alternative")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("request.continue_without_analysis", body["result"]["applied"])
        self.assertEqual("APPLIED", self.decision_state(decision_id))
        after = self.view(request_id)
        self.assertEqual("PLAN_READY", after["state"], after)
        self.assertEqual([(self.folder_id, "LOCAL", 0)], self.receipts(request_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM request_cloud_events WHERE choice='ALLOW'"))
        self.assertIsNone(self.service.requests._load(request_id).get("folder_digest"))

    def test_choosing_the_recommended_answer_on_a_folder_card_is_refused_and_changes_nothing(self) -> None:
        request_id = self.held()
        decision_id = self.card(request_id)["decision_id"]
        status, body = self.answer(decision_id, "recommended")
        self.assertNotEqual(200, status, body)
        self.assertIn("no such option", self.words(body))
        self.still_held(request_id, decision_id)

    def test_an_administrator_cannot_answer_another_persons_held_folder_request_and_the_owner_then_can(self) -> None:
        request_id = self.held()
        decision_id = self.card(request_id)["decision_id"]
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={decision_id}", self.tokens_by_name["Root"])
        self.assertEqual(200, status, reading)      # (reading it is open; answering it is what is judged)
        status, _h, mine = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={decision_id}", self.tokens_by_name["Ana"])
        self.assertEqual(200, status, mine)
        envelope = self.service.new_envelope("decision.answer", decision_id, {"choice": "alternative"}, idempotency_key="ui-root-held", precondition_digest=mine["precondition_digest"])
        status, _h, body = self.post(envelope, self.tokens_by_name["Root"])
        self.assertEqual(403, status, body)
        self.assertNotIn("no longer known", self.words(body))
        self.assertIn("ana", self.words(body).lower())
        self.still_held(request_id, decision_id)
        root = self.tokens.authenticate("Bearer " + self.tokens_by_name["Root"])
        with self.assertRaises(WorkProjectError) as caught:      # (judged again as it runs)
            self.service._x_decision_answer(root, decision_id, {"choice": "alternative", "text": None})
        self.assertNotIn("no longer known", str(caught.exception))
        self.still_held(request_id, decision_id)
        status, body = self.answer(decision_id, "alternative")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])

    def test_the_owner_after_the_folder_left_the_writable_list_is_refused_and_nothing_moves(self) -> None:
        request_id = self.held()
        decision_id = self.card(request_id)["decision_id"]
        self.controller.settings = replace(self.controller.settings, writable_folders=(self.folders[1],))
        status, body = self.answer(decision_id, "alternative")
        self.assertNotEqual(200, status, body)
        self.assertNotIn("no longer known", self.words(body))
        self.assertIn("writable", self.words(body).lower())
        self.still_held(request_id, decision_id)

    def test_the_cloud_way_still_works_from_the_hold_with_the_digest_of_the_check_and_settles_the_card(self) -> None:
        request_id = self.held()
        decision_id = self.card(request_id)["decision_id"]
        status, body = self.intent("request.allow_cloud", request_id, {"folder_digest": self.digest()})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([(self.folder_id, "LOCAL", 0), (self.folder_id, "ALLOW", 1)], self.receipts(request_id))
        self.card_settled(decision_id)

    def card_settled(self, decision_id: str) -> None:
        self.service.project_projector.run_once()
        self.assertEqual("SUPERSEDED", self.decision_state(decision_id))
