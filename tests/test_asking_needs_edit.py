"""Stage 17b.3b (D-042, F-091): asking for work in an existing project needs at least the edit level on it.

A project nobody shared with the asker is refused plainly, for a direct intent, for the page's request, for switching a request into another project and for a corrected plan; a new
project stays open to anyone signed in; a question keeps its rule; before the first account exists the interim rule (D-032) is unchanged.  Everything runs over HTTP with tokens, as the
dashboard sends it, against a throwaway controller root and real Git.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import request_authority
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_request_flow import RequestWorld, sorted_as

SECOND = "acme/second"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AskingWorld(RequestWorld):
    EXTRA_REPOSITORIES = (SECOND,)

    def make_people(self) -> dict[str, str]:
        """Root (admin), Alice (owns REPOSITORY), Bob (operator with nothing), Dana (read), Erin (edit) on REPOSITORY."""
        tokens = {}
        for device in ("root-phone", "alice-phone", "bob-phone", "dana-phone", "erin-phone"):
            tokens[device], _ = self.token_principal(device, "human", *ACTION_SCOPES)
        accounts = self.service.accounts
        for name, role in (("Root", "admin"), ("Alice", "operator"), ("Bob", "operator"), ("Dana", "operator"), ("Erin", "operator")):
            accounts.create(name, role, actor="test")
        for device, name in (("root-phone", "Root"), ("alice-phone", "Alice"), ("bob-phone", "Bob"), ("dana-phone", "Dana"), ("erin-phone", "Erin")):
            accounts.attach(device, name, actor="test")
        accounts.set_owner(REPOSITORY, "Alice", actor="test")
        accounts.grant(REPOSITORY, "Dana", "read", actor="test")
        accounts.grant(REPOSITORY, "Erin", "edit", actor="test")
        return tokens

    def submit(self, text: str, token: str | None, **params: object) -> tuple[int, dict]:
        status, _h, body = self.act("work.submit", "work", {"request": text, "risk": "LOW", **params}, token)
        return status, body

    def nothing_was_created(self) -> None:
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], self.service.requests._all())


class EditAccessIsNotOwnershipTests(AskingWorld):
    def test_asking_with_edit_access_in_a_project_nobody_owns_makes_nobody_the_owner_and_shares_nothing(self) -> None:
        """B-X1: Erin has edit on a project nobody asked in; her first request must not make her its owner (approve, share, cloud grants)."""
        tokens = self.make_people()
        self.accounts_service = self.service.accounts
        self.accounts_service.grant(SECOND, "Erin", "edit", actor="test")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.submit("Tidy the docs", tokens["erin-phone"], kind="WORK", repository_id=SECOND)
        self.assertEqual(200, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM project_owners WHERE project_id=?", (SECOND,)))
        params = {"to": "Bob", "level": "approve"}
        principal = self.tokens.authenticate("Bearer " + tokens["erin-phone"])
        digest = self.service.precondition_digest("share.grant", SECOND, params, principal=principal)
        envelope = self.service.new_envelope("share.grant", SECOND, params, idempotency_key="erin-share-1", precondition_digest=digest)
        status, _h, body = self.post(envelope, tokens["erin-phone"])
        self.assertEqual((422, "FAILED"), (status, body.get("outcome")), body)
        self.assertIn("Only a project's owner or an administrator can share it", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM project_grants WHERE project_id=? AND level='approve'", (SECOND,)))
        self.assertEqual([], self.db.query("SELECT * FROM project_owners WHERE project_id=?", (SECOND,)), "asking again changes nothing")


class DirectSubmitTests(AskingWorld):
    def test_a_project_nobody_shared_cannot_be_asked_for_work_and_the_refusal_says_who_can_help(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Tidy the docs", tokens["bob-phone"], kind="WORK", repository_id=REPOSITORY)
        self.assertEqual(403, status, body)
        self.assertEqual("forbidden", body["error"])
        message = body["message"]
        self.assertIn(f"'{REPOSITORY}'", message)
        self.assertIn("edit access", message)
        self.assertIn("owner or an administrator", message)
        self.nothing_was_created()
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE event_type='INTENT_REFUSED' AND reason LIKE ?", ("%cannot ask for work%",)))   # audited like any refused intent

    def test_read_is_not_enough_but_edit_the_owner_and_an_administrator_may_ask(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Tidy the docs", tokens["dana-phone"], kind="WORK", repository_id=REPOSITORY)
        self.assertEqual(403, status, body)
        self.assertIn("edit access", body["message"])
        self.nothing_was_created()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            for device in ("erin-phone", "alice-phone", "root-phone"):
                status, body = self.submit(f"Tidy the docs for {device}", tokens[device], kind="WORK", repository_id=REPOSITORY)
                self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), (device, body))

    def test_the_default_kind_is_work_and_is_judged_the_same_way(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Tidy the docs", tokens["bob-phone"], repository_id=REPOSITORY)
        self.assertEqual(403, status, body)
        self.nothing_was_created()

    def test_the_other_project_is_judged_on_its_own(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Tidy the docs", tokens["erin-phone"], kind="WORK", repository_id=SECOND)
        self.assertEqual(403, status, body)
        self.assertIn(f"'{SECOND}'", body["message"])
        self.nothing_was_created()

    def test_a_device_with_no_account_is_told_how_to_attach_it(self) -> None:
        tokens = self.make_people()
        stranger, _ = self.token_principal("carol-phone", "human", *ACTION_SCOPES)
        status, body = self.submit("Tidy the docs", stranger, kind="WORK", repository_id=REPOSITORY)
        self.assertEqual(403, status, body)
        self.assertIn("forgecommand account attach carol-phone --account", body["message"])
        self.nothing_was_created()

    def test_before_the_first_account_exists_the_interim_rule_is_unchanged(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.submit("Tidy the docs", None, kind="WORK", repository_id=REPOSITORY)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_new_project_stays_open_to_anyone_signed_in_who_then_owns_it(self) -> None:
        tokens = self.make_people()
        self.sort_content = sorted_as("WORK", new_project="my-notes")
        status, body = self.submit("Start a new project that keeps my notes", tokens["bob-phone"], kind="AUTO")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.get(f"/api/v1/requests/{body['result']['request_id']}", tokens["bob-phone"])[2]["request"]
        self.assertEqual(("PLAN_READY", "my-notes"), (view["state"], view["new_project"]), view)

    def test_a_question_keeps_its_rule(self) -> None:
        tokens = self.make_people()
        self.sort_content = sorted_as("QUESTION")
        status, body = self.submit("Why is the sky blue?", tokens["bob-phone"], kind="QUESTION", repository_id=REPOSITORY)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUESTION", body["result"]["kind"])


class QuestionsDoNotBorrowAnotherProjectsCloudGrantTests(AskingWorld):
    """S-X2: a question or a sort names a repository for the cloud decision only when the asker may read it; the sorter is told only of projects the asker may read."""

    def settle(self, request_id: str, token: str) -> dict:
        import time
        deadline = time.monotonic() + 15
        while True:
            view = self.get(f"/api/v1/requests/{request_id}", token)[2]["request"]
            if view["state"] not in {"SORTING", "ANSWERING"} or time.monotonic() > deadline:
                return view
            time.sleep(0.05)

    def test_a_question_about_a_project_the_asker_cannot_read_is_judged_as_one_about_no_project(self) -> None:
        from forgecommand.job_routes import JobRoutes
        tokens = self.make_people()
        self.sort_content = sorted_as("QUESTION")
        seen: list[str | None] = []
        real = JobRoutes.cloud_gate

        def spy(routes, repository_id, **kwargs):
            seen.append(repository_id)
            return real(routes, repository_id, **kwargs)
        with patch.object(JobRoutes, "cloud_gate", spy):
            status, body = self.submit("Why is the sky blue?", tokens["bob-phone"], kind="QUESTION", repository_id=REPOSITORY)      # Bob has no access to REPOSITORY
            self.settle(body["result"]["request_id"], tokens["bob-phone"])
            self.assertEqual([None], seen[-1:], "Bob's question did not ride on REPOSITORY's cloud decision")
            status, body = self.submit("Why is the grass green?", tokens["dana-phone"], kind="QUESTION", repository_id=REPOSITORY)    # Dana may read it
            self.settle(body["result"]["request_id"], tokens["dana-phone"])
            self.assertEqual([REPOSITORY], seen[-1:], "a reader's question is judged by the project it names")

    def test_the_sorter_is_told_only_of_the_projects_the_asker_may_read(self) -> None:
        from forgecommand.answer_model import AnswerModel
        tokens = self.make_people()
        self.sort_content = sorted_as("QUESTION")
        listed: list[list[str]] = []
        real = AnswerModel.sort

        def spy(model, text, repositories, **kwargs):
            listed.append(list(repositories))
            return real(model, text, repositories, **kwargs)
        with patch.object(AnswerModel, "sort", spy):
            status, body = self.submit("What is in the projects?", tokens["bob-phone"], kind="AUTO")      # Bob can read neither project
            self.settle(body["result"]["request_id"], tokens["bob-phone"])
            status, body = self.submit("What is in the projects?", tokens["dana-phone"], kind="AUTO")     # Dana can read REPOSITORY only
            self.settle(body["result"]["request_id"], tokens["dana-phone"])
            status, body = self.submit("What is in the projects?", tokens["root-phone"], kind="AUTO")     # an administrator reads both
            self.settle(body["result"]["request_id"], tokens["root-phone"])
        self.assertEqual([[], [REPOSITORY], sorted([REPOSITORY, SECOND])], listed)


class OtherWaysOfAskingTests(AskingWorld):
    def test_a_model_picked_project_is_judged_for_the_asker_and_the_request_says_so(self) -> None:
        tokens = self.make_people()
        self.sort_content = sorted_as("WORK", repository=SECOND)
        status, body = self.submit("Tidy the docs", tokens["bob-phone"], kind="AUTO", repository_id=SECOND)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        request_id = body["result"]["request_id"]
        view = self.get(f"/api/v1/requests/{request_id}", tokens["bob-phone"])[2]["request"]
        self.assertEqual("FAILED", view["state"], view)
        self.assertIn(f"'{SECOND}'", view["reason"])
        self.assertIn("edit access", view["reason"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertNotIn(SECOND, self.service.requests.first_askers())   # a refused request never makes its asker the project's first asker, and so its owner
        self.assertFalse(self.service.requests.authority().viewer("bob-phone", is_local=False, is_human=True).owns(SECOND))

    def test_switching_a_request_into_a_project_needs_edit_there(self) -> None:
        tokens = self.make_people()
        self.sort_content = sorted_as("QUESTION")
        status, body = self.submit("Why is the sky blue?", tokens["erin-phone"], kind="QUESTION", repository_id=REPOSITORY)
        request_id = body["result"]["request_id"]
        self.service.accounts.grant(SECOND, "Erin", "read", actor="test")
        status, _h, answer = self.act("request.switch_kind", request_id, {"kind": "WORK", "repository_id": SECOND}, tokens["erin-phone"])
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertIn(f"'{SECOND}'", answer["error"]["message"])
        view = self.get(f"/api/v1/requests/{request_id}", tokens["erin-phone"])[2]["request"]
        self.assertEqual(("QUESTION", REPOSITORY), (view["kind"], view["repository_id"]), view)   # nothing about the request changed
        self.assertEqual((4, 0, 0), self.counts())
        # The refused request did not make Erin the first asker (and so the owner) of the other project.
        self.assertNotIn(SECOND, self.service.requests.first_askers())

    def test_a_corrected_plan_is_new_work_to_ask_for(self) -> None:
        tokens = self.make_people()
        flow = self.service.requests
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.submit("Tidy the docs", tokens["erin-phone"], kind="WORK", repository_id=REPOSITORY)
            request_id = body["result"]["request_id"]
            view = self.get(f"/api/v1/requests/{request_id}", tokens["erin-phone"])[2]["request"]
            status, _h, body = self.act("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]}, tokens["alice-phone"])
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.get(f"/api/v1/requests/{request_id}", tokens["erin-phone"])[2]["request"]
        task_id = view["tasks"][0]["task_id"]
        # Erin's edit access is taken away: the request is still hers, but asking for a corrected plan is asking for new work.
        self.service.accounts.revoke(REPOSITORY, "Erin", actor="test")
        with self.assertRaises(Exception) as caught:
            flow.replan(request_id, "erin-phone", False, task_id, ["Plan again."], actor="test", automatic=False, human=True)
        self.assertIn("edit access", str(caught.exception))
        self.assertEqual("CONFIRMED", flow._load(request_id)["state"])

    def test_the_viewer_rule_in_one_place(self) -> None:
        tokens = self.make_people()
        authority = self.service.requests.authority()
        bob = authority.viewer("bob-phone", is_local=False, is_human=True)
        erin = authority.viewer("erin-phone", is_local=False, is_human=True)
        root = authority.viewer("root-phone", is_local=False, is_human=True)
        local = authority.viewer("workstation", is_local=True, is_human=True)
        self.assertEqual([False, True, True, True], [bob.may_ask(REPOSITORY), erin.may_ask(REPOSITORY), root.may_ask(REPOSITORY), local.may_ask(REPOSITORY)])
        self.assertFalse(bob.may_ask(None))
        self.assertIn("edit access", request_authority.ask_refusal(bob, REPOSITORY))


if __name__ == "__main__":
    unittest.main()
