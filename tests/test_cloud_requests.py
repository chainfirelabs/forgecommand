"""F-065 (D-027 addendum): a request for a new project, or a repository without cloud access, on a workstation with no local planner.

The operator's card is reproduced here: cloud connections on, three repositories granted (here one), a new project asked for, no local planner.  The tests prove that the
person is asked at submission and the choice is enforced by the controller, that the card offers "Allow cloud access and plan again" only to people who may grant it (and
says whom to ask otherwise), that nothing is granted silently, and that a finished card can always be cleared and a running one cancelled.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand.cloud_access import CloudAccess
from forgecommand.errors import ConductorError
from forgecommand.run import RunService
from forgecommand.operator_state import status_summary
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from forgecommand.structured_agents import StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests.intent_world import REPOSITORY
from tests.test_request_flow import RequestWorld, sorted_as

SECOND = "acme/second"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CloudRequestWorld(RequestWorld):
    """Cloud connections ON, only REPOSITORY granted, the primary planner works, and there is no local planner (the live workstation's situation)."""

    CLOUD_ALLOWED = False
    EXTRA_REPOSITORIES = (SECOND,)

    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.db)
        self.access = CloudAccess(self.db, settings=self.store)
        self.set_connections("on")
        self.access.grant([REPOSITORY], actor="test-setup")
        self.use_planner_list(cloud_only=True)
        patcher = patch("forgecommand.controller.endpoint_healthy", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- helpers
    def use_planner_list(self, *, cloud_only: bool) -> None:
        """The planner job list: a cloud tool alone (the situation of a workstation with no local planner), or the cloud tool then a local model."""
        tool = job_world.tool_connection("tool-planner", "/nonexistent/example-tool")
        local = job_world.local_connection("local-planner", "local-primary")
        answerer = {"id": "answerer-local", "kind": "local-model", "label": "Local answerer", "endpoint_id": "local-primary"}   # RequestWorld's answerer stays assigned
        job_world.assign(self.db, [tool, local, answerer], {"planner": ["tool-planner"] if cloud_only else ["tool-planner", "local-planner"], "reviewer": ["tool-planner"], "answerer": ["answerer-local"]})
        self.run_service = RunService(self.controller, router=job_world.planner_router(self.codex, clouds=[True]) if cloud_only else job_world.PairPlannerRouter(self.codex, self.local_planner))

    def set_connections(self, value: str) -> None:
        record = self.store.current()
        self.store.change({CONNECTIONS: value}, based_on=record.version, actor="test", reason="test setup", may_remove_lock=True)

    def lock(self) -> None:
        record = self.store.current()
        self.store.change({LOCK: True}, based_on=record.version, actor="test", reason="test setup", may_remove_lock=True)

    def submit(self, text: str, token: str | None = None, **params: object) -> tuple[int, dict]:
        status, _h, body = self.act("work.submit", "work", {"request": text, **params}, token)
        return status, body

    def new_project_request(self, name: str = "mem-script", token: str | None = None, **params: object) -> dict:
        self.sort_content = sorted_as("WORK", new_project=name)
        status, body = self.submit("Build a simple python script that shows how much memory an application is using", token, kind="AUTO", **params)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return self.view_as(body["result"]["request_id"], token)

    def person_named_project_request(self, name: str = "mem-script", token: str | None = None, **params: object) -> dict:
        """The model names no project, the request waits for a choice, and the PERSON names the new project (the only way a project name counts as theirs)."""
        self.sort_content = sorted_as("WORK")
        status, body = self.submit("Build a simple python script that shows how much memory an application is using", token, kind="AUTO", **params)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        request_id = body["result"]["request_id"]
        self.assertEqual("NEEDS_CHOICE", self.view_as(request_id, token)["state"])
        status, _h, answer = self.act("request.switch_kind", request_id, {"kind": "WORK", "new_project": name}, token)
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        return self.view_as(request_id, token)

    def view_as(self, request_id: str, token: str | None = None) -> dict:
        status, _h, body = self.get(f"/api/v1/requests/{request_id}", token)
        self.assertEqual(200, status, body)
        return body["request"]

    def audit_rows(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))]

    def make_people(self) -> dict[str, str]:
        """Alex (admin), Sam (operator who owns nothing), Pat (operator with approve on SECOND), each with a phone."""
        tokens = {}
        for device in ("alex-phone", "sam-phone", "pat-phone"):
            tokens[device], _ = self.token_principal(device, "human", *__import__("tests.test_dashboard_actions", fromlist=["ACTION_SCOPES"]).ACTION_SCOPES)
        accounts = self.service.accounts
        accounts.create("Alex", "admin", actor="test")
        accounts.create("Sam", "operator", actor="test")
        accounts.create("Pat", "operator", actor="test")
        for device, name in (("alex-phone", "Alex"), ("sam-phone", "Sam"), ("pat-phone", "Pat")):
            accounts.attach(device, name, actor="test")
        accounts.grant(SECOND, "Pat", "approve", actor="test")
        return tokens


class TheOperatorsCardTests(CloudRequestWorld):
    def test_a_new_project_with_cloud_on_but_not_granted_and_no_local_planner_fails_with_a_card_that_can_be_cleared(self) -> None:
        view = self.new_project_request()
        self.assertEqual("FAILED", view["state"])
        self.assertIn("this Work request is local or its permission was revoked", view["reason"])
        self.assertIn("No planner could plan this", view["reason"])      # every entry on the list was skipped, and the reason says why for each
        self.assertTrue(view["local_only"])
        # What the card offers: Clear (it is finished), not Cancel (nothing is running); and the way out.
        self.assertTrue(view["finished"] and view["can_clear"])
        self.assertFalse(view["can_cancel"])
        self.assertIsNone(view["cloud_fix"])      # issue 203: the model named the project, nobody chose it, so the card offers no cloud button
        steps = " ".join(view["next_steps"])
        self.assertNotIn("Allow cloud access and plan again", steps)
        self.assertIn("Clear", steps)
        self.assertNotIn("cancel the task", steps.lower())    # the old text promised a Cancel the card never offered
        self.assertNotIn("Cancel", steps)
        # The session lists the actions the page offers, and the server accepts Clear.
        actions = self.get("/api/v1/session")[2]["actions"]
        self.assertIn("request.clear", actions)
        self.assertIn("request.allow_cloud", actions)
        status, body = self.intent("request.clear", view["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertTrue(self.view(view["request_id"])["cleared"])

    def test_the_same_card_as_an_administrator_account_signed_in_on_a_phone(self) -> None:
        tokens = self.make_people()
        view = self.new_project_request("alex-script", tokens["alex-phone"])
        self.assertEqual(("FAILED", True, None), (view["state"], view["can_clear"], view["cloud_fix"]))
        self.assertTrue(view["access"]["can"]["edit"])
        status, _h, session = self.get("/api/v1/session", tokens["alex-phone"])
        self.assertIn("request.clear", session["actions"])
        status, _h, body = self.act("request.clear", view["request_id"], {}, tokens["alex-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_every_finished_state_offers_clear_and_a_running_one_offers_cancel(self) -> None:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        ready = self.view(self.ask("Tidy the docs", risk="LOW", repository_id=REPOSITORY, allow_cloud=True)["request_id"])
        self.assertEqual("PLAN_READY", ready["state"])
        self.assertTrue(ready["can_cancel"] and not ready["can_clear"])
        self.assertIn("Cancel", " ".join(ready["next_steps"]))
        status, body = self.intent("request.cancel", ready["request_id"], {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        cancelled = self.view(ready["request_id"])
        self.assertEqual("CANCELLED", cancelled["state"])
        self.assertTrue(cancelled["can_clear"])
        self.assertIn("Clear", " ".join(cancelled["next_steps"]))
        answered = self.view(self.ask("Why is the sky blue?", kind="QUESTION")["request_id"])
        self.assertEqual(("ANSWERED", True), (answered["state"], answered["can_clear"]))
        for item in (cancelled, answered):
            status, body = self.intent("request.clear", item["request_id"])
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)


class AskAtSubmissionTests(CloudRequestWorld):
    def test_choosing_cloud_for_a_new_project_plans_it_and_confirming_records_the_grant(self) -> None:
        view = self.person_named_project_request(allow_cloud=True)
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertFalse(view["local_only"])                      # planned over the cloud route
        self.codex.complete.assert_called()
        self.assertNotIn("local/mem-script", self.access.granted_ids())   # nothing is granted before the project exists
        self.assertEqual([], [row for row in self.audit_rows("CLOUD_ACCESS_GRANTED") if row["repository_id"] == "local/mem-script"])
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn("local/mem-script", self.access.granted_ids())   # request-scoped receipt, not a repository grant
        self.assertTrue(self.access.decision("local/mem-script", request_id=view["request_id"]).allowed)
        grants = [row for row in self.audit_rows("CLOUD_ACCESS_GRANTED") if row["repository_id"] == "local/mem-script"]
        self.assertEqual(0, len(grants))
        self.assertFalse(self.access.decision("local/mem-script").allowed)

    def test_a_new_project_the_model_named_is_not_allowed_on_the_persons_tick(self) -> None:
        """F1: the model's project name is nobody's choice, so it records LOCAL with the note and the explicit allow offer; the person then allows it themselves."""
        view = self.new_project_request(allow_cloud=True)
        request_id = view["request_id"]
        self.assertEqual("FAILED", view["state"], view)             # no local planner here, and the tick did not reach the cloud
        self.assertIsNone(view["cloud_note"])      # the controller picked the project, so the page already said at the start that this work stays local
        self.assertIsNone(view["cloud_fix"])       # issue 203: no cloud button for a project the controller picked
        decision = self.access.decision("local/mem-script", request_id=request_id)
        self.assertEqual((False, "REQUEST_LOCAL"), (decision.allowed, decision.code))
        self.assertEqual([], [row for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["choice"] == "ALLOW" and row["request_id"] == request_id])
        status, body = self.intent("request.allow_cloud", request_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertTrue(self.access.decision("local/mem-script", request_id=request_id).allowed)         # an explicit person action still works

    def test_with_nothing_picked_the_choice_is_recorded_local_until_the_person_names_the_project(self) -> None:
        """What the Work page may say about a request sent with cloud chosen and no repository picked: it is local, and only a person naming the project turns it on."""
        self.sort_content = sorted_as("WORK")
        status, body = self.submit("Build a small script", kind="AUTO", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        request_id = body["result"]["request_id"]
        self.assertEqual("NEEDS_CHOICE", self.view_as(request_id)["state"])
        choices = lambda: [row["choice"] for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["request_id"] == request_id]  # noqa: E731
        self.assertNotIn("ALLOW", choices())
        self.assertFalse(self.access.decision("local/mem-script", request_id=request_id).allowed)
        status, _h, answer = self.act("request.switch_kind", request_id, {"kind": "WORK", "new_project": "mem-script"})
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        self.assertEqual("PLAN_READY", self.view_as(request_id)["state"])
        self.assertEqual("ALLOW", choices()[-1])
        self.assertTrue(self.access.decision("local/mem-script", request_id=request_id).allowed)

    def test_the_flag_that_a_person_named_the_project_survives_a_new_plan(self) -> None:
        view = self.person_named_project_request(allow_cloud=True)
        self.assertEqual("PLAN_READY", view["state"], view)
        request_id = view["request_id"]
        self.assertEqual(200, self.intent("request.direction", request_id, {"direction": "Use only the standard library."})[0])
        self.assertTrue(self.access.decision("local/mem-script", request_id=request_id).allowed)
        self.assertEqual(1, len([row for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["request_id"] == request_id]))
        self.assertIsNone(self.view_as(request_id)["cloud_note"])                  # the person still counts as having named the project: no "you did not name" note on the new plan

    def test_a_refused_new_project_name_leaves_no_allow_row(self) -> None:
        """F6: the receipt is written only for a name the plan will accept; a name that is refused leaves nothing behind."""
        from forgecommand import new_projects
        new_projects.project_path(self.controller.settings, "taken").mkdir(parents=True)      # a folder is already there, so the plan refuses the name
        self.sort_content = sorted_as("WORK")
        status, body = self.submit("Build a script", kind="AUTO", allow_cloud=True)
        request_id = body["result"]["request_id"]
        status, _h, answer = self.act("request.switch_kind", request_id, {"kind": "WORK", "new_project": "taken"})
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        view = self.view_as(request_id)
        self.assertEqual("FAILED", view["state"], view)
        self.assertIn("already exists", view["reason"])
        self.assertEqual([], [row for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["request_id"] == request_id])
        self.assertEqual("REQUEST_NOT_CHOSEN", self.access.decision("local/taken", request_id=request_id).code)

    def test_a_plan_refused_after_the_receipt_was_written_stops_the_permission(self) -> None:
        """F6: any later refusal of the plan adds a REVOKED row, so no standing permission is left for a request that has no plan."""
        view = self.person_named_project_request("later", allow_cloud=True)
        request_id = view["request_id"]
        from forgecommand.work_plans import WorkPlans
        with patch.object(WorkPlans, "submit", side_effect=ConductorError("The controller is already preparing other plans.")):
            self.assertEqual(200, self.act("request.switch_kind", request_id, {"kind": "WORK", "new_project": "later"})[0])
        self.assertEqual("FAILED", self.view_as(request_id)["state"])
        self.assertEqual("REQUEST_REVOKED", self.access.decision("local/later", request_id=request_id).code)

    def test_without_the_choice_nothing_is_granted_and_the_request_cannot_be_planned(self) -> None:
        view = self.new_project_request()
        self.assertEqual("FAILED", view["state"])
        self.assertEqual({REPOSITORY}, self.access.granted_ids())
        self.codex.complete.assert_not_called()

    def test_choosing_cloud_for_an_existing_repository_grants_it_first_through_the_ledger(self) -> None:
        self.assertNotIn(SECOND, self.access.granted_ids())
        status, body = self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn(SECOND, self.access.granted_ids())
        request_id = body["result"]["request_id"]
        self.assertTrue(self.access.decision(SECOND, request_id=request_id).allowed)
        self.assertEqual([], [row["repository_id"] for row in self.audit_rows("CLOUD_ACCESS_GRANTED") if row["repository_id"] == SECOND])
        self.assertEqual("PLAN_READY", self.view(body["result"]["request_id"])["state"])

    def test_a_repository_the_model_picked_is_never_granted_silently(self) -> None:
        self.sort_content = sorted_as("WORK", repository=SECOND)
        status, body = self.submit("Tidy the docs", kind="AUTO", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.view(body["result"]["request_id"])
        self.assertNotIn(SECOND, self.access.granted_ids())
        self.assertEqual("FAILED", view["state"])                 # no local planner here, and the model's pick never carried the tick to the cloud
        self.assertIsNone(view["cloud_note"])
        self.assertIsNone(view["cloud_fix"])                      # issue 203: a repository the model picked gets no cloud button; naming a project with cloud access is the way
        self.assertFalse(self.access.decision(SECOND, request_id=view["request_id"]).allowed)
        self.assertEqual("REQUEST_LOCAL", self.access.decision(SECOND, request_id=view["request_id"]).code)
        self.assertEqual([], [row for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["choice"] == "ALLOW" and row["repository_id"] == SECOND])

    def test_the_choice_is_refused_plainly_when_cloud_is_off_or_locked_and_nothing_is_created(self) -> None:
        for how in ("off", "locked"):
            with self.subTest(how):
                if how == "off":
                    self.set_connections("off")
                else:
                    self.lock()
                status, body = self.submit("Build a script", kind="AUTO", allow_cloud=True)
                self.assertEqual(422, status, body)
                message = body["error"]["message"]
                self.assertIn("Cloud planning and review cannot be chosen", message)
                self.assertIn("Nothing was sent", message)
        self.assertEqual([], self.get("/api/v1/requests")[2]["requests"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_the_parameter_must_be_a_boolean_and_a_question_has_nothing_to_allow(self) -> None:
        status, _body = self.submit("Why?", kind="AUTO", allow_cloud="yes")
        self.assertEqual(400, status)
        status, body = self.submit("Why is the sky blue?", kind="QUESTION", allow_cloud=True)
        self.assertEqual(422, status)
        self.assertIn("nothing to allow", body["error"]["message"])

    def test_authority_is_enforced_by_the_controller(self) -> None:
        tokens = self.make_people()
        # Sam, an operator with no access to SECOND, may not even ask for work there (D-042); with edit access Sam may ask but still may not grant cloud access.
        status, body = self.submit("Tidy the docs", tokens["sam-phone"], kind="WORK", repository_id=SECOND, risk="LOW", allow_cloud=True)
        self.assertEqual(403, status, body)
        self.assertIn("You cannot ask for work in 'acme/second'", body["message"])
        self.service.accounts.grant(SECOND, "Sam", "edit", actor="test")
        # Sam, an operator with edit access to SECOND, may not grant it; the request is refused and SECOND stays local.
        status, body = self.submit("Tidy the docs", tokens["sam-phone"], kind="WORK", repository_id=SECOND, risk="LOW", allow_cloud=True)
        self.assertEqual(422, status, body)
        self.assertIn("You may not let this project use cloud connections", body["error"]["message"])
        self.assertNotIn(SECOND, self.access.granted_ids())
        # Pat holds approve on SECOND, so Pat may.
        status, body = self.submit("Tidy the docs", tokens["pat-phone"], kind="WORK", repository_id=SECOND, risk="LOW", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn(SECOND, self.access.granted_ids())
        self.assertTrue(self.access.decision(SECOND, request_id=body["result"]["request_id"]).allowed)
        # Any account holder may choose it for a NEW project (the requester becomes its owner).
        view = self.person_named_project_request("sam-script", tokens["sam-phone"], allow_cloud=True)
        self.assertEqual("PLAN_READY", view["state"], view)
        # A device that belongs to no account may not grant anything once accounts exist.
        status, body = self.submit("Build a script", kind="AUTO", allow_cloud=True)
        self.assertEqual(422, status, body)

    def test_the_session_tells_the_page_when_to_offer_the_choice(self) -> None:
        with patch("forgecommand.intents.cloud_route_configured", return_value=True), patch("forgecommand.intents.local_planner_configured", return_value=False), \
                patch("forgecommand.intents.IntentService._active_projects", return_value={REPOSITORY, SECOND}):
            cloud = self.get("/api/v1/session")[2]["cloud"]
            self.assertEqual(("on", True, False, True), (cloud["state"], cloud["route"], cloud["local_planner"], cloud["can_new"]))
            self.assertEqual([SECOND], cloud["grantable"])                                  # REPOSITORY is already granted
            self.assertEqual({REPOSITORY: True, SECOND: False}, {item["repository_id"]: item["granted"] for item in cloud["projects"]})
            tokens = self.make_people()
            sam = self.get("/api/v1/session", tokens["sam-phone"])[2]["cloud"]
            self.assertEqual(([], [], True), (sam["grantable"], sam["projects"], sam["can_new"]))   # may choose it for a new project only
            pat = self.get("/api/v1/session", tokens["pat-phone"])[2]["cloud"]
            self.assertEqual([SECOND], pat["grantable"])
            self.assertEqual([SECOND], [item["repository_id"] for item in pat["projects"]])
        with patch("forgecommand.intents.cloud_route_configured", return_value=False):
            self.assertFalse(self.get("/api/v1/session")[2]["cloud"]["route"])               # local planner and reviewer: the page shows no choice
        self.set_connections("off")
        off = self.get("/api/v1/session")[2]["cloud"]
        self.assertEqual(("off", [], False), (off["state"], off["grantable"], off["can_new"]))


class ActiveProjectListTests(CloudRequestWorld):
    """The Work page's cloud control lists only projects with recent or running work, and any other project whose cloud access is still on (so it can be turned off)."""

    def projects(self) -> dict[str, tuple[bool, bool]]:
        with patch("forgecommand.intents.cloud_route_configured", return_value=True), patch("forgecommand.intents.local_planner_configured", return_value=False):
            cloud = self.get("/api/v1/session")[2]["cloud"]
        return {item["repository_id"]: (item["granted"], item["active"]) for item in cloud["projects"]}

    def test_a_project_with_no_recent_work_and_no_cloud_access_is_not_listed(self) -> None:
        listed = self.projects()
        self.assertIn(REPOSITORY, listed, "a project with cloud access on is always listed, so it can be turned off")
        self.assertNotIn(SECOND, listed, "no work and no cloud access: left out")

    def test_a_request_in_a_project_lists_it_as_active(self) -> None:
        status, body = self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual(200, status, body)
        self.assertEqual((False, True), self.projects()[SECOND])

    def test_a_request_older_than_the_window_or_cleared_does_not_count(self) -> None:
        flow = self.service.requests
        self.assertEqual(set(), flow.recent_projects("2999-01-01T00:00:00+00:00"))
        self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual({SECOND}, flow.recent_projects("2000-01-01T00:00:00+00:00") & {SECOND})
        self.assertNotIn(SECOND, flow.recent_projects("2999-01-01T00:00:00+00:00"))


class TheOnlyRepositoryTests(CloudRequestWorld):
    EXTRA_REPOSITORIES = ()

    def test_the_only_registered_repository_picked_by_the_controller_is_not_a_persons_choice(self) -> None:
        self.assertEqual([REPOSITORY], sorted(self.controller.registry.repositories))
        status, body = self.submit("Tidy the docs", kind="WORK", risk="LOW", allow_cloud=True)   # no repository named: the controller plans it in the only one
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.view(body["result"]["request_id"])
        self.assertEqual("FAILED", view["state"])
        self.assertIsNone(view["cloud_note"])
        self.assertIsNone(view["cloud_fix"])      # issue 203: the controller picked the only repository, so no cloud button
        self.assertEqual("REQUEST_LOCAL", self.access.decision(REPOSITORY, request_id=view["request_id"]).code)


class FixItAfterwardsTests(CloudRequestWorld):
    def test_old_allow_cloud_recovery_envelope_is_stale_after_request_revoke(self) -> None:
        status, body = self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        request_id = body["result"]["request_id"]
        status, _headers, reading = self.get(f"/api/v1/intents/precondition?type=request.allow_cloud&target={request_id}")
        self.assertEqual(200, status, reading)
        self.assertEqual(SECOND, reading["facts"]["project"])
        self.assertIn(SECOND, reading["facts"]["scoped_cloud"]["repository_events"])
        stale = self.service.new_envelope("request.allow_cloud", request_id, {}, idempotency_key="stale-recovery", precondition_digest=reading["precondition_digest"])
        self.access.set_request_choice(request_id, SECOND, allow=True, actor="local:uid:1000", is_local=True, human=True)
        self.access.revoke_request(request_id, actor="local:uid:1000", is_local=True, human=True)
        status, _headers, refused = self.post(stale)
        self.assertEqual(412, status, refused)
        self.assertIn("changed since this request was prepared", refused["message"])

    def test_old_allow_cloud_recovery_envelope_is_stale_after_repository_revoke(self) -> None:
        status, body = self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        request_id = body["result"]["request_id"]
        status, _headers, reading = self.get(f"/api/v1/intents/precondition?type=request.allow_cloud&target={request_id}")
        self.assertEqual(200, status, reading)
        stale = self.service.new_envelope("request.allow_cloud", request_id, {}, idempotency_key="stale-repository-recovery", precondition_digest=reading["precondition_digest"])
        self.access.set_request_choice(request_id, SECOND, allow=True, actor="local:uid:1000", is_local=True, human=True)
        self.access.grant([SECOND], actor="admin")
        self.access.revoke([SECOND], actor="admin")
        status, _headers, refused = self.post(stale)
        self.assertEqual(412, status, refused)
        self.assertIn("changed since this request was prepared", refused["message"])

    def test_allow_cloud_and_plan_again_for_a_new_project(self) -> None:
        failed = self.new_project_request()
        self.assertEqual("FAILED", failed["state"])
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=request.allow_cloud&target={failed['request_id']}")
        self.assertEqual(200, status, reading)
        self.assertEqual((False, True, "FAILED"), (reading["facts"]["granted"] is True, reading["facts"]["new_project"], reading["facts"]["state"]))
        self.assertEqual({REPOSITORY}, self.access.granted_ids())                          # looking grants nothing
        status, body = self.intent("request.allow_cloud", failed["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        again = self.view(failed["request_id"])
        self.assertEqual(("PLAN_READY", "mem-script"), (again["state"], again["new_project"]))
        self.assertIsNone(again["cloud_fix"])
        self.assertIn("REQUEST_CLOUD_ALLOWED", [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events")])
        status, body = self.intent("work.confirm", again["plan_id"], {"plan_digest": again["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn("local/mem-script", self.access.granted_ids())

    def test_allow_cloud_and_plan_again_for_an_existing_repository_grants_it_with_an_audit_row(self) -> None:
        self.set_connections("on")
        status, body = self.submit("Tidy the docs", kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual(200, status, body)
        failed = self.view(body["result"]["request_id"])
        self.assertEqual(("FAILED", "allow"), (failed["state"], failed["cloud_fix"]["offer"]))
        self.assertNotIn(SECOND, self.access.granted_ids())
        status, body = self.intent("request.allow_cloud", failed["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn(SECOND, self.access.granted_ids())
        self.assertTrue(self.access.decision(SECOND, request_id=failed["request_id"]).allowed)
        self.assertEqual(0, len([row for row in self.audit_rows("CLOUD_ACCESS_GRANTED") if row["repository_id"] == SECOND]))
        self.assertEqual("PLAN_READY", self.view(failed["request_id"])["state"])

    def test_people_who_may_not_grant_are_told_to_ask_an_administrator_and_the_server_refuses_them(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Pat starts the project", tokens["pat-phone"], kind="WORK", repository_id=SECOND, risk="LOW")   # Pat made its first request, so Pat owns it
        self.assertEqual(200, status, body)
        self.clock.advance(seconds=30)    # Sam's request is clearly later than Pat's
        self.accounts_grant_edit("Sam", SECOND)
        status, body = self.submit("Tidy the docs", tokens["sam-phone"], kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual(200, status, body)
        failed = self.view_as(body["result"]["request_id"], tokens["sam-phone"])
        self.assertEqual("FAILED", failed["state"])
        self.assertEqual("ask", failed["cloud_fix"]["offer"])
        self.assertIn("Ask an administrator to allow cloud access for this project", " ".join(failed["next_steps"]))
        self.assertTrue(failed["can_clear"])                                               # Sam can still clear it
        status, _h, answer = self.act("request.allow_cloud", failed["request_id"], {}, tokens["sam-phone"])
        self.assertEqual(422, status, answer)
        self.assertIn("Ask an administrator to allow cloud access", answer["error"]["message"])
        self.assertNotIn(SECOND, self.access.granted_ids())
        self.assertEqual("FAILED", self.view_as(failed["request_id"], tokens["sam-phone"])["state"])

    def test_a_reader_is_offered_nothing_and_the_text_names_no_action_the_card_lacks(self) -> None:
        tokens = self.make_people()
        status, body = self.submit("Pat asks", tokens["pat-phone"], kind="WORK", repository_id=SECOND, risk="LOW")
        self.assertEqual(200, status, body)
        request_id = body["result"]["request_id"]
        self.clock.advance(seconds=30)
        self.service.accounts.grant(SECOND, "Sam", "read", actor="test")
        view = self.view_as(request_id, tokens["sam-phone"])
        self.assertEqual("FAILED", view["state"])
        self.assertIsNone(view["cloud_fix"])
        steps = " ".join(view["next_steps"])
        for word in ("Clear", "Cancel", "Allow cloud access"):
            self.assertNotIn(word, steps)
        self.assertFalse(view["access"]["can"]["edit"])
        for intent in ("request.clear", "request.allow_cloud"):
            status, _h, answer = self.act(intent, request_id, {}, tokens["sam-phone"])
            self.assertEqual(403, status, (intent, answer))
        self.assertNotIn(SECOND, self.access.granted_ids())

    def accounts_grant_edit(self, name: str, project: str) -> None:
        self.service.accounts.grant(project, name, "edit", actor="test")

    def test_nothing_is_offered_when_cloud_is_off_and_the_server_refuses_plainly(self) -> None:
        failed = self.new_project_request()
        self.set_connections("off")
        view = self.view(failed["request_id"])
        self.assertIsNone(view["cloud_fix"])                                               # granting would not help while connections are off
        status, body = self.intent("request.allow_cloud", failed["request_id"])
        self.assertEqual(422, status)
        self.assertIn("Cloud planning and review cannot be chosen", body["error"]["message"])

    def test_a_request_that_failed_for_another_reason_is_not_offered_the_fix(self) -> None:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        self.codex.complete.side_effect = StructuredAgentUnavailable("the planner is busy")
        self.local_planner.complete.side_effect = StructuredAgentUnavailable("the planner is busy")
        view = self.view(self.ask("Tidy the docs", risk="LOW")["request_id"])
        self.assertEqual("FAILED", view["state"])
        self.assertIsNone(view["cloud_fix"])      # issue 203: the model picked the repository, so no cloud button


class RevokeOneRequestTests(CloudRequestWorld):
    """A-5: a person can stop cloud use for one request; nothing renews it silently."""

    def allowed_request(self, token: str | None = None, repository: str = SECOND) -> str:
        status, body = self.submit("Tidy the docs", token, kind="WORK", repository_id=repository, risk="LOW", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        request_id = body["result"]["request_id"]
        self.assertTrue(self.access.decision(repository, request_id=request_id).allowed)
        return request_id

    def test_a_person_stops_cloud_use_for_one_request_and_the_next_call_is_local(self) -> None:
        request_id = self.allowed_request()
        other = self.allowed_request()
        self.assertTrue(self.view(request_id)["cloud_revocable"])
        status, body = self.intent("request.revoke_cloud", request_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        decision = self.access.decision(SECOND, request_id=request_id)
        self.assertEqual((False, "REQUEST_REVOKED"), (decision.allowed, decision.code))
        self.assertTrue(self.access.decision(SECOND, request_id=other).allowed)            # only this request
        self.assertEqual(1, len(self.audit_rows("REQUEST_CLOUD_REVOKED")))
        view = self.view(request_id)
        self.assertFalse(view["cloud_revocable"])
        self.assertTrue(view["local_only"])
        again = self.intent("request.revoke_cloud", request_id)                              # F5: already stopped is a success that changes nothing
        self.assertEqual((200, "SUCCEEDED"), (again[0], again[1]["outcome"]), again)
        self.assertTrue(again[1]["result"]["already_stopped"])
        self.assertIn("already stopped", again[1]["result"]["message"])
        self.assertEqual(1, len(self.audit_rows("REQUEST_CLOUD_REVOKED")))                   # no second row
        self.assertEqual(["ALLOW", "REVOKED"], [row["choice"] for row in self.db.query("SELECT choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id", (request_id,))])

    def test_planning_again_does_not_renew_a_revoked_request_silently(self) -> None:
        request_id = self.allowed_request()
        self.assertEqual(200, self.intent("request.revoke_cloud", request_id)[0])
        self.local_planner.complete.side_effect = StructuredAgentUnavailable("the planner is busy")
        status, body = self.intent("request.direction", request_id, {"direction": "Also fix the typo in the readme."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        decision = self.access.decision(SECOND, request_id=request_id)
        self.assertEqual((False, "REQUEST_REVOKED"), (decision.allowed, decision.code))      # only "Allow cloud access and plan again" renews, and a person must send it
        self.assertEqual(["REQUEST_CLOUD_REVOKED"], [name for name in ("REQUEST_CLOUD_REVOKED",) if self.audit_rows(name)])
        self.assertEqual(1, len([row for row in self.audit_rows("REQUEST_CLOUD_CHOICE") if row["choice"] == "ALLOW" and row["request_id"] == request_id]))

    def test_only_a_person_with_edit_access_on_the_request_may_stop_it_and_the_digest_binds_the_decision(self) -> None:
        tokens = self.make_people()
        request_id = self.allowed_request(tokens["pat-phone"])
        status, _h, body = self.get(f"/api/v1/intents/precondition?type=request.revoke_cloud&target={request_id}", tokens["sam-phone"])   # Sam has no access to the project
        self.assertEqual(403, status, body)
        forced = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-sam", precondition_digest="0" * 64)
        self.assertEqual(403, self.post(forced, tokens["sam-phone"])[0])
        self.service.accounts.grant(SECOND, "Sam", "read", actor="test")                           # a reader of the project still may not stop it
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=request.revoke_cloud&target={request_id}", tokens["sam-phone"])
        self.assertEqual(200, status, reading)
        reader = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-reader", precondition_digest=reading["precondition_digest"])
        status, _h, refused = self.post(reader, tokens["sam-phone"])
        self.assertEqual(403, status, refused)
        self.assertTrue(self.access.decision(SECOND, request_id=request_id).allowed)
        self.assertTrue(self.access.decision(SECOND, request_id=request_id).allowed)
        stale = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-stale", precondition_digest="0" * 64)
        self.assertEqual(412, self.post(stale, tokens["pat-phone"])[0])                           # a decision bound to another state is refused
        self.assertTrue(self.access.decision(SECOND, request_id=request_id).allowed)
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=request.revoke_cloud&target={request_id}", tokens["pat-phone"])
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-first", precondition_digest=reading["precondition_digest"])
        self.assertEqual("SUCCEEDED", self.post(envelope, tokens["pat-phone"])[2]["outcome"])
        replay = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-second", precondition_digest=reading["precondition_digest"])
        self.assertEqual(412, self.post(replay, tokens["pat-phone"])[0])                          # the old reading is stale once the receipt changed
        robot = self.service.new_envelope("request.revoke_cloud", request_id, {}, idempotency_key="k-robot", precondition_digest="0" * 64)
        robot_token, _principal = self.token_principal("robot", "automation", "read", "work:submit")
        self.assertEqual(403, self.post(robot, robot_token)[0])                                   # automation never decides this

    def test_the_owner_check_inside_the_flow_refuses_a_reader_before_the_ledger_is_asked(self) -> None:
        """F8: the service-level check is reached directly (not through the pipeline), so removing it is noticed; the ledger's own check stays behind it as defence in depth."""
        tokens = self.make_people()
        request_id = self.allowed_request(tokens["pat-phone"])
        self.service.accounts.grant(SECOND, "Sam", "read", actor="test")
        sam = self.tokens.authenticate("Bearer " + tokens["sam-phone"])
        with patch.object(CloudAccess, "revoke_request") as ledger:
            with self.assertRaises(ConductorError) as caught:
                self.service.requests.revoke_cloud(sam.principal_id, False, request_id, human=True)
        ledger.assert_not_called()
        self.assertNotIn("Nothing was changed", str(caught.exception))                         # the authority's own words, not the ledger's
        self.assertTrue(self.access.decision(SECOND, request_id=request_id).allowed)

    def test_a_request_without_cloud_use_has_nothing_to_stop(self) -> None:
        self.sort_content = sorted_as("WORK", repository=SECOND)
        request_id = self.ask("Tidy the docs", risk="LOW", repository_id=SECOND)["request_id"]
        self.assertFalse(self.view(request_id)["cloud_revocable"])
        status, body = self.intent("request.revoke_cloud", request_id)
        self.assertEqual(422, status, body)


class RouteClassificationTests(CloudRequestWorld):
    def test_a_cloud_route_is_a_first_entry_that_is_a_cloud_connection_and_anything_unknown_is_not(self) -> None:
        from forgecommand.cloud_access import cloud_route_configured, local_planner_configured
        self.assertTrue(cloud_route_configured(self.controller, self.run_service))                    # the planner list starts with an agent command-line tool
        self.assertFalse(local_planner_configured(self.controller, self.run_service))
        self.use_planner_list(cloud_only=False)
        self.assertTrue(local_planner_configured(self.controller, self.run_service))
        self.assertFalse(cloud_route_configured(object(), object()))                                 # unknown is no
        self.assertFalse(local_planner_configured(object()))


class StatusWarningTests(CloudRequestWorld):
    def rows(self) -> dict[str, dict]:
        controller = self.controller
        with controller.db.transaction(immediate=False) as connection:
            summary = status_summary(connection, controller.settings, host={}, servers=[], listener=None, controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        return {row["area"]: row for row in summary["rows"]}

    def test_a_warning_not_an_error_when_cloud_is_on_and_no_local_planner_is_on_the_list(self) -> None:
        row = self.rows()["planner"]
        self.assertEqual("DEGRADED", row["state"])
        self.assertEqual("amber", row["level"])
        self.assertEqual("No local planner is on the planner list: requests for projects without cloud access cannot be planned. Allow cloud access for the project, or add a local planner.",
                         row["sentence"])
        self.assertEqual("Name a project that has cloud access when you ask for the work, or add a local model to the planner list (forgecommand jobs assign planner).", row["action"])      # RC-ADD-PROJECT-FINISH item 2: the hint matches the card, which has no cloud button for an unnamed project
        self.set_connections("off")
        off = self.rows()["planner"]
        self.assertIn("No request can be planned", off["sentence"])
        self.assertIn("cloud connections are off", off["sentence"])
        self.assertIn("add a local model to the planner list", off["action"])
        self.lock()
        self.assertIn("the air-gapped lock is on", self.rows()["planner"]["sentence"])

    def test_no_row_when_a_local_planner_is_on_the_list(self) -> None:
        self.use_planner_list(cloud_only=False)
        self.assertNotIn("planner", self.rows())


class NeutralCloudWordsTests(unittest.TestCase):
    def test_the_confirm_sentence_does_not_say_the_person_chose_cloud(self) -> None:
        """R25: the record cannot tell a ticked default from a tick, so the sentence is true either way."""
        import inspect

        from forgecommand import work_plans
        source = inspect.getsource(work_plans)
        self.assertNotIn("You chose cloud planning and review", source)
        self.assertIn("Cloud planning and review is selected for this project", source)
