"""R23-HIGH-RISK-HOLD item 3a: an administrator's governed, audited release of a template-confirmed HIGH or CRITICAL plan (the intent ``plan.release_high_risk`` and ``forgecommand plan release-hold``).

The plan is held by a real template confirmation through ``job.submit`` (see ``test_high_risk_hold``); the release goes through the real intent service, and a real scheduling pass then runs.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import time
import unittest
from unittest.mock import patch

from forgecommand import intents, request_authority, step_up, task_holds
from forgecommand.cli import main
from forgecommand.database import utc_now
from forgecommand.intents import IntentPreconditionFailed
from forgecommand import accounts as acc
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_high_risk_hold import HighRiskWorld

INTENT = "plan.release_high_risk"
WHY = "Read the plan and the template; the change is the one we asked for"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReleaseWorld(HighRiskWorld):
    def held_plan(self, *, nodes: int = 2, risk: str = "HIGH") -> tuple[str, str]:
        """A job a template confirmed at ``risk``: ``(job_id, objective plan id)``."""
        self.node_count = nodes
        self.template_id = self.confirm_template(risk_ceiling=risk)
        job_id = self.job(risk=risk)
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        plan_id = str(self.db.query("SELECT objective_plan_id FROM request_plan_links WHERE request_id=?", (self.request_id(job_id),))[0][0])
        return job_id, plan_id

    def digest(self, plan_id: str, principal=None) -> str:
        return self.service.precondition_digest(INTENT, plan_id, {}, principal or self.local)

    def release(self, plan_id: str, *, principal=None, reason: str | None = WHY, digest: str | None = None) -> dict:
        params = {} if reason is None else {"reason": reason}
        who = principal or self.local
        return self.service.submit(who, self.service.new_envelope(INTENT, plan_id, params, precondition_digest=digest or self.digest(plan_id, who if who is self.local else None)))

    def newest(self, task_id: str) -> tuple[str, str, str]:
        row = self.db.query("SELECT kind,actor,intent_id FROM task_hold_events WHERE task_id=? ORDER BY event_id DESC LIMIT 1", (task_id,))[0]
        return str(row[0]), str(row[1]), str(row[2])

    def held_tasks(self, plan_id: str) -> list[str]:
        with self.db.transaction(immediate=False) as connection:
            return [item["task_id"] for item in task_holds.template_held_tasks(connection, plan_id)]

    def event_count(self) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])


class ReleaseIntentTests(ReleaseWorld):
    def test_the_intent_is_registered_human_only_admin_with_a_step_up_and_an_access_row(self) -> None:
        spec = self.service.specs[INTENT]
        self.assertTrue(spec.human_only)
        self.assertTrue(spec.admin)
        self.assertEqual("task:cancel", spec.scope)
        self.assertIn(INTENT, step_up.PURPOSES)
        self.assertIn(INTENT, intents.STEP_UP_INTENTS)
        self.assertEqual(("admin", None), request_authority.INTENT_ACCESS[INTENT])
        self.assertTrue(step_up.RULES[step_up.PLAN_RELEASE].target_ok("a" * 64))
        self.assertFalse(step_up.RULES[step_up.PLAN_RELEASE].target_ok("plan-1"))

    def test_automation_cannot_release_a_plan(self) -> None:
        _job, plan_id = self.held_plan()
        _token, robot_with_the_scope = self.token_principal("scoped-automation", "automation", "read", "task:cancel")
        before = self.event_count()
        for principal in (self.robot, robot_with_the_scope):      # (the first lacks the scope, the second holds it: a non-human never releases)
            with self.subTest(principal=principal.principal_id), self.assertRaises(intents.IntentForbidden):
                self.release(plan_id, principal=principal, digest=self.digest(plan_id))
        self.assertEqual(before, self.event_count())
        self.assertEqual(2, len(self.held_tasks(plan_id)))

    def test_a_person_with_a_token_and_no_admin_session_cannot_release_a_plan(self) -> None:
        _job, plan_id = self.held_plan()
        _token, person = self.token_principal("someone", "human", "read", "task:cancel")
        before = self.event_count()
        with self.assertRaises(intents.IntentForbidden):
            self.release(plan_id, principal=person, digest=self.digest(plan_id))
        self.assertEqual(before, self.event_count())
        self.assertEqual(2, len(self.held_tasks(plan_id)))

    def test_the_task_release_still_refuses_and_the_plan_release_is_the_way(self) -> None:
        _job, plan_id = self.held_plan()
        task_id = self.held_tasks(plan_id)[0]
        refused = self.release_through_the_task_intent(task_id)
        self.assertEqual("FAILED", refused["outcome"])
        self.assertIn("administrator", refused["error"]["message"])
        outcome = self.release(plan_id)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)

    def release_through_the_task_intent(self, task_id: str) -> dict:
        digest = self.service.precondition_digest("task.release_hold", task_id, {}, self.local)
        return self.service.submit(self.local, self.service.new_envelope("task.release_hold", task_id, {}, precondition_digest=digest))

    def test_an_administrator_releases_every_held_task_and_a_scheduling_pass_then_starts_them(self) -> None:
        job_id, plan_id = self.held_plan(nodes=2)
        held = self.held_tasks(plan_id)
        self.assertEqual(2, len(held))
        self.scheduling_pass()
        self.assert_held(job_id)
        outcome = self.release(plan_id)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        result = outcome["result"]
        self.assertTrue(result["released"])
        self.assertEqual(sorted(held), sorted(result["released_task_ids"]))
        for task_id in held:
            kind, actor, intent_id = self.newest(task_id)
            self.assertEqual("RELEASE", kind)
            self.assertEqual(self.local.principal_id, actor)
            self.assertEqual(outcome["intent_id"], intent_id)
        self.assertEqual([], self.held_tasks(plan_id))
        shown = self.status(job_id)      # (released and not yet started: nobody is needed any more, so the job is not NEEDS_HUMAN)
        self.assertEqual("RUNNING", shown["status"], shown)
        self.assertIn("administrator released it", shown["reason"])
        self.scheduling_pass()
        started = [task_id for task_id in held if task_id in self.dispatched]
        self.assertTrue(started, "the scheduling pass started none of the released tasks")

    def test_the_audit_names_who_released_it_and_why(self) -> None:
        _job, plan_id = self.held_plan(nodes=2)
        held = self.held_tasks(plan_id)
        outcome = self.release(plan_id)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        rows = self.audit("PLAN_HIGH_RISK_RELEASED")
        self.assertEqual(1, len(rows))
        self.assertEqual(self.local.principal_id, rows[0]["actor"])
        details = json.loads(rows[0]["details_json"])
        self.assertEqual(WHY, details["reason"])
        self.assertEqual("administrator", details["released_by"])
        self.assertEqual(plan_id, details["plan_id"])
        self.assertEqual(sorted(held), sorted(details["task_ids"]))
        self.assertEqual(outcome["intent_id"], details["intent_id"])
        per_task = self.audit("TASK_HOLD_RELEASED")
        self.assertEqual(sorted(held), sorted(str(row["task_id"]) for row in per_task))
        for row in per_task:
            self.assertEqual(WHY, json.loads(row["details_json"])["reason"])
            self.assertEqual("administrator", json.loads(row["details_json"])["released_by"])

    def test_a_second_release_finds_nothing_waiting_and_writes_nothing(self) -> None:
        _job, plan_id = self.held_plan()
        self.assertEqual("SUCCEEDED", self.release(plan_id)["outcome"])
        events, audits = self.event_count(), len(self.audit("PLAN_HIGH_RISK_RELEASED"))
        again = self.release(plan_id)
        self.assertEqual("SUCCEEDED", again["outcome"], again)
        self.assertFalse(again["result"]["released"])
        self.assertEqual([], again["result"]["released_task_ids"])
        self.assertEqual(task_holds.PLAN_HIGH_RISK_RELEASE_NOTHING, again["result"]["message"])
        self.assertEqual(events, self.event_count())
        self.assertEqual(audits, len(self.audit("PLAN_HIGH_RISK_RELEASED")))

    def test_a_digest_read_before_the_state_changed_is_refused(self) -> None:
        _job, plan_id = self.held_plan(nodes=2)
        stale = self.digest(plan_id)
        first = self.held_tasks(plan_id)[0]
        with self.db.transaction() as connection:      # one task is released by some other route after the digest was read
            task_holds.append(connection, first, task_holds.RELEASE, None, "released elsewhere", "someone", "other", utc_now())
        before = self.event_count()
        with self.assertRaises(IntentPreconditionFailed) as caught:
            self.service.submit(self.local, self.service.new_envelope(INTENT, plan_id, {"reason": WHY}, precondition_digest=stale))
        self.assertEqual(412, caught.exception.status)
        self.assertEqual(before, self.event_count())
        self.assertEqual(1, len(self.held_tasks(plan_id)))

    def test_a_persons_own_hold_on_another_task_is_left_alone(self) -> None:
        _job, plan_id = self.held_plan(nodes=2)
        first, second = self.held_tasks(plan_id)
        with self.db.transaction() as connection:      # the second task's template hold was lifted elsewhere and a person then held it, so its newest event is the person's
            task_holds.append(connection, second, task_holds.RELEASE, None, "released elsewhere", "someone", "other", utc_now())
            task_holds.append(connection, second, task_holds.HOLD, task_holds.FINISH_STEP, "I want to look at this one", "person-1", "task.hold", utc_now())
        outcome = self.release(plan_id)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual([first], outcome["result"]["released_task_ids"])
        self.assertEqual(("RELEASE", self.local.principal_id), self.newest(first)[:2])
        self.assertEqual(("HOLD", "person-1", "task.hold"), self.newest(second))

    def test_another_plans_holds_and_a_low_risk_plan_are_untouched(self) -> None:
        _job, first_plan = self.held_plan(nodes=1, risk="HIGH")
        other_job = self.job(risk="HIGH", correlation_id="ref-other", objective="Tidy the other docs")
        other_plan = str(self.db.query("SELECT objective_plan_id FROM request_plan_links WHERE request_id=?", (self.request_id(other_job),))[0][0])
        self.assertNotEqual(first_plan, other_plan)
        self.assertEqual("SUCCEEDED", self.release(first_plan)["outcome"])
        self.assertEqual([], self.held_tasks(first_plan))
        self.assertEqual(1, len(self.held_tasks(other_plan)))

    def test_a_reason_is_required_and_a_secret_is_refused(self) -> None:
        _job, plan_id = self.held_plan()
        digest = self.digest(plan_id)
        for params in ({}, {"reason": ""}, {"reason": "   "}, {"reason": "the key is sk-" + "a1" * 20 + " ok"}, {"reason": "x" * 501}):
            with self.subTest(params=params), self.assertRaises(intents.IntentInvalid):
                self.service.submit(self.local, self.service.new_envelope(INTENT, plan_id, params, precondition_digest=digest))
        self.assertEqual(2, len(self.held_tasks(plan_id)))

    def test_an_unknown_plan_is_refused_in_plain_words(self) -> None:
        outcome = self.release("plan-that-does-not-exist")
        self.assertNotEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertIn("unknown plan", outcome["error"]["message"])

    def test_discarding_a_plan_stays_as_it_was(self) -> None:
        _job, plan_id = self.held_plan()
        self.assertEqual(2, len(self.held_tasks(plan_id)))
        self.assertIn("work.discard", intents.DASHBOARD_ACTIONS)
        self.assertIn(INTENT, intents.DASHBOARD_ACTIONS)      # (the Agent Map's control, item 3b)


class ReleaseSessionTests(AdminWorld):
    """From the web: an administrator's live session plus a step-up proof of purpose ``plan.release_high_risk`` bound to the digest of the held tasks.  The plan is made and confirmed through the
    work intents, and its tasks then get the template's hold (the marker the controller writes for a template-confirmed plan), so this world needs no template."""

    def setUp(self) -> None:
        super().setUp()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            started = self.submit_work("Tidy the docs", self.people["alex-phone"], repository_id="example/forgecommand", risk="HIGH")
            for _ in range(200):
                plan = self.plan(started["plan_id"], self.people["alex-phone"])
                if plan["status"] == "READY":
                    break
                time.sleep(0.05)
            self.assertEqual("READY", plan["status"])
            _status, _headers, body = self.act("work.confirm", started["plan_id"], {"plan_digest": plan["plan_digest"]}, self.people["alex-phone"])
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.plan_id = body["result"]["objective_plan_id"]
        self.task_ids = [str(row[0]) for row in self.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (self.plan_id,))]
        self.assertTrue(self.task_ids)
        with self.db.transaction() as connection:
            task_holds.hold_template_high_risk(connection, self.controller, self.task_ids, self.plan_id, {"template_id": "tpl-example", "template_version": 1, "risk": "HIGH"})

    def held(self) -> list[str]:
        with self.db.transaction(immediate=False) as connection:
            return [item["task_id"] for item in task_holds.template_held_tasks(connection, self.plan_id)]

    def preview(self, device: str, intent: str, target: str) -> tuple[int, dict]:      # (this intent is read through the ordinary precondition route, not the admin page's preview)
        status, _headers, body = self.get(f"/api/v1/intents/precondition?type={intent}&target={target}", self.people[device])
        return status, body

    def proof(self, device: str, target: str) -> str:
        principal = self.service.authenticate("Bearer " + self.people[device])
        account = acc.account_of_principal(self.db, principal.principal_id)
        proof, _record = self.service.step_ups.issue(session=str(principal.token_id), account_id=str(account["account_id"]), purpose=step_up.PLAN_RELEASE, target=target, method="password")
        return proof

    def send(self, device: str, params: dict, *, digest: str | None = None) -> tuple[int, dict]:
        shown = self.preview(device, INTENT, self.plan_id)
        self.assertEqual(200, shown[0], shown)
        envelope = self.service.new_envelope(INTENT, self.plan_id, params, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=digest or shown[1]["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_an_operator_and_a_read_only_device_are_refused_and_nothing_is_released(self) -> None:
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1].get("outcome"))
        digest = self.preview("alex-phone", INTENT, self.plan_id)[1]["precondition_digest"]
        for device in ("team-phone", "alex-reader"):
            with self.subTest(device=device):
                status, shown = self.preview(device, INTENT, self.plan_id)
                self.assertEqual(403, status, shown)
                status, body = self.send_unchecked(device, {"reason": WHY}, digest)
                self.assertEqual(403, status, body)
        self.assertEqual(len(self.task_ids), len(self.held()))

    def send_unchecked(self, device: str, params: dict, digest: str) -> tuple[int, dict]:
        envelope = self.service.new_envelope(INTENT, self.plan_id, params, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_an_administrator_needs_a_live_session_then_a_proof_bound_to_the_digest(self) -> None:
        status, shown = self.preview("alex-phone", INTENT, self.plan_id)
        self.assertEqual(403, status, shown)      # (no admin session yet: the state is not shown)
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1].get("outcome"))
        status, shown = self.preview("alex-phone", INTENT, self.plan_id)
        self.assertEqual(200, status, shown)
        digest = shown["precondition_digest"]
        self.assertEqual(sorted(self.task_ids), sorted(item[0] for item in shown["facts"]["held_tasks"]))
        status, body = self.send("alex-phone", {"reason": WHY})      # no proof
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual(len(self.task_ids), len(self.held()))
        status, body = self.send("alex-phone", {"reason": WHY, "step_up": self.proof("alex-phone", "b" * 64)})      # a proof earned for some other digest
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual(len(self.task_ids), len(self.held()))
        proof = self.proof("alex-phone", digest)
        status, body = self.send("alex-phone", {"reason": WHY, "step_up": proof})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(sorted(self.task_ids), sorted(body["result"]["released_task_ids"]))
        self.assertEqual("password", body["result"]["reauthenticated_by"])
        self.assertEqual([], self.held())
        details = json.loads(self.audit("PLAN_HIGH_RISK_RELEASED")[0]["details_json"])
        self.assertEqual((WHY, "administrator"), (details["reason"], details["released_by"]))
        self.assertEqual(1, len(self.audit("STEP_UP_USED")))

    # ---- item 3b: the Agent Map's control (the page sends this intent through the same envelope path as every dashboard action)
    def map_tasks(self, device: str) -> dict[str, dict]:
        status, _headers, body = self.get("/api/v1/agent-map?filter=current", self.people[device])
        self.assertEqual(200, status, body)
        return {node["task_id"]: node for node in body["nodes"] if node["kind"] == "task" and not node.get("anonymous")}

    def test_the_intent_is_a_dashboard_action_offered_to_an_administrator_account_and_to_no_one_else(self) -> None:
        self.assertIn(INTENT, intents.DASHBOARD_ACTIONS)
        for device, offered in (("alex-phone", True), ("alex-laptop", True), ("team-phone", False), ("alex-reader", False), ("stray-phone", False)):
            with self.subTest(device=device):
                status, _headers, body = self.get("/api/v1/session", self.people[device])
                self.assertEqual(200, status, body)
                self.assertEqual(offered, INTENT in body["actions"], device)

    def test_the_agent_map_read_names_the_plan_and_says_the_hold_is_the_templates(self) -> None:
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1].get("outcome"))
        tasks = self.map_tasks("alex-phone")
        for task_id in self.task_ids:
            node = tasks[task_id]
            self.assertEqual((True, True, self.plan_id), (node["held"], node["template_hold"], node["plan_id"]), node)
            self.assertEqual(task_holds.TEMPLATE_HELD_WORDS, node["words"])
            self.assertNotIn("person", node["words"] + node["condition_words"])
        shown = self.preview("alex-phone", INTENT, self.plan_id)[1]      # (the sheet lists exactly the tasks the map flagged)
        self.assertEqual(sorted(self.task_ids), sorted(item[0] for item in shown["facts"]["held_tasks"]))

    def test_a_person_held_task_gets_no_flag_and_no_plan_id_on_the_map(self) -> None:
        first, *_rest = self.task_ids
        with self.db.transaction() as connection:      # the template's hold was lifted elsewhere and a person then held the task: it is now an ordinary hold
            task_holds.append(connection, first, task_holds.RELEASE, None, "released elsewhere", "someone", "other", utc_now())
            task_holds.append(connection, first, task_holds.HOLD, task_holds.FINISH_STEP, "looking at it", "person-1", "task.hold", utc_now())
        node = self.map_tasks("alex-phone")[first]
        self.assertTrue(node["held"])
        self.assertNotIn("template_hold", node)
        self.assertEqual("Waiting: held by a person", node["words"])

    def test_a_non_administrator_is_refused_the_release_and_the_map_still_shows_the_hold(self) -> None:
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1].get("outcome"))
        digest = self.preview("alex-phone", INTENT, self.plan_id)[1]["precondition_digest"]
        for device in ("team-phone", "alex-reader"):
            with self.subTest(device=device):
                status, body = self.send_unchecked(device, {"reason": WHY, "step_up": self.proof(device, digest)}, digest)
                self.assertEqual(403, status, body)
        self.assertEqual(len(self.task_ids), len(self.held()))
        self.assertTrue(all(node.get("template_hold") for node in self.map_tasks("alex-phone").values() if node["task_id"] in self.task_ids))

    def test_a_full_release_from_the_page_with_a_step_up_releases_every_task_and_a_scheduling_pass_starts_them(self) -> None:
        import dataclasses
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1].get("outcome"))
        digest = self.preview("alex-phone", INTENT, self.plan_id)[1]["precondition_digest"]      # what the sheet reads
        status, body = self.send("alex-phone", {"reason": WHY, "step_up": self.proof("alex-phone", digest)})      # what the sheet sends after the step-up
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(sorted(self.task_ids), sorted(body["result"]["released_task_ids"]))
        self.assertEqual([], self.held())
        for node in self.map_tasks("alex-phone").values():
            if node["task_id"] in self.task_ids:
                self.assertFalse(node["held"], node)
                self.assertNotIn("template_hold", node)
        self.controller.settings = dataclasses.replace(self.controller.settings, omp_execution_transport="acp", worker_limit=20)
        for other in ("T1", "T2", "T3", "T4"):
            self.set_state(other, "ACCEPTED")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.controller.refresh_ready()
            self.controller.dispatch_ready()
        self.assertTrue([task_id for task_id in self.task_ids if task_id in self.dispatched], "the scheduling pass started none of the released tasks")

    def test_a_proof_cannot_be_used_twice(self) -> None:
        self.assertEqual("SUCCEEDED", self.start_session("alex-phone")[1]["outcome"])
        digest = self.preview("alex-phone", INTENT, self.plan_id)[1]["precondition_digest"]
        proof = self.proof("alex-phone", digest)
        self.assertEqual("SUCCEEDED", self.send("alex-phone", {"reason": WHY, "step_up": proof})[1]["outcome"])
        again = self.send("alex-phone", {"reason": WHY, "step_up": proof})      # (the held tasks are gone, so the digest moved on too; the spent proof opens nothing)
        self.assertEqual("FAILED", again[1]["outcome"], again)
        self.assertEqual(1, len(self.audit("PLAN_HIGH_RISK_RELEASED")))


class ReleaseCommandTests(ReleaseWorld):
    def run_main(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue(), err.getvalue()

    def test_the_command_prints_the_plan_and_the_exact_command_and_that_command_releases_it(self) -> None:
        job_id, plan_id = self.held_plan(nodes=2)
        held = self.held_tasks(plan_id)
        status, out, _err = self.run_main("plan", "release-hold", plan_id, "--reason", WHY)
        self.assertEqual(4, status, out)
        shown = json.loads(out)
        self.assertEqual(sorted(held), sorted(item["task_id"] for item in shown["tasks"]))
        self.assertEqual(self.template_id, shown["template_id"])
        self.assertEqual("HIGH", shown["risk"])
        self.assertEqual(self.digest(plan_id), shown["precondition_digest"])
        self.assertEqual(2, len(self.held_tasks(plan_id)), "printing the plan changed something")
        self.assertIn(f"plan release-hold {plan_id} --reason", shown["next"])
        self.assertTrue(shown["next"].endswith("--confirm " + shown["precondition_digest"]))
        status, out, _err = self.run_main("plan", "release-hold", plan_id, "--reason", WHY, "--confirm", shown["precondition_digest"])
        self.assertEqual(0, status, out)
        result = json.loads(out)
        self.assertTrue(result["released"])
        self.assertEqual(sorted(held), sorted(result["released_task_ids"]))
        self.assertEqual([], self.held_tasks(plan_id))
        self.scheduling_pass()
        self.assertTrue([task_id for task_id in held if task_id in self.dispatched])
        self.assertTrue(job_id)

    def test_the_command_without_a_reason_prints_a_placeholder_and_refuses_to_run_with_confirm(self) -> None:
        _job, plan_id = self.held_plan()
        status, out, _err = self.run_main("plan", "release-hold", plan_id)
        self.assertEqual(4, status, out)
        shown = json.loads(out)
        self.assertIn("<why>", shown["next"])
        status, out, _err = self.run_main("plan", "release-hold", plan_id, "--confirm", shown["precondition_digest"])
        self.assertNotEqual(0, status)
        self.assertIn("PLAN_RELEASE_REASON_REQUIRED", out + _err)
        self.assertEqual(2, len(self.held_tasks(plan_id)))

    def test_a_stale_or_malformed_digest_changes_nothing(self) -> None:
        _job, plan_id = self.held_plan()
        for bad, code in (("f" * 64, "PLAN_RELEASE_STALE"), ("nothex", "PLAN_RELEASE_BAD_DIGEST")):
            status, out, err = self.run_main("plan", "release-hold", plan_id, "--reason", WHY, "--confirm", bad)
            self.assertNotEqual(0, status)
            self.assertIn(code, out + err)
        self.assertEqual(2, len(self.held_tasks(plan_id)))

    def test_nothing_waiting_is_said_plainly(self) -> None:
        _job, plan_id = self.held_plan()
        self.assertEqual("SUCCEEDED", self.release(plan_id)["outcome"])
        status, out, _err = self.run_main("plan", "release-hold", plan_id, "--reason", WHY)
        self.assertEqual(0, status, out)
        self.assertEqual(task_holds.PLAN_HIGH_RISK_RELEASE_NOTHING, json.loads(out)["message"])


if __name__ == "__main__":
    unittest.main()
