"""FC-22.3 (D-064): what the controller does for the Agent Map's actions.

* Read model: task nodes carry ``held``, ``hold_mode`` and ``held_since`` and the ``request_id`` (for a reader who may open it); work-set nodes carry ``set_state`` (for a reader of every member);
  a task the reader may not read gains nothing (acceptance 5 of the read model, D-033).
* Stop the set (acceptance 4): the preview lists every step that has not ended; the confirmation stops them all and reports each outcome, including one that could not be stopped; a person
  without the level on EVERY member is refused; partial work is kept.
* Same audit rows (acceptance 5): the map's envelope (with ``attempt_id``) writes the same sequence of audit event types as the Work page and the command line.
"""
from __future__ import annotations

import os
import types
from datetime import UTC, datetime
from unittest.mock import patch

from forgecommand import agent_map, task_holds, visibility
from tests import fast_fixtures
from tests.group_world import FOURTH, GROUP, MEMBERS, THIRD, GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_agent_map import PROJECT, REQUEST, SET, SECRET, made, records, reader, task
from tests.test_attempt_binding import BindingWorld
from tests.test_steering import DIRECTION


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ============================================================================================ the read model
class ReadModelAdditions(__import__("unittest").TestCase):
    def held_records(self) -> dict:
        found = records()
        found["holds"] = {"T-b": {"mode": "FINISH_STEP", "reason": "waiting for the design", "actor": "person", "since": "2026-10-20T11:00:00+00:00", "event_id": 1},
                          "T-a": {"mode": "INTERRUPT", "reason": "", "actor": "person", "since": "2026-10-20T10:00:00+00:00", "event_id": 2}}
        found["set_info"] = {SET: {"state": "COLLECTING", "members": [PROJECT, "example/second"]}}
        return found

    def test_a_held_task_says_so_with_the_mode_the_time_and_the_words_every_surface_uses(self) -> None:
        nodes = {node["id"]: node for node in made(self.held_records())["nodes"]}
        queued = nodes["task:T-b"]
        self.assertEqual((True, "FINISH_STEP", "2026-10-20T11:00:00+00:00"), (queued["held"], queued["hold_mode"], queued["held_since"]))
        self.assertEqual("Waiting: held by a person", queued["words"])
        running = nodes["task:T-a"]
        self.assertEqual((True, "INTERRUPT"), (running["held"], running["hold_mode"]))
        self.assertIn("held by a person, so nothing further starts", running["words"])      # (a step that is running now keeps saying so)
        self.assertTrue(running["words"].startswith("Being worked on"))
        plain = nodes["task:T-c"]
        self.assertFalse(plain["held"])
        self.assertNotIn("hold_mode", plain)
        self.assertNotIn("held_since", plain)

    def template_records(self) -> dict:
        """T-b is held by a plan template's confirmation (no person held it); T-a is held by a person."""
        found = self.held_records()
        found["holds"]["T-b"] = {"mode": "FINISH_STEP", "reason": task_holds.TEMPLATE_HIGH_RISK_REASON, "actor": "controller", "since": "2026-10-20T11:00:00+00:00", "event_id": 1,
                                 "intent_id": task_holds.TEMPLATE_HIGH_RISK_INTENT}
        found["holds"]["T-a"]["intent_id"] = "task.hold"
        return found

    def test_a_template_held_task_carries_the_flag_the_plan_id_and_its_own_words(self) -> None:
        nodes = {node["id"]: node for node in made(self.template_records())["nodes"]}
        template = nodes["task:T-b"]
        self.assertEqual((True, True, "plan-1"), (template["held"], template["template_hold"], template["plan_id"]))
        self.assertEqual(task_holds.TEMPLATE_HELD_WORDS, template["words"])
        self.assertEqual(task_holds.TEMPLATE_HELD_WORDS, template["condition_words"])
        self.assertEqual("HELD", template["condition"])
        self.assertNotIn("person", template["words"])
        self.assertNotIn("person", template["condition_words"])
        person = nodes["task:T-a"]      # (a person's hold keeps its words and gets neither the flag nor a plan id)
        self.assertTrue(person["held"])
        self.assertNotIn("template_hold", person)
        self.assertNotIn("plan_id", person)
        self.assertNotIn("template_hold", nodes["task:T-c"])

    def test_a_template_held_task_the_reader_may_not_read_gains_nothing(self) -> None:
        found = self.template_records()
        found["tasks"].append(task("T-secret", "QUEUED", repository=SECRET))
        found["plan_nodes"].append({"plan_id": "plan-1", "node_id": "n9", "task_id": "T-secret"})
        found["holds"]["T-secret"] = {"mode": "FINISH_STEP", "reason": "", "actor": "controller", "since": "2026-10-20T09:00:00+00:00", "event_id": 3, "intent_id": task_holds.TEMPLATE_HIGH_RISK_INTENT}
        hidden = [node for node in made(found, reader(PROJECT))["nodes"] if node.get("anonymous")]
        self.assertEqual(1, len(hidden))
        for key in ("template_hold", "plan_id", "held"):
            self.assertNotIn(key, hidden[0])
        self.assertNotIn("administrator", hidden[0]["words"])

    def test_the_request_id_is_given_only_to_a_reader_who_may_open_the_request(self) -> None:
        nodes = {node["id"]: node for node in made(self.held_records())["nodes"]}
        self.assertEqual(REQUEST, nodes["task:T-a"]["request_id"])
        blind = {node["id"]: node for node in made(self.held_records(), reader(PROJECT, requests=()))["nodes"]}
        self.assertNotIn("request_id", blind["task:T-a"])
        self.assertTrue(blind["task:T-a"]["held"])

    def test_the_set_state_is_given_only_to_a_reader_of_every_member_of_the_set(self) -> None:
        full = {node["id"]: node for node in made(self.held_records())["nodes"]}
        self.assertEqual("COLLECTING", full[f"work_set:{SET}"]["set_state"])
        every = {node["id"]: node for node in made(self.held_records(), reader(PROJECT, "example/second"))["nodes"]}
        self.assertEqual("COLLECTING", every[f"work_set:{SET}"]["set_state"])
        one = {node["id"]: node for node in made(self.held_records(), reader(PROJECT))["nodes"]}
        self.assertNotIn("set_state", one[f"work_set:{SET}"])
        self.assertIn(f"work_set:{SET}", one)                                                 # (the node itself is as before)
        unknown = records()
        self.assertNotIn("set_state", {node["id"]: node for node in made(unknown)["nodes"]}[f"work_set:{SET}"])      # (a set whose state could not be derived says nothing)

    def test_a_task_the_reader_may_not_read_gains_nothing(self) -> None:
        found = self.held_records()
        found["tasks"].append(task("T-secret", "QUEUED", repository=SECRET))
        found["plan_nodes"].append({"plan_id": "plan-1", "node_id": "n9", "task_id": "T-secret"})
        found["holds"]["T-secret"] = {"mode": "FINISH_STEP", "reason": "", "actor": "person", "since": "2026-10-20T09:00:00+00:00", "event_id": 3}
        answer = made(found, reader(PROJECT))
        hidden = [node for node in answer["nodes"] if node.get("anonymous")]
        self.assertEqual(1, len(hidden))
        self.assertEqual({"id", "kind", "label", "anonymous", "state", "words", "condition"}, set(hidden[0]))      # (FC-22.4 adds the one field, the shape of the state)
        for key in ("held", "hold_mode", "held_since", "request_id", "task_id"):
            self.assertNotIn(key, hidden[0])
        self.assertNotIn("Waiting: held", hidden[0]["words"])


# ============================================================================================ the read model over a real database
class ReadModelOverTheDatabase(GroupWorld):
    def test_load_and_build_carry_the_hold_the_request_and_the_state_of_the_set(self) -> None:
        made_set = self.confirmed_set()
        first = made_set["tasks"][0]["task_id"]
        self.controller.set_switch("paused", False, actor="test", reason="test")
        task_holds.hold(self.controller, first, mode="FINISH_STEP", reason="check the plan", actor="person")
        now = datetime.now(UTC)
        found = agent_map.load(self.db, self.controller.settings, now=now)
        answer = agent_map.build(found, visibility.FULL, now=now)
        nodes = {node["id"]: node for node in answer["nodes"]}
        held = nodes[f"task:{first}"]
        self.assertEqual((True, "FINISH_STEP", made_set["request_id"]), (held["held"], held["hold_mode"], held["request_id"]))
        self.assertEqual("Waiting: held by a person", held["words"])
        other = nodes[f"task:{made_set['tasks'][1]['task_id']}"]
        self.assertFalse(other["held"])
        self.assertEqual("COLLECTING", nodes[f"work_set:{made_set['set_id']}"]["set_state"])
        one_member = agent_map.build(found, visibility.Reading(False, False, lambda task_id, repository_id: True, lambda repository_id: repository_id == REPOSITORY, lambda request_id: True), now=now)
        self.assertNotIn("set_state", {node["id"]: node for node in one_member["nodes"]}[f"work_set:{made_set['set_id']}"])


# ============================================================================================ acceptance 4: stop the set
class StopTheSet(GroupWorld):
    def stop_facts(self, device: str, set_id: str) -> dict:
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=changeset.stop&target={set_id}", self.people[device])
        self.assertEqual(200, status, reading)
        return reading

    def test_the_preview_lists_every_step_that_has_not_ended_with_its_repository_and_state(self) -> None:
        made_set = self.confirmed_set()
        reading = self.stop_facts("bob-phone", made_set["set_id"])
        self.assertTrue(reading["required"])                                                  # (a person's decision: the digest is required)
        facts = reading["facts"]
        self.assertEqual((made_set["set_id"], "COLLECTING"), (facts["set_id"], facts["state"]))
        self.assertEqual(sorted((task["task_id"], task["repository_id"]) for task in made_set["tasks"]), sorted((step["task_id"], step["repository_id"]) for step in facts["steps"]))
        self.assertEqual({"task_id", "repository_id", "state", "current_attempt_id"}, set(facts["steps"][0]))
        self.assertEqual({None}, {step["current_attempt_id"] for step in facts["steps"]})      # (nothing has started)
        self.set_state_of(made_set["tasks"][0]["task_id"], "CANCELED")
        again = self.stop_facts("bob-phone", made_set["set_id"])["facts"]
        self.assertEqual([made_set["tasks"][1]["task_id"]], [step["task_id"] for step in again["steps"]])      # (an ended step is not listed)

    def set_state_of(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def test_confirming_stops_every_step_reports_each_outcome_and_audits_the_set_stop(self) -> None:
        made_set = self.confirmed_set()
        status, _h, body = self.act("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertTrue(result["complete"])
        self.assertEqual(sorted(task["task_id"] for task in made_set["tasks"]), sorted(result["stopped"]))
        self.assertEqual([], result["could_not_stop"])
        self.assertEqual({"STOPPED"}, {item["outcome"] for item in result["outcomes"]})
        self.assertIn("All 2 unfinished steps were stopped", result["message"])
        self.assertEqual({"CANCELED"}, {self.state_of(task["task_id"]) for task in made_set["tasks"]})
        rows = self.audit("CHANGESET_STOPPED")
        self.assertEqual(1, len(rows))
        details = __import__("json").loads(rows[0]["details_json"])
        self.assertEqual((made_set["set_id"], "the plan was wrong"), (details["set_id"], details["reason_given"]))
        self.assertEqual(sorted(made_set["tasks"][i]["task_id"] for i in (0, 1)), sorted(item["task_id"] for item in details["outcomes"]))
        self.assertEqual(2, len([row for row in self.audit("TASK_STATE_CHANGED") if "CANCELED" in row["details_json"] and row["task_id"] in {t["task_id"] for t in made_set["tasks"]}]))

    def test_a_step_that_cannot_be_stopped_is_reported_with_its_reason_and_the_others_still_are(self) -> None:
        made_set = self.confirmed_set()
        first, second = (task["task_id"] for task in made_set["tasks"])
        real = self.controller.cancel_task

        def cancel(task_id, **kwargs):
            if task_id == first:
                from forgecommand.errors import ConductorError
                raise ConductorError("the machine running it did not answer")
            return real(task_id, **kwargs)
        with patch.object(self.controller, "cancel_task", side_effect=cancel):
            status, _h, body = self.act("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertFalse(result["complete"])
        self.assertEqual([second], result["stopped"])
        self.assertEqual([first], [item["task_id"] for item in result["could_not_stop"]])
        self.assertIn("did not answer", result["could_not_stop"][0]["reason"])
        self.assertIn("1 of 2 steps were stopped. 1 could not be stopped", result["message"])
        self.assertEqual(("CANCELED", "READY"), (self.state_of(second), self.state_of(first)))      # (the one that could not be stopped is untouched)
        outcomes = {item["task_id"]: item["outcome"] for item in __import__("json").loads(self.audit("CHANGESET_STOPPED")[0]["details_json"])["outcomes"]}
        self.assertEqual({first: "NOT_STOPPED", second: "STOPPED"}, outcomes)

    def test_the_level_a_cancel_needs_is_needed_on_every_member_and_a_group_grants_nothing(self) -> None:
        made_set = self.confirmed_set()
        digest = self.stop_facts("bob-phone", made_set["set_id"])["precondition_digest"]

        def send(device: str, key: str) -> tuple[int, dict]:
            envelope = self.service.new_envelope("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, idempotency_key=key, precondition_digest=digest)
            status, _h, body = self.post(envelope, self.people[device])
            return status, body
        status, body = send("erin-phone", "erin-1")                                            # edit on two of the three members
        self.assertEqual((403, "forbidden"), (status, body["error"]), body)
        self.assertEqual(0, len(self.audit("CHANGESET_STOPPED")))
        self.assertTrue({self.state_of(task["task_id"]) for task in made_set["tasks"]} <= {"QUEUED", "READY"})      # (nothing was stopped)
        self.accounts.revoke(THIRD, "Bob", actor="test")                                       # the least level over the members decides, and the group grants nothing of its own
        self.assertEqual(403, send("bob-phone", "bob-1")[0])
        self.assertEqual(0, len(self.audit("CHANGESET_STOPPED")))
        self.accounts.grant(THIRD, "Bob", "edit", actor="test")
        status, body = send("bob-phone", "bob-2")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, len(self.audit("CHANGESET_STOPPED")))

    def test_an_automation_principal_cannot_stop_a_set_and_a_stale_list_is_refused(self) -> None:
        made_set = self.confirmed_set()
        robot, _ = self.token_principal("robot", "automation", "read", "task:cancel")
        digest = self.stop_facts("bob-phone", made_set["set_id"])["precondition_digest"]
        envelope = self.service.new_envelope("changeset.stop", made_set["set_id"], {}, idempotency_key="robot-1", precondition_digest=digest)
        self.assertEqual(403, self.post(envelope, robot)[0])
        self.set_state_of(made_set["tasks"][0]["task_id"], "CANCELED")                         # (a step ended since the list was shown)
        envelope = self.service.new_envelope("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, idempotency_key="stale-1", precondition_digest=digest)
        status, _h, body = self.post(envelope, self.people["bob-phone"])
        self.assertEqual((412, "precondition_failed"), (status, body["error"]))
        self.assertEqual(0, len(self.audit("CHANGESET_STOPPED")))

    def test_a_person_must_say_why_and_nothing_is_stopped_without_it(self) -> None:
        made_set = self.confirmed_set()
        for params in ({}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * 501}, {"reason": "the password=hunter2hunter2 is used"}):
            with self.subTest(params=params):
                status, _h, body = self.act("changeset.stop", made_set["set_id"], params, self.people["bob-phone"])
                self.assertEqual(400, status, body)
                self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        status, _h, body = self.act("changeset.stop", made_set["set_id"], {}, self.people["bob-phone"])
        self.assertEqual("reason_required", body["error"])
        self.assertEqual("Say why you are stopping this set, in 1 to 500 characters of plain words. The reason is shown in the Status log and kept in the audit trail. Nothing was stopped.", body["message"])
        self.assertEqual(0, len(self.audit("CHANGESET_STOPPED")))
        self.assertTrue({self.state_of(task["task_id"]) for task in made_set["tasks"]} <= {"QUEUED", "READY"})
        self.assertTrue([row for row in self.audit("INTENT_REFUSED") if "stopping this set" in str(row["reason"])])      # (the refusal is audited, as task.cancel's is)

    def test_the_reason_reaches_each_step_cancel_and_the_audit_row(self) -> None:
        made_set = self.confirmed_set()
        status, _h, body = self.act("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("the plan was wrong", __import__("json").loads(self.audit("CHANGESET_STOPPED")[0]["details_json"])["reason_given"])
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE reason='the plan was wrong' AND event_type<>'CHANGESET_STOPPED'"))

    def test_automation_without_a_reason_is_not_asked_for_one(self) -> None:
        robot = types.SimpleNamespace(is_human=False)
        self.service._cancel_reason_needed(robot, {"intent_type": "changeset.stop", "params": {}})      # (no raise: it keeps its fixed words)

    def test_a_set_with_nothing_left_to_stop_says_so(self) -> None:
        made_set = self.confirmed_set()
        for task in made_set["tasks"]:
            self.set_state_of(task["task_id"], "CANCELED")
        status, _h, body = self.act("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(([], True), (body["result"]["stopped"], body["result"]["complete"]))
        self.assertIn("nothing to stop", body["result"]["message"])

    def test_the_target_must_be_a_set_id(self) -> None:
        status, _h, body = self.get("/api/v1/intents/precondition?type=changeset.stop&target=not-a-set", self.people["bob-phone"])
        self.assertIn(status, {200, 403, 404})
        envelope = self.service.new_envelope("changeset.stop", "T1", {}, idempotency_key="bad-target", precondition_digest="a" * 64)
        self.assertEqual(400, self.post(envelope, self.people["bob-phone"])[0])


# ============================================================================================ acceptance 5: the same audit rows
class SameAuditRows(BindingWorld):
    def sequence(self, intent_id: str) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=? ORDER BY audit_id", (intent_id,))]

    def done(self, status_body: tuple[int, dict]) -> str:
        status, body = status_body
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body["intent_id"]

    def test_cancel_through_the_work_page_and_through_the_map_write_the_same_event_types(self) -> None:
        _request, first = self.running_request("Tidy the docs", real=True)
        plain = self.done(self.send("task.cancel", first, {"reason": "Canceled in the test"}))
        self.controller.herdr.close_workspace = lambda *args, **kwargs: {}
        _request, second = self.running_request("Tidy the notes", real=True)
        mapped = self.done(self.send("task.cancel", second, {"attempt_id": self.current(second), "reason": "Canceled in the test"}))
        self.assertEqual(self.sequence(plain), self.sequence(mapped))
        self.assertIn("INTENT_COMPLETED", self.sequence(mapped))

    def test_retry_with_directions_through_the_page_and_through_the_map_write_the_same_event_types(self) -> None:
        sequences = []
        for text, with_attempt in (("Tidy the docs", False), ("Tidy the notes", True)):
            _request, task_id = self.running_request(text, real=True)
            self.controller.interrupt_task(task_id)
            with self.db.transaction() as connection:
                self.db.audit(connection, actor="controller", event_type="RETRY_DECISION_RECORDED", reason="recorded", controller_version="t", policy_version="t", task_id=task_id,
                              details={"failure_class": "FAILED_DETERMINISTIC_CHECK", "action": "FAIL", "retry_count": 0})
            params = {"directions": "Keep the change small."}
            if with_attempt:
                params["attempt_id"] = self.current(task_id)
            sequences.append(self.sequence(self.done(self.send("task.retry_with_directions", task_id, params))))
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences[0], sequences[1])
        self.assertIn("TASK_DIRECTIONS_RECORDED", sequences[1])

    def test_a_direction_with_an_interruption_through_the_page_and_through_the_map_write_the_same_event_types(self) -> None:
        sequences = []
        for text, with_attempt in (("Tidy the docs", False), ("Tidy the notes", True)):
            request_id, task_id = self.running_request(text, real=True)
            params = {"direction": DIRECTION, "interrupt": True}
            if with_attempt:
                params["attempt_id"] = self.current(task_id)
            sequences.append(self.sequence(self.done(self.send("request.direction", request_id, params))))
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences[0], sequences[1])
        self.assertIn("ATTEMPT_INTERRUPTED", sequences[1])

    def test_a_hold_with_and_without_the_attempt_writes_the_same_event_types(self) -> None:
        sequences = []
        for text, with_attempt in (("Tidy the docs", False), ("Tidy the notes", True)):
            _request, task_id = self.running_request(text, real=True)
            params = {"mode": "FINISH_STEP", "reason": "look first"}
            if with_attempt:
                params["attempt_id"] = self.current(task_id)
            sequences.append(self.sequence(self.done(self.send("task.hold", task_id, params))))
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences[0], sequences[1])
        self.assertEqual(["INTENT_ACCEPTED", "TASK_HELD", "INTENT_COMPLETED"], sequences[1])


class SameAuditRowsForTheSetStop(GroupWorld):
    def test_two_set_stops_write_the_same_sequence_of_event_types(self) -> None:
        sequences = []
        for text in ("Rename the shared field in both services", "Rename the other shared field in both services"):
            with patch("forgecommand.controller.endpoint_healthy", return_value=False):
                asked = self.ask_group("bob-phone", text)
                result = self.confirm_group("dana-phone", asked)
            status, _h, body = self.act("changeset.stop", result["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            sequences.append([row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=? ORDER BY audit_id", (body["intent_id"],))])
        self.assertEqual(sequences[0], sequences[1])
        self.assertEqual(["INTENT_ACCEPTED"], sequences[0][:1])
        self.assertIn("CHANGESET_STOPPED", sequences[0])
        self.assertEqual("INTENT_COMPLETED", sequences[0][-1])


if __name__ == "__main__":
    import unittest
    unittest.main()
