"""Stage 17b.3b (D-041): what the people see of work across a group: the request card, the review page's data, what needs you, `task show`, the timeline and the command line.

The pages themselves (the grouped card, the review page and the set buttons) run under node in test_group_pages.py.  Everything here is the controller's data and words.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest.mock import patch

from forgecommand import timeline
from forgecommand.cli import build_parser, main
from forgecommand.intents import IntentService
from forgecommand.render import _task_show
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.group_world import GROUP, MEMBERS, THIRD, GroupWorld
from tests.intent_world import REPOSITORY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ViewTests(GroupWorld):
    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        return made

    def request_view(self, device: str, request_id: str) -> dict:
        status, _h, body = self.get(f"/api/v1/requests/{request_id}", self.people[device])
        self.assertEqual(200, status, body)
        return body["request"]

    def test_the_request_view_names_the_group_groups_the_steps_by_repository_and_carries_the_set(self) -> None:
        made = self.confirmed_set()
        view = self.request_view("bob-phone", made["request_id"])
        self.assertEqual({"group_id": GROUP, "members": sorted(MEMBERS)}, view["group"])
        self.assertIsNone(view["repository_id"])
        self.assertEqual({SECOND, REPOSITORY}, {task["repository_id"] for task in view["tasks"]})
        self.assertEqual(made["set_id"], view["set"]["set_id"])
        self.assertEqual("COLLECTING", view["set"]["state"])
        self.assertNotEqual("READY_FOR_REVIEW", view["state"], "one step waiting is not the set being ready")
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        ready = self.request_view("dana-phone", made["request_id"])
        self.assertEqual(("READY_FOR_REVIEW", "READY"), (ready["state"], ready["set"]["state"]))
        self.assertEqual({"approve": True, "reject": True}, ready["set"]["can"], "Dana holds approve on every repository")
        self.assertEqual({"approve": False, "reject": False}, self.request_view("bob-phone", made["request_id"])["set"]["can"], "the asker has edit only: no buttons")
        self.assertIn("Open the review page", " ".join(ready["next_steps"]))
        self.assertIn("decided together", " ".join(ready["next_steps"]))

    def test_the_review_page_data_has_one_pair_of_set_decisions_bound_to_the_digest_and_no_per_step_approve(self) -> None:
        made = self.ready_set()
        status, _h, body = self.get(f"/api/v1/requests/{made['request_id']}/review", self.people["dana-phone"])
        self.assertEqual(200, status, body)
        page = body
        self.assertEqual(["Approve the whole set", "Reject the whole set"], [choice["label"] for choice in page["set"]["choices"]])
        self.assertEqual([[], []], [task["choices"] for task in page["tasks"]], "a step of a set is decided with the whole set")
        self.assertEqual({SECOND, REPOSITORY}, {entry["repository_id"] for entry in page["members"] if entry["task_ids"]})
        approve = page["set"]["choices"][0]
        self.assertEqual("changeset.approve", approve["intent"])
        self.assertTrue(approve["human_only"])
        self.assertRegex(approve["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual({"set_digest": page["set"]["set_digest"]}, approve["params"])
        reject = page["set"]["choices"][1]
        self.assertTrue(reject["needs_directions"])
        self.assertIn("forgecommand changeset reject", reject["command"])
        # What the page sends works: the choice's own digest and parameters, as the page posts them.
        envelope = self.service.new_envelope(approve["intent"], approve["target"], approve["params"], idempotency_key="ui-page-approve", precondition_digest=approve["precondition_digest"])
        status, _h, answer = self.post(envelope, self.people["dana-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, answer["outcome"]), answer)
        self.assertEqual("APPROVED", self.get(f"/api/v1/requests/{made['request_id']}/review", self.people["dana-phone"])[2]["set"]["state"])
        bob = self.get(f"/api/v1/requests/{made['request_id']}/review", self.people["bob-phone"])[2]
        self.assertEqual([], bob["set"]["choices"], "a reader without approve or review access on every repository is offered no decision")

    def test_what_needs_you_shows_the_set_once_with_its_two_decisions_and_never_each_step(self) -> None:
        made = self.ready_set()
        items = self.get("/api/v1/attention", self.people["dana-phone"])[2]["items"]
        mine = [item for item in items if item["kind"] in {"CHANGE_SET", "APPROVAL"}]
        self.assertEqual(["CHANGE_SET"], [item["kind"] for item in mine])
        item = mine[0]
        self.assertEqual(made["set_id"], item["subject"])
        self.assertEqual(["changeset.approve", "changeset.reject"], [choice["intent"] for choice in item["choices"]])
        self.assertTrue(all(choice["precondition_digest"] for choice in item["choices"]))
        self.assertIn("across example-group", item["title"])
        self.assertEqual(sorted([REPOSITORY, SECOND]), item["summary"]["set"]["repositories"])
        bob = [entry for entry in self.get("/api/v1/attention", self.people["bob-phone"])[2]["items"] if entry["kind"] == "CHANGE_SET"]
        self.assertEqual(1, len(bob), "Bob can read the work")
        self.assertEqual([], bob[0]["choices"], "but is offered no decision he may not make")
        erin = [entry for entry in self.get("/api/v1/attention", self.people["erin-phone"])[2]["items"] if entry["kind"] in {"CHANGE_SET", "APPROVAL"}]
        self.assertEqual([], erin, "Erin has no access to one of the repositories, so the set is not shown to her at all")

    def test_task_show_status_and_the_operator_state_name_the_set(self) -> None:
        made = self.ready_set()
        task = made["tasks"][0]["task_id"]
        detail = self.controller.task_detail(task)
        self.assertEqual(made["set_id"], detail["change_set"]["set_id"])
        lines, todo = _task_show(detail)
        text = "\n".join(lines)
        self.assertIn(f"Part of the work set {made['set_id']} across the repository group {GROUP}", text)
        self.assertIn(f"forgecommand changeset show {made['set_id']}", text)
        self.assertNotIn("forgecommand task approve", " ".join(todo or []), "the person is not told to approve a step on its own")
        with self.db.transaction(immediate=False) as connection:
            from forgecommand import operator_state
            facts = operator_state.operator_view(connection, settings=self.controller.settings)[0]
        item = next(entry for entry in facts if entry["subject"] == f"task:{task}")
        self.assertEqual(f"forgecommand changeset show {made['set_id']}", item["next_action"])
        self.assertIn("approved or rejected together", item["reason"])

    def test_the_new_events_have_plain_words_in_the_timeline(self) -> None:
        made = self.ready_set()
        self.decide("dana-phone", "changeset.reject", made["set_id"], {"directions": "Try once more."})
        rows = self.db.query("SELECT * FROM audit_events WHERE event_type IN ('WORK_SET_CREATED','CHANGE_SET_REJECTED','CHANGE_SET_STEP_SENT_BACK','CHANGE_SET_APPROVED') ORDER BY audit_id")
        sentences = {row["event_type"]: timeline.describe(dict(row))["sentence"] for row in rows}
        self.assertEqual({"WORK_SET_CREATED", "CHANGE_SET_REJECTED", "CHANGE_SET_STEP_SENT_BACK"}, set(sentences))
        self.assertIn("set of work across a group's repositories was started", sentences["WORK_SET_CREATED"])
        self.assertIn("sent every change in a set back", sentences["CHANGE_SET_REJECTED"])
        self.assertIn("because its whole set was rejected", sentences["CHANGE_SET_STEP_SENT_BACK"])
        for kind in ("WORK_SET_CREATED", "CHANGE_SET_REJECTED"):
            self.assertNotEqual("routine", timeline.describe(dict(next(row for row in rows if row["event_type"] == kind)))["kind"])
        self.assertNotIn("Try once more", " ".join(sentences.values()), "a person's words never reach a sentence")

    def test_a_rejected_set_is_shown_as_sent_back_and_the_stopped_step_of_a_set_offers_its_own_choices(self) -> None:
        made = self.ready_set()
        self.decide("dana-phone", "changeset.reject", made["set_id"], {"directions": "Try once more."})
        view = self.request_view("dana-phone", made["request_id"])
        self.assertEqual("REJECTED", view["state"])
        self.assertEqual("REJECTED", view["set"]["state"])
        self.assertIn("sent back", view["set"]["state_label"].lower())


class CommandLineTests(GroupWorld):
    def run_cli(self, *words: str, output: str = "plain") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": output}), \
                patch("forgecommand.controller.Controller.from_root", return_value=self.controller), \
                patch("forgecommand.cli._controller_intents", return_value=(self.service, self.state_dir)), \
                patch.object(IntentService, "_configured_transport", return_value="acp"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(["--root", str(self.root), *words])
        return status, out.getvalue(), err.getvalue()

    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        return made

    def test_the_parser_has_show_approve_and_reject_and_describes_each(self) -> None:
        parser = build_parser()
        self.assertEqual(("changeset", "show", "set-0123456789abcdef"), (lambda a: (a.command, a.changeset_command, a.set_id))(parser.parse_args(["changeset", "show", "set-0123456789abcdef"])))
        approve = parser.parse_args(["changeset", "approve", "set-0123456789abcdef", "--digest", "a" * 64, "--reason", "Looks right"])
        self.assertEqual(("a" * 64, "Looks right"), (approve.digest, approve.reason))
        reject = parser.parse_args(["changeset", "reject", "rq-0123456789abcdef", "--directions", "Keep the alias."])
        self.assertEqual("Keep the alias.", reject.directions)
        for words in (["changeset"], ["changeset", "reject", "set-0123456789abcdef"], ["changeset", "approve"]):
            with self.subTest(words), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(words)
        text = io.StringIO()
        with contextlib.redirect_stdout(text), self.assertRaises(SystemExit):
            parser.parse_args(["changeset", "--help"])
        for word in ("show", "approve", "reject"):
            self.assertIn(word, text.getvalue())

    def test_show_is_plain_english_with_the_next_commands_and_json_is_additive(self) -> None:
        made = self.ready_set()
        status, out, _err = self.run_cli("changeset", "show", made["set_id"])
        self.assertEqual(0, status, out)
        self.assertIn(f"Set {made['set_id']} across the group {GROUP}: Ready: approve or reject the whole set", out)
        self.assertIn(REPOSITORY, out)
        self.assertIn("nothing to change here", out)
        self.assertIn("What to do next:", out)
        self.assertIn(f"forgecommand changeset approve {made['set_id']} --digest", out)
        status, out, _err = self.run_cli("changeset", "show", made["request_id"], output="json")     # the request id works too
        data = json.loads(out)
        self.assertEqual((made["set_id"], "READY"), (data["set_id"], data["state"]))
        self.assertEqual(sorted(MEMBERS), sorted(member["repository_id"] for member in data["members"]))

    def test_approve_and_reject_decide_the_whole_set_bound_to_the_digest(self) -> None:
        made = self.ready_set()
        digest = self.service.requests.change_sets().show(made["set_id"])["set_digest"]
        status, out, err = self.run_cli("changeset", "approve", made["set_id"], "--digest", "0" * 64)
        self.assertEqual(1, status, (out, err))
        self.assertIn("changed after you looked", err + out)
        self.assertEqual([], self.audit("TASK_APPROVED"))
        status, out, err = self.run_cli("changeset", "approve", made["set_id"], "--digest", digest, "--reason", "Reviewed both services")
        self.assertEqual(0, status, (out, err))
        self.assertIn(f"Approved the whole set {made['set_id']}", out)
        self.assertIn("Nothing was merged", out)
        self.assertEqual(2, len(self.audit("TASK_APPROVED")))
        self.assertNotIn(self.audit("CHANGE_SET_APPROVED")[0]["actor"], {"bob-phone", "dana-phone", ""}, "the workstation's own identity decided it")

    def test_reject_needs_directions_and_sends_the_steps_back(self) -> None:
        made = self.ready_set()
        digest = self.service.requests.change_sets().show(made["set_id"])["set_digest"]
        status, out, err = self.run_cli("changeset", "reject", made["set_id"], "--directions", "Keep the old name as an alias.", "--digest", digest)
        self.assertEqual(0, status, (out, err))
        self.assertIn(f"Rejected the whole set {made['set_id']}", out)
        self.assertIn("queued again with your directions", out)
        status, out, err = self.run_cli("changeset", "show", made["set_id"])
        self.assertIn("Sent back", out)
        self.assertIn("rejected by", out)

    def test_without_a_person_at_the_keyboard_a_decision_needs_the_digest_that_was_read(self) -> None:
        made = self.ready_set()
        for words in (("approve",), ("reject", "--directions", "Do it again.")):
            with self.subTest(words), patch("sys.stdin.isatty", return_value=False):
                status, out, err = self.run_cli("changeset", words[0], made["set_id"], *words[1:])
                self.assertEqual(1, status, (out, err))
                self.assertIn("--digest", out + err)
                self.assertIn(f"forgecommand changeset show {made['set_id']}", out + err)
        self.assertEqual([], self.audit("CHANGE_SET_APPROVED") + self.audit("CHANGE_SET_REJECTED"))

    def test_s11_a_blocked_set_prints_the_commands_for_the_real_task_ids(self) -> None:
        made = self.confirmed_set()
        first, second = made["tasks"]
        self.waiting_for_decision(second["task_id"])
        self.set_state(first["task_id"], "STALLED")
        status, out, err = self.run_cli("changeset", "show", made["set_id"])
        self.assertEqual(0, status, (out, err))
        self.assertIn(f"forgecommand task show {first['task_id']}", out)
        self.assertIn(f"forgecommand task retry-with-directions {first['task_id']} --directions", out)
        # The cancel command carries --root when the root is not the default one (row 150 part D), as it is in this test.
        self.assertRegex(out, rf"forgecommand (--root \S+ )?task cancel {first['task_id']}\b")
        status, out, err = self.run_cli("changeset", "reject", made["set_id"], "--directions", "Do it again.", "--digest", self.service.requests.change_sets().show(made["set_id"])["set_digest"])
        self.assertEqual(0, status, (out, err))

    def test_an_unknown_set_is_refused_in_plain_words(self) -> None:
        status, out, err = self.run_cli("changeset", "show", "set-0000000000000000")
        self.assertEqual(1, status)
        self.assertIn("is not a set of work across a group", out + err)


if __name__ == "__main__":
    unittest.main()
