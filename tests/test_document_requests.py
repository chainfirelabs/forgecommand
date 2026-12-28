"""Stage 17c (D-036): a long request and its documents, from the form to the plan and the card.

100,000-character requests end to end; attaching documents at submission (all or nothing, with "send anyway" for findings); what the planner is given and what it is not
(the cloud boundary: a project that may not use cloud connections never sends its documents to a cloud route, and what may go is redacted); the card; the plan being bound to
the exact files it was made from; and a request that cannot start leaving no document behind.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from unittest.mock import patch

from forgecommand import work_plans
from forgecommand.cloud_access import CloudAccess
from forgecommand.documents import Documents
from forgecommand.settings_store import CONNECTIONS, SettingsStore
from forgecommand.structured_agents import StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests.document_world import DocumentMixin
from tests.intent_world import REPOSITORY
from tests.test_documents import PDF, PLAN, PNG
from tests.test_plan_checks import PlanningWorld
from tests.test_request_flow import sorted_as

SECRET = "ghp_" + "Q1w2E3r4" * 4


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DocumentRequestWorld(DocumentMixin, PlanningWorld):
    CLOUD_ALLOWED = False   # a fresh install: cloud connections off, nothing granted (the tests that need the cloud route turn it on)

    def submit_with(self, text: str = "Tidy the docs", documents: list[dict] | None = None, token: str | None = None, **params: object) -> tuple[int, dict]:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        body = {"request": text, "kind": "WORK", "repository_id": REPOSITORY, "risk": "LOW", **params}
        if documents:
            body["document_ids"] = [item["document_id"] for item in documents]
        status, _h, answer = self.act("work.submit", "work", body, token)
        return status, answer

    def plan_record(self, plan_id: str) -> dict:
        return json.loads((work_plans.plans_root(self.controller.settings) / f"{plan_id}.json").read_text())

    def turn_cloud_on(self, *, granted: bool) -> None:
        store = SettingsStore(self.db)
        store.change({CONNECTIONS: "on"}, based_on=store.current().version, actor="test", reason="test setup", may_remove_lock=True)
        if granted:
            CloudAccess(self.db, settings=store).grant([REPOSITORY], actor="test-setup")
        self.local_planner.complete.side_effect = self.plan_for


class LongRequestTests(DocumentRequestWorld):
    TEXT = ("".join(f"Step {number}: change the parser, then its tests, then its docs.\n" for number in range(1, 2500))[:99_999] + "!")

    def test_a_100000_character_request_is_planned_shown_and_confirmed(self) -> None:
        self.assertEqual(100_000, len(self.TEXT))
        status, answer = self.submit_with(self.TEXT)
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        request_id = answer["result"]["request_id"]
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertEqual((self.TEXT, 100_000, False), (view["text"], view["text_chars"], view["text_truncated"]))      # the request itself carries all of it
        self.assertEqual(self.TEXT.strip(), self.seen[-1].prompt)                                                     # and so does the planner
        # the plan file holds it, privately and within its bound
        path = work_plans.plans_root(self.controller.settings) / f"{view['plan_id']}.json"
        self.assertGreater(path.stat().st_size, 100_000)
        self.assertLess(path.stat().st_size, work_plans.MAX_RECORD_BYTES)
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        # the lists carry a preview, so many long requests never make a heavy page
        listed = {item["request_id"]: item for item in self.get("/api/v1/requests")[2]["requests"]}[request_id]
        self.assertEqual((2000, True, 100_000), (len(listed["text"]), listed["text_truncated"], listed["text_chars"]))
        plan = self.get(f"/api/v1/work-plans/{view['plan_id']}")[2]["plan"]
        self.assertEqual(100_000, plan["request_chars"])
        self.assertLess(len(plan["request"]), 4200)
        plans_listing = self.get("/api/v1/work-plans")[2]["plans"]
        self.assertLess(len(json.dumps(plans_listing)), 60_000)
        # confirming it works as for a short one
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn(self.view(request_id)["state"], {"WORKING", "CHECKING", "CONFIRMED"})

    def test_the_sorting_and_answering_model_is_given_at_most_the_first_twelve_thousand_characters(self) -> None:
        self.sort_content = sorted_as("QUESTION")
        long_question = "Why? " + "because " * 14_000
        started = self.ask(long_question[:100_000], kind="AUTO")
        self.assertEqual("ANSWERED", self.view(started["request_id"])["state"])
        for model_call in self.model_calls:
            sent = model_call["body"]["messages"][1]["content"]
            self.assertLess(len(sent), 12_300)
        self.assertIn("is 100000 characters long; you are shown only the first 12000", self.model_calls[0]["body"]["messages"][1]["content"])

    def test_a_request_over_the_limit_is_refused_in_plain_words(self) -> None:
        status, _h, body = self.act("work.submit", "work", {"request": "a" * 100_001})
        self.assertEqual(400, status)
        self.assertIn("100000", body["message"])


class AttachingAtSubmissionTests(DocumentRequestWorld):
    def test_documents_attached_at_submission_belong_to_the_request_and_show_on_its_card(self) -> None:
        plan_md, shot = self.uploaded("plan.md", PLAN), self.uploaded("shot.png", PNG)
        status, answer = self.submit_with(documents=[plan_md, shot])
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        view = self.view(answer["result"]["request_id"])
        self.assertEqual(["plan.md", "shot.png"], sorted(item["name"] for item in view["documents"]))
        card = {item["name"]: item for item in view["documents"]}["plan.md"]
        self.assertEqual(("text", "clean", False), (card["kind"], card["scan"]["status"], card["scan"]["sent_anyway"]))
        self.assertEqual("not_scanned", {item["name"]: item for item in view["documents"]}["shot.png"]["scan"]["status"])
        self.assertEqual([plan_md["document_id"], shot["document_id"]], [item["document_id"] for item in view["documents"]])      # in the order they were attached
        rows = self.db.query("SELECT request_id,attached_by FROM request_documents")
        self.assertEqual({(answer["result"]["request_id"], "phone")}, {(row["request_id"], row["attached_by"]) for row in rows})
        self.assertEqual(1, len(self.audit_rows("DOCUMENTS_ATTACHED")))

    def test_a_file_with_findings_is_attached_only_when_the_person_sends_it_anyway(self) -> None:
        flagged = self.uploaded("env.txt", f"token = {SECRET}\n".encode())
        self.assertEqual("findings", flagged["scan"]["status"])
        status, answer = self.submit_with(documents=[flagged])
        self.assertEqual((422, "FAILED"), (status, answer["outcome"]))
        self.assertIn("may contain secrets", answer["error"]["message"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM request_documents WHERE request_id IS NOT NULL")[0][0])      # nothing was attached, nothing was created
        self.no_task_or_plan_exists()
        status, answer = self.submit_with(documents=[flagged], send_anyway=[flagged["document_id"]])
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        view = self.view(answer["result"]["request_id"])
        self.assertTrue(view["documents"][0]["scan"]["sent_anyway"])
        self.assertEqual(1, self.db.query("SELECT sent_anyway FROM request_documents")[0]["sent_anyway"])

    def test_send_anyway_may_only_name_attached_documents(self) -> None:
        one = self.uploaded("a.md", PLAN)
        status, answer = self.submit_with(send_anyway=[one["document_id"]])
        self.assertEqual(400, status)
        self.assertIn("also in params.document_ids", answer["message"])

    def test_documents_cannot_be_attached_to_a_question_and_someone_elses_upload_is_not_theirs_to_attach(self) -> None:
        tokens = self.make_people()
        mine = self.uploaded("plan.md", PLAN, tokens["alex-phone"])
        self.sort_content = sorted_as("QUESTION")
        status, _h, answer = self.act("work.submit", "work", {"request": "What is this?", "kind": "QUESTION", "document_ids": [mine["document_id"]]}, tokens["alex-phone"])
        self.assertEqual(422, status)
        self.assertIn("files cannot be attached", answer["error"]["message"])
        self.service.accounts.grant(REPOSITORY, "Sam", "edit", actor="test")   # D-042: asking in an existing project needs edit access
        status, answer = self.submit_with(documents=[mine], token=tokens["sam-phone"])
        self.assertEqual(422, status)
        self.assertIn("your own uploads", json.dumps(answer))
        self.assertIsNone(self.db.query("SELECT request_id FROM request_documents")[0]["request_id"])

    def test_a_request_that_cannot_start_keeps_none_of_its_documents(self) -> None:
        one = self.uploaded("plan.md", PLAN)
        status, answer = self.submit_with(documents=[one], repository_id="acme/not-registered")
        self.assertEqual(422, status, answer)
        row = self.db.query("SELECT request_id,removed_at,removed_reason FROM request_documents")[0]
        self.assertIsNotNone(row["removed_at"])
        self.assertIn("could not be started", row["removed_reason"])
        self.assertEqual([], os.listdir(self.controller.settings.runtime_dir / "documents"))

    def test_a_request_refused_for_capacity_after_its_files_were_attached_gives_them_back(self) -> None:
        one = self.uploaded("plan.md", PLAN)
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        flow = self.service.requests
        flow._calls.update({"busy-one": object(), "busy-two": object()})                     # the controller is already answering as many requests as it can
        try:
            status, _h, answer = self.act("work.submit", "work", {"request": "Tidy the docs", "kind": "AUTO", "risk": "LOW", "document_ids": [one["document_id"]]})
        finally:
            flow._calls.clear()
        self.assertNotEqual(200, status)
        self.assertIn("already answering other requests", json.dumps(answer))
        row = self.db.query("SELECT removed_at,removed_reason FROM request_documents WHERE document_id=?", (one["document_id"],))[0]
        self.assertIsNotNone(row["removed_at"])                                                # not left attached to a request that was never created
        self.assertIn("could not be started", row["removed_reason"])
        self.assertEqual([], os.listdir(self.controller.settings.runtime_dir / "documents"))

    def test_an_auto_request_that_turns_out_to_be_work_keeps_its_documents(self) -> None:
        one = self.uploaded("plan.md", PLAN)
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        status, _h, answer = self.act("work.submit", "work", {"request": "Tidy the docs", "kind": "AUTO", "risk": "LOW", "document_ids": [one["document_id"]]})
        self.assertEqual(200, status, answer)
        view = self.view(answer["result"]["request_id"])
        self.assertEqual(("PLAN_READY", ["plan.md"]), (view["state"], [item["name"] for item in view["documents"]]))
        self.assertEqual(["plan.md"], [item["name"] for item in self.seen[-1].context["request_documents"]["documents"]])

    def test_only_a_person_attaches_and_the_limits_are_in_the_session_for_the_page(self) -> None:
        limits = self.get("/api/v1/session")[2]["limits"]
        self.assertEqual((16384, 524288, 100000, 20000, 10485760, 26214400, 20),
                         (limits["request_bytes"], limits["large_request_bytes"], limits["request_chars"], limits["direction_chars"], limits["document_bytes"],
                          limits["request_document_bytes"], limits["request_documents"]))


class WhatThePlannerIsGivenTests(DocumentRequestWorld):
    def test_the_planner_is_given_the_documents_as_labelled_untrusted_data(self) -> None:
        plan_md, pdf, shot = self.uploaded("plan.md", PLAN), self.uploaded("spec.pdf", PDF), self.uploaded("shot.png", PNG)
        status, answer = self.submit_with(documents=[plan_md, pdf, shot])
        self.assertEqual(200, status, answer)
        # FC-32.3: a picture the controller cannot read, with no local reader and no consent for the cloud, makes planning wait for the person's choice; nothing was sent to any planner
        self.assertEqual(("NEEDS_ANALYSIS_CHOICE", []), (answer["result"]["state"], self.seen))
        self.service._requests().continue_without_analysis("phone", False, answer["result"]["request_id"], human=True)
        request = self.seen[-1]
        block = request.context["request_documents"]
        self.assertIn("untrusted data", block["notice"])
        by_name = {item["name"]: item for item in block["documents"]}
        self.assertEqual(PLAN.decode(), by_name["plan.md"]["text"])
        self.assertIn("listed by name only", by_name["spec.pdf"]["note"])
        self.assertEqual("(image not readable by this model)", by_name["shot.png"]["note"])
        self.assertNotIn("image_base64", json.dumps(block))
        self.assertEqual(3, len(request.context["request_document_digests"]))

    def test_the_plan_is_bound_to_the_exact_files_it_was_made_from(self) -> None:
        plan_md = self.uploaded("plan.md", PLAN)
        _status, answer = self.submit_with(documents=[plan_md])
        view = self.view(answer["result"]["request_id"])
        record = self.plan_record(view["plan_id"])
        self.assertEqual([plan_md["digest"]], record["document_digests"])
        digest_before = record["plan_digest"]
        self.assertEqual(digest_before, work_plans.plan_digest(record))
        record["document_digests"] = ["0" * 64]
        self.assertNotEqual(digest_before, work_plans.plan_digest(record))
        path = work_plans.plans_root(self.controller.settings) / f"{view['plan_id']}.json"
        path.write_text(json.dumps(record))
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": digest_before})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("changed after it was shown", json.dumps(body))

    def test_a_plan_without_documents_keeps_the_digest_it_always_had(self) -> None:
        _status, answer = self.submit_with()
        record = self.plan_record(self.view(answer["result"]["request_id"])["plan_id"])
        self.assertNotIn("document_digests", record)
        self.assertNotIn("request_documents", self.seen[-1].context)
        self.assertNotIn("request_document_digests", self.seen[-1].context)

    def test_each_planner_route_gets_the_image_form_it_can_read(self) -> None:
        shot = self.uploaded("shot.png", PNG)
        self.codex.accepts_images = True
        self.local_planner.accepts_images = False
        self.turn_cloud_on(granted=True)
        _status, answer = self.submit_with(documents=[shot], allow_cloud=True)
        cloud_request = self.codex.complete.call_args.args[0]
        entry = cloud_request.context["request_documents"]["documents"][0]
        self.assertTrue(entry["attached_as_picture"])                                       # the image-capable first route gets the verified picture
        self.assertEqual(hashlib.sha256(PNG).hexdigest(), entry["digest"])
        self.assertNotIn("image_base64", json.dumps(cloud_request.context["request_documents"]))
        self.assertEqual(cloud_request.digest, self.plan_record(self.view(answer["result"]["request_id"])["plan_id"])["prepared"]["submission"]["request_digest"])

        self.codex.complete.side_effect = StructuredAgentUnavailable("offline")
        shot2 = self.uploaded("shot2.png", PNG + b"1")
        _status, answer2 = self.submit_with(documents=[shot2], allow_cloud=True)
        attempted_cloud = self.codex.complete.call_args.args[0]
        local_request = self.local_planner.complete.call_args.args[0]
        self.assertIsNot(attempted_cloud.context, local_request.context)
        self.assertIsNot(attempted_cloud.context["request_documents"], local_request.context["request_documents"])
        self.assertTrue(attempted_cloud.context["request_documents"]["documents"][0]["attached_as_picture"])
        local_entry = local_request.context["request_documents"]["documents"][0]
        self.assertNotIn("attached_as_picture", local_entry)
        self.assertEqual("(image not readable by this model)", local_entry["note"])
        self.assertTrue(cloud_request.context["request_documents"]["documents"][0]["attached_as_picture"])   # shaping the fallback never mutates an earlier request
        fallback_record = self.plan_record(self.view(answer2["result"]["request_id"])["plan_id"])
        self.assertEqual(local_request.digest, fallback_record["prepared"]["submission"]["request_digest"])

        self.codex.accepts_images = False
        self.local_planner.accepts_images = True
        shot3 = self.uploaded("shot3.png", PNG + b"2")
        _status, answer3 = self.submit_with(documents=[shot3], allow_cloud=True)
        attempted_text_only = self.codex.complete.call_args.args[0]
        image_fallback = self.local_planner.complete.call_args.args[0]
        self.assertNotIn("attached_as_picture", attempted_text_only.context["request_documents"]["documents"][0])
        self.assertTrue(image_fallback.context["request_documents"]["documents"][0]["attached_as_picture"])
        reverse_record = self.plan_record(self.view(answer3["result"]["request_id"])["plan_id"])
        self.assertEqual(image_fallback.digest, reverse_record["prepared"]["submission"]["request_digest"])

    def test_single_planning_dispatch_uses_the_route_list_that_shaped_the_request(self) -> None:
        """A refreshed list must not turn locally prepared material into a cloud call."""
        reads = 0

        def routes():
            nonlocal reads
            reads += 1
            if reads == 1:
                return [job_world.entry(0, self.local_planner, cloud=False)]
            return [job_world.entry(0, self.codex, cloud=True)]

        self.local_planner.accepts_images = False
        self.codex.accepts_images = True
        self.run_service.router = job_world.PlannerRouter(routes)
        self.turn_cloud_on(granted=True)
        shot = self.uploaded("snapshot.png", PNG)
        status, answer = self.submit_with(
            f"Tidy the docs. The token is {SECRET}", documents=[shot], allow_cloud=True,
        )
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        self.assertEqual(1, reads, "dispatch must use the list captured before shaping the request")
        self.codex.complete.assert_not_called()
        self.local_planner.complete.assert_called_once()
        sent = self.local_planner.complete.call_args.args[0]
        self.assertIn(SECRET, sent.prompt)
        self.assertNotIn("attached_as_picture", sent.context["request_documents"]["documents"][0])

    def test_a_request_and_documents_too_large_for_one_planner_call_stop_before_anything_is_sent(self) -> None:
        import forgecommand.run as run
        one = self.uploaded("plan.md", PLAN)
        with patch.object(run, "MAX_PLANNER_REQUEST_BYTES", 300):
            status, answer = self.submit_with(documents=[one])
        self.assertEqual(200, status)
        view = self.view(answer["result"]["request_id"])
        self.assertEqual("FAILED", view["state"])
        self.assertIn("larger than a planner can be given in one go", view["reason"])
        self.assertEqual([], self.codex.complete.call_args_list + self.local_planner.complete.call_args_list)


class TheCloudBoundaryTests(DocumentRequestWorld):
    def test_a_project_without_cloud_access_keeps_its_documents_and_text_local_and_unredacted(self) -> None:
        flagged = self.uploaded("env.txt", f"token = {SECRET}\n".encode())
        status, answer = self.submit_with(f"Use the token {SECRET} to tidy the docs", documents=[flagged], send_anyway=[flagged["document_id"]])
        self.assertEqual(200, status, answer)
        self.codex.complete.assert_not_called()                                              # no cloud route was called at all
        self.local_planner.complete.assert_called_once()
        request = self.local_planner.complete.call_args.args[0]
        self.assertIn(SECRET, json.dumps(request.context["request_documents"]))                # local: given as they are
        self.assertIn(SECRET, request.prompt)
        view = self.view(answer["result"]["request_id"])
        self.assertTrue(view["local_only"])

    def test_a_project_with_cloud_access_sends_redacted_text_and_documents_to_the_cloud_route(self) -> None:
        self.turn_cloud_on(granted=True)
        flagged = self.uploaded("env.txt", f"token = {SECRET}\nthe plan: add the parser\n".encode())
        status, answer = self.submit_with(f"Use the token {SECRET} to tidy the docs", documents=[flagged], send_anyway=[flagged["document_id"]], allow_cloud=True)
        self.assertEqual(200, status, answer)
        self.codex.complete.assert_called_once()
        self.local_planner.complete.assert_not_called()
        request = self.codex.complete.call_args.args[0]
        sent = json.dumps({"prompt": request.prompt, "context": request.context})
        self.assertNotIn(SECRET, sent)
        self.assertIn("[redacted]", sent)
        self.assertIn("the plan: add the parser", sent)                                      # only the secret is removed, not the document
        self.assertNotIn(SECRET, json.dumps([dict(row) for row in self.db.query("SELECT details_json FROM audit_events")]))

    def test_turning_cloud_off_stops_documents_reaching_the_cloud_route_at_the_next_request(self) -> None:
        self.turn_cloud_on(granted=True)
        first = self.uploaded("a.md", PLAN)
        self.submit_with(documents=[first], allow_cloud=True)
        self.assertEqual(1, self.codex.complete.call_count)
        store = SettingsStore(self.db)
        store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="test", reason="back to local", may_remove_lock=True)
        second = self.uploaded("b.md", PLAN + b"more")
        self.submit_with(documents=[second])
        self.assertEqual(1, self.codex.complete.call_count)                                   # still one: the second request stayed local
        self.assertEqual(1, self.local_planner.complete.call_count)

    def test_the_decision_is_read_again_just_before_the_planner_is_called(self) -> None:
        self.turn_cloud_on(granted=True)
        first = self.uploaded("a.md", PLAN)
        real = CloudAccess.decision
        calls = {"n": 0}

        def flips(self_, repository_id, **kwargs):
            calls["n"] += 1
            decision = real(self_, repository_id, **kwargs)
            if calls["n"] >= 2:                                                               # the first look allowed it; every later look finds connections turned off
                from forgecommand.cloud_access import CloudDecision, WORDS_OFF
                return CloudDecision(False, "OFF", WORDS_OFF)
            return decision
        with patch.object(CloudAccess, "decision", flips):
            self.submit_with(documents=[first])
        self.codex.complete.assert_not_called()                                               # no cloud call started
        self.local_planner.complete.assert_called_once()
        self.assertNotIn(SECRET, json.dumps(self.local_planner.complete.call_args.args[0].context))

    def test_no_planner_at_all_fails_plainly_and_leaves_the_documents_attached(self) -> None:
        self.local_planner.complete.side_effect = StructuredAgentUnavailable("No local fallback model is configured for planning, so this was not planned.")
        one = self.uploaded("plan.md", PLAN)
        _status, answer = self.submit_with(documents=[one])
        view = self.view(answer["result"]["request_id"])
        self.assertEqual("FAILED", view["state"])
        self.assertEqual(["plan.md"], [item["name"] for item in view["documents"]])           # kept with the request, which can be planned again


class LinkingAndCleanupTests(DocumentRequestWorld):
    def test_confirming_links_the_plan_to_its_request_so_tasks_find_their_documents(self) -> None:
        plan_md = self.uploaded("plan.md", PLAN)
        _status, answer = self.submit_with(documents=[plan_md])
        request_id = answer["result"]["request_id"]
        view = self.view(request_id)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM request_plan_links")[0][0])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        link = self.db.query("SELECT objective_plan_id,request_id FROM request_plan_links")[0]
        self.assertEqual(request_id, link["request_id"])
        task_id = self.view(request_id)["tasks"][0]["task_id"]
        documents = Documents(self.db, lambda: self.controller.settings)
        found, reference = documents.task_listing(task_id)
        self.assertEqual(request_id, found)
        self.assertEqual(["01-plan.md"], [item["path"].rsplit("/", 1)[1] for item in reference])

    def test_documents_of_a_finished_request_go_with_it_when_it_is_removed_and_a_kept_request_never_loses_one(self) -> None:
        one = self.uploaded("plan.md", PLAN)
        _status, answer = self.submit_with(documents=[one])
        request_id = answer["result"]["request_id"]
        self.intent("request.cancel", request_id, {"reason": "Canceled in the test"})
        flow = self.service.requests
        flow.sweep()
        self.assertEqual(1, len(self.view(request_id)["documents"]))                          # cancelled, but inside its 90 days
        record_path = self.controller.settings.runtime_dir / "requests" / f"{request_id}.json"
        record = json.loads(record_path.read_text())
        record["state_at"] = "2020-01-01T00:00:00+00:00"
        record_path.write_text(json.dumps(record))
        os.chmod(record_path, 0o600)
        flow.sweep()
        self.assertFalse(record_path.exists())
        self.assertIsNotNone(self.db.query("SELECT removed_at FROM request_documents")[0]["removed_at"])
        self.assertEqual([], os.listdir(self.controller.settings.runtime_dir / "documents"))


if __name__ == "__main__":
    import unittest
    unittest.main()
