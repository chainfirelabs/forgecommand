"""FC-32.1e tester probe: tries to break "ending settles what blocks archiving" from the outside.

Written by the tester; it changes no product code.  A ``test_defect_*`` method demonstrates a defect when it fails.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand.projects import WorkProjectError
from tests import fast_fixtures
from tests.test_end_then_archive import EndWorld, HELPERS, LIVE
from tests.test_work_project_lifecycle_page import sidebar

REPO = Path(__file__).resolve().parents[1]
MARKUP = '<img src="x" onerror="out.pwned=1"><b>Bold</b> & "quotes"'
WHEN = "2026-10-30T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProbeWorld(EndWorld):
    def sources(self, project: str | None = None) -> set[str]:
        return {item["source"] for item in self.pending(project)}

    def old_end(self, project: str | None = None) -> int:
        """End the way the stale project was ended before this fix: the questions are left waiting."""
        with patch.object(self.service.decisions, "supersede_for_project", return_value=[]):
            status, body = self.end(project=project)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return status

    def count(self, statement: str, *args: object) -> int:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return int(connection.execute(statement, args).fetchone()[0])

    def snapshot(self) -> tuple:
        """What settling, answering, granting or planning would write (the audit log is checked separately: a refused attempt may be audited)."""
        return (
            self.count("SELECT COUNT(*) FROM decision_events"),
            self.count("SELECT COUNT(*) FROM project_messages"),
            self.count("SELECT COUNT(*) FROM project_path_grants"),
            self.planner_calls(),
        )

    def audit_types_since(self, before_id: int) -> list[str]:
        return [row[0] for row in self.sql("SELECT event_type FROM audit_events WHERE audit_id>? ORDER BY audit_id", before_id)]

    def max_audit(self) -> int:
        return self.count("SELECT COALESCE(MAX(audit_id),0) FROM audit_events")

    def state(self, project: str | None = None) -> str:
        return self.sql("SELECT state FROM work_projects WHERE work_project_id=?", project or self.project)[0][0]

    def cloud_request(self, project: str | None = None) -> str:
        return self.sql("SELECT source_ref FROM decisions WHERE source='cloud_analysis' AND work_project_id=? LIMIT 1", project or self.project)[0][0]

    def refusal(self, verb: str, **outside: int) -> str:
        with self.assertRaises(WorkProjectError) as caught, self.db.transaction() as connection:
            self.service.work_projects._require_idle(connection, self.project, outside, verb)
        return str(caught.exception)

    def insert_questions(self, count: int, tag: int, project: str | None = None) -> None:
        for index in range(count):
            hexid = f"{tag:01x}{index:015x}"      # (16 hex digits: the decisions table only accepts dc- and hex ids)
            decision = "dc-" + hexid
            self.raw("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'clarification',?,'[]','Which?',1,?)",
                     decision, project or self.project, f"rq-{hexid}:q", WHEN)
            self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'PENDING','controller',?)", decision, WHEN)


class OperatorPathTests(ProbeWorld):
    """1. The operator's exact path: cloud_analysis and plan_confirmation pending, ended the OLD way, then archived."""

    def test_old_end_then_archive_closes_both_with_the_archive_reason_and_nothing_runs(self) -> None:
        ids = self.fill()
        self.assertTrue({"cloud_analysis", "plan_confirmation"} <= self.sources(), self.sources())
        self.old_end()
        self.assertEqual("ENDED", self.state())
        self.assertEqual(6, len(self.pending()), "the old End left them waiting")
        before = self.snapshot()
        status, body = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual((200, "SUCCEEDED", "ARCHIVED", 6), (status, body.get("outcome"), body["result"]["state"], body["result"]["decisions_superseded"]), body)
        self.assertEqual([], self.pending(), "no question still waits")
        for source in ("cloud_analysis", "plan_confirmation"):
            rows = [item for item in self.decisions_all() if item["work_project_id"] == self.project and item["source"] == source]
            self.assertTrue(rows, source)
            for item in rows:
                events = self.sql("SELECT state,choice,answer_text,actor FROM decision_events WHERE decision_id=? ORDER BY event_id", item["decision_id"])
                self.assertEqual("SUPERSEDED", item["state"], source)
                self.assertEqual(["PENDING", "SUPERSEDED"], [row[0] for row in events], source)
                self.assertEqual((None, "The project was archived after it ended"), (events[1][1], events[1][2]), source)
        self.assertNotIn("ALLOW", self.cloud_events(ids["held"]), "no cloud consent recorded")
        self.assertEqual(0, self.count("SELECT COUNT(*) FROM decision_events WHERE state IN ('ANSWERED','APPLIED')"), "nothing answered or applied")
        self.assertEqual(before[3], self.planner_calls(), "nothing planned or sent")
        self.assertEqual(before[2], self.count("SELECT COUNT(*) FROM project_path_grants"), "nothing granted")
        self.assertEqual("CANCELLED", self.state_of(ids["held"]), "the held request stays canceled")

    def test_archiving_twice_is_refused_and_writes_nothing(self) -> None:
        self.fill()
        self.old_end()
        self.assertEqual(200, self.try_intent("alice-phone", "work_project.archive", self.project, {})[0])
        before, audit = self.snapshot(), self.max_audit()
        status, body = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual("FAILED", body.get("outcome"), body)
        self.assertIn("already archived", body["error"]["message"])
        self.assertEqual(before, self.snapshot(), "no decision, message, grant or planner call was written by the second archive")
        added = self.audit_types_since(audit)
        self.assertFalse({"WORK_PROJECT_ARCHIVED", "DECISION_SETTLED"} & set(added), added)
        self.assertEqual("ARCHIVED", self.state())

    def test_unarchive_does_not_reopen_the_questions_and_a_later_sweep_does_not_either(self) -> None:
        self.fill()
        self.old_end()
        self.assertEqual(200, self.try_intent("alice-phone", "work_project.archive", self.project, {})[0])
        status, body = self.try_intent("alice-phone", "work_project.unarchive", self.project, {})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("ENDED", self.state())
        self.sweep()
        self.sweep()
        self.assertEqual([], self.pending(), "no PENDING question came back")
        for item in self.decisions_all():
            if item["work_project_id"] == self.project:
                self.assertEqual("SUPERSEDED", item["state"], item["source"])
                self.assertEqual([], self.sql("SELECT 1 FROM decision_events WHERE decision_id=? AND choice IS NOT NULL", item["decision_id"]), "no option was chosen")


class AuthorityTests(ProbeWorld):
    """2. Only the owner (or an administrator) may archive or delete with the questions closed; a crafted call settles nothing."""

    def test_a_collaborator_viewer_and_stranger_cannot_archive_and_nothing_is_settled(self) -> None:
        self.fill()
        self.old_end()
        self.share(self.project, "Bob", "collaborator")
        before = (len(self.pending()), self.snapshot())
        for device in ("bob-phone", "dana-phone"):
            with self.subTest(device=device):
                audit = self.max_audit()
                status, body = self.try_intent(device, "work_project.archive", self.project, {})
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
                self.assertIn(status, (403, 404), body)
                self.assertEqual(before, (len(self.pending()), self.snapshot()))
                self.assertFalse({"WORK_PROJECT_ARCHIVED", "DECISION_SETTLED"} & set(self.audit_types_since(audit)))
        self.share(self.project, "Bob", "viewer")
        status, body = self.try_intent("bob-phone", "work_project.archive", self.project, {})
        self.assertIn(status, (403, 404), body)
        self.assertEqual(before[0], len(self.pending()), "a viewer settles nothing")
        self.assertEqual("ENDED", self.state())

    def test_a_crafted_archive_by_a_non_owner_with_settle_params_settles_nothing(self) -> None:
        self.fill()
        self.old_end()
        self.share(self.project, "Bob", "collaborator")
        before = len(self.pending())
        for params in ({"settle": True}, {"decisions_superseded": 9, "state": "ARCHIVED"}, {"reason": "x", "archive": True}):
            with self.subTest(params=params):
                status, body = self.try_intent("bob-phone", "work_project.archive", self.project, params)
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
                self.assertEqual(before, len(self.pending()))
        self.assertEqual("ENDED", self.state())

    def test_a_crafted_delete_by_a_collaborator_settles_nothing(self) -> None:
        self.fill()
        self.old_end()
        self.share(self.project, "Bob", "collaborator")
        name = self.sql("SELECT name FROM work_projects WHERE work_project_id=?", self.project)[0][0]
        before = len(self.pending())
        status, body = self.try_intent("bob-phone", "work_project.delete", self.project, {"confirm_name": name})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(before, len(self.pending()))
        self.assertEqual("ENDED", self.state())

    def test_an_administrator_may_archive_and_the_questions_are_closed_not_answered(self) -> None:
        self.fill()
        self.old_end()
        status, body = self.try_intent("root-phone", "work_project.archive", self.project, {})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.pending())
        self.assertEqual(0, self.count("SELECT COUNT(*) FROM decision_events WHERE state IN ('ANSWERED','APPLIED')"))


class RaceTests(ProbeWorld):
    """3. A decision answered while the archive runs: exactly one outcome, never both."""

    def run_round(self, answer_first: bool) -> None:
        ids = self.fill()
        self.old_end()
        cloud = self.sql("SELECT decision_id FROM decisions WHERE source='cloud_analysis' AND work_project_id=?", self.project)[0][0]
        results: dict[str, object] = {}
        barrier = threading.Barrier(2)

        def answer() -> None:
            barrier.wait()
            results["answer"] = self.try_intent("alice-phone", "decision.answer", cloud, {"choice": "alternative"})

        def archive() -> None:
            barrier.wait()
            results["archive"] = self.try_intent("alice-phone", "work_project.archive", self.project, {})

        threads = [threading.Thread(target=answer), threading.Thread(target=archive)]
        if not answer_first:
            threads.reverse()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
            self.assertFalse(thread.is_alive(), "a thread hung")
        events = [row[0] for row in self.sql("SELECT state FROM decision_events WHERE decision_id=? ORDER BY event_id", cloud)]
        self.assertFalse({"ANSWERED", "SUPERSEDED"} <= set(events), events)
        answered = "ANSWERED" in events
        archived_status, archived = results["archive"]
        answer_status, answered_body = results["answer"]
        self.assertEqual(answered, answer_status == 200 and answered_body.get("outcome") == "SUCCEEDED", (events, answered_body))
        if answered:
            self.assertEqual("APPLIED", events[-1])
        else:
            self.assertIn("SUPERSEDED", events)
            self.assertNotIn("ALLOW", self.cloud_events(ids["held"]), "a closed question allowed nothing")
        if archived.get("outcome") == "SUCCEEDED":
            self.assertEqual([], self.pending(), "an archived project has no waiting question")
        else:
            self.assertEqual("ENDED", self.state(), "a refused archive changed nothing")

    def test_answer_before_archive_gives_one_outcome(self) -> None:
        self.run_round(answer_first=True)

    def test_archive_before_answer_gives_one_outcome(self) -> None:
        self.run_round(answer_first=False)

class PluralTests(ProbeWorld):
    """5. Plurals for 1, 2 and 3 of each count, in archive and in delete; and the ENDED wording."""

    def test_requests_and_steps_have_plurals_for_one_two_and_three_in_archive_and_delete(self) -> None:
        for verb, action in (("archived", "archive"), ("deleted", "delete")):
            for count in (1, 2, 3):
                request_word = "unfinished request" if count == 1 else "unfinished requests"
                step_word = "unfinished step" if count == 1 else "unfinished steps"
                with self.subTest(verb=verb, count=count):
                    self.assertEqual(f"This project still has work in progress ({count} {request_word}), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed.",
                                     self.refusal(verb, requests=count))
                    self.assertEqual(f"This project still has work in progress ({count} {step_word}), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed.",
                                     self.refusal(verb, steps=count))
            self.assertEqual(f"This project still has work in progress (1 unfinished request, 2 unfinished steps), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed.",
                             self.refusal(verb, requests=1, steps=2))

    def test_questions_have_plurals_for_one_two_and_three_in_archive_and_delete(self) -> None:
        for count in (1, 2, 3):
            project = self.begin(text=f"Questions {count}")["work_project_id"]
            self.insert_questions(count, count, project)
            phrase = "1 question waiting for an answer" if count == 1 else f"{count} questions waiting for an answer"
            for verb, action in (("archived", "archive"), ("deleted", "delete")):
                with self.subTest(count=count, verb=verb):
                    with self.db.transaction() as connection:
                        with self.assertRaises(WorkProjectError) as caught:
                            self.service.work_projects._require_idle(connection, project, {}, verb)
                    self.assertEqual(f"This project still has work in progress ({phrase}), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed.",
                                     str(caught.exception))

    def test_ended_delete_says_wait_and_never_end_again(self) -> None:
        self.raw("UPDATE work_projects SET state='ENDED',closed_at=? WHERE work_project_id=?", WHEN, self.project)
        message = self.refusal("deleted", steps=1)
        self.assertEqual("This project still has work in progress (1 unfinished step), so it cannot be deleted. The project is already ended, so wait until they finish, then delete it. Nothing was changed.", message)
        self.assertNotIn("End the project", message)

    def test_ended_delete_with_questions_closes_them_and_the_count_is_one_for_one(self) -> None:
        self.fill()
        self.old_end()
        name = self.sql("SELECT name FROM work_projects WHERE work_project_id=?", self.project)[0][0]
        status, body = self.try_intent("alice-phone", "work_project.delete", self.project, {"confirm_name": name})
        self.assertEqual((200, "SUCCEEDED", 6), (status, body.get("outcome"), body["result"]["decisions_superseded"]), body)
        self.assertIn("6 questions still waiting for an answer were closed.", body["result"]["message"])

    def test_one_question_in_the_archive_message_is_singular(self) -> None:
        self.old_end()
        self.insert_questions(1, 9)
        status, body = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual(200, status, body)
        self.assertIn("1 question still waiting for an answer was closed.", body["result"]["message"])


class DocsTests(unittest.TestCase):
    """6. The documented sentences are the sentences the code writes."""

    def read(self, relative: str) -> str:
        return " ".join((REPO / relative).read_text(encoding="utf-8").split())      # (markdown wraps lines; a sentence is one line in the code)

    def test_the_contract_and_guide_name_the_real_refusal_and_closing_sentences(self) -> None:
        contract = self.read("docs/contracts/work-projects-v1.md")
        guide = self.read("docs/guides/project-controls.md")
        self.assertIn("End the project to stop them, then archive it. Nothing was changed.", contract)
        self.assertIn("The project was archived after it ended", contract)
        self.assertIn("The project was deleted after it ended", contract)
        self.assertIn('"code": "live_work_end_clears"', contract)
        self.assertIn("closes the questions waiting for an answer without answering them", guide)
        self.assertIn("End project", guide)

    def test_the_closing_message_template_in_the_doc_matches_the_code_text(self) -> None:
        from forgecommand import project_messages as pm
        contract = self.read("docs/contracts/work-projects-v1.md")
        code = pm.WORDING["decision_ended"]
        self.assertEqual("This question was closed and needs no answer. {why} Nothing was allowed, answered or sent.", code)
        row = re.search(r"\| `decision:<id>:superseded` \(closed by ending the project\)[^|]*\|[^|]*\|[^|]*\|", contract)
        self.assertIsNotNone(row, "the thread table row is missing")
        doc_sentence = row.group(0).split("|")[3].strip()
        self.assertEqual("This question was closed and needs no answer. The project was ended: {reason}. Nothing was allowed, answered or sent.", doc_sentence)

    def test_the_doc_closing_sentence_has_the_period_the_code_writes(self) -> None:
        """The code writes "The project was ended: <reason>." (a period after the reason); the table says "{reason} Nothing"."""
        from forgecommand import project_messages as pm
        rendered = pm.WORDING["decision_ended"].format(why=pm.quote("The project was ended: Stale").rstrip(".") + ".")
        self.assertEqual("This question was closed and needs no answer. The project was ended: Stale. Nothing was allowed, answered or sent.", rendered)
        contract = self.read("docs/contracts/work-projects-v1.md")
        self.assertIn("The project was ended: {reason}. Nothing was allowed", contract,
                      "the thread table in the contract should show the period the code writes after the reason")


class PageTests(unittest.TestCase):
    def page(self, body: str) -> dict:
        return sidebar(self, HELPERS + body)

    def test_the_offer_follows_the_error_code_and_nothing_else(self) -> None:
        seen = self.page(r"""
const plain=()=>{FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};postReply=()=>response(422,{error:{message:LIVE('archived','archive'),type:'LiveWorkBlocks'}});};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
plain();
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
confirmButton().click();await sleep(120);
out.noCode={error:sheetError(),offer:offer()===null,buttons:sheetButtons()};
""")
        self.assertTrue(seen["noCode"]["offer"], seen)
        self.assertIn("so it cannot be archived", seen["noCode"]["error"])

    def test_the_offer_appears_for_the_code_even_when_the_words_differ(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
postReply=()=>response(422,{error:{message:'Something else entirely.',type:'LiveWorkBlocks',code:'live_work_end_clears'}});
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
confirmButton().click();await sleep(120);
out.codeOnly={offer:offer()!==null,error:sheetError()};
""")
        self.assertTrue(seen["codeOnly"]["offer"], "the code, not the words, drives the offer")

    def test_a_missing_reason_is_refused_without_a_post_and_the_window_stays_open(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
""" + "postReply=null;" + r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
postReply=envelope=>{if(envelope.intent_type==='work_project.end')return response(200,{outcome:'SUCCEEDED',result:{ended:true}});return response(422,{error:{message:LIVE('archived','archive'),type:'LiveWorkBlocks',code:'live_work_end_clears'}});};
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
confirmButton().click();await sleep(120);
all(offer(),x=>x.tag==='button'&&x.textContent==='End project')[0].click();await sleep(20);
endConfirm().click();await sleep(60);
out.blank={error:endError(),open:!sheet().hidden,endPosts:posts.filter(p=>p.intent_type==='work_project.end').length};
""")
        self.assertEqual(0, seen["blank"]["endPosts"], "no end was sent without a reason")
        self.assertTrue(seen["blank"]["open"])
        self.assertIn("A reason is required", seen["blank"]["error"])

    def test_a_project_name_with_markup_is_shown_as_text(self) -> None:
        seen = self.page(r"""
const markup=MARKUP_VALUE;
open2({'/api/v1/work-projects':listing([PROJECT(1,{name:markup})])});await sleep(120);
out.row=rowFor(pid(1)).textContent;
out.imgs=all(doc.body,x=>x.tag==='img').length;
out.pwned=typeof out.pwned==='undefined'?'no':'yes';
""".replace("MARKUP_VALUE", json.dumps(MARKUP)))
        self.assertEqual(0, seen["imgs"], "markup became an element")
        self.assertIn(MARKUP, seen["row"], "the name is shown exactly as typed")

    def test_focus_order_and_restore_for_the_end_offer(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
postReply=()=>response(422,{error:{message:LIVE('archived','archive'),type:'LiveWorkBlocks',code:'live_work_end_clears'}});
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
confirmButton().click();await sleep(120);
openEnd().click();await sleep(20);
out.openedFocus=focusLog[focusLog.length-1];out.inputFocused=doc.activeElement===reasonBox();
all(offer(),x=>x.tag==='button'&&x.textContent==='Do not end it')[0].click();await sleep(20);
out.backFocus=focusLog[focusLog.length-1];
""")
        self.assertTrue(seen["inputFocused"], "opening the reason moves focus into it")
        self.assertIn("End project", seen["backFocus"], "Do not end it returns focus to End project")

    def test_the_end_offer_stylesheet_has_a_phone_rule_and_tokens_only(self) -> None:
        css = (REPO / "src/forgecommand/templates/dashboard.css").read_text(encoding="utf-8")
        block = "\n".join(line for line in css.splitlines() if "proj-end-offer" in line or "proj-sheet" in line)
        self.assertIn("proj-end-offer>button", block)
        self.assertIn("max-width:39.99rem", css.replace(" ", ""))
        self.assertIn("min-block-size:44px", block, "touch target at 360 px")
        self.assertNotRegex(block, r"#[0-9a-fA-F]{3,6}\b", "tokens only")


if __name__ == "__main__":
    unittest.main()
