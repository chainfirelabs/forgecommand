"""FC-32.1e: ending a project settles what blocks archiving, and "End project" is offered inside the archive sheet.

* **Server:** ``work_project.end`` closes (``SUPERSEDED``, with the person's reason) every pending decision of the project in the transaction that sets ENDED, cancels the held and unconfirmed
  requests with the reason, and allows, approves, answers and sends nothing.  A closed question cannot be answered later.  Archive then succeeds.  The refusal to archive or delete counts with the
  right plurals and says what to do.
* **Page:** the real ``sidebar.js`` under node (see the second half of this module).
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand.request_flow import FAILED
from tests import fast_fixtures
from tests.test_directory_grants import Tree
from tests.test_message_attachments import NOTE, AttachWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EndWorld(AttachWorld, Tree):
    """Alice owns a project with one pending decision of every source and a held request; Bob is a collaborator."""

    def setUp(self) -> None:
        AttachWorld.setUp(self)
        Tree.setUp(self)
        patcher = patch.object(self.service, "_grant_roots", return_value=(str(self.root),))
        patcher.start()
        self.addCleanup(patcher.stop)

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()

    def fill(self, project: str | None = None) -> dict:
        """One pending decision of every source, a held request, an unconfirmed plan; returns their ids."""
        project = project or self.project
        held, cloud = self.held_picture_request(work_project_id=project)
        plan = self.submit([self.up("notes.md", NOTE)], work_project_id=project)["request_id"]
        clarify = self.submit([self.up("more.md", NOTE + b"x")], work_project_id=project)["request_id"]
        flow = self.service._requests()
        flow._set(flow._load(clarify), FAILED, kind="WORK", questions=["Which branch?"], reason="The planner needs more information.")
        status, body = self.try_intent("bob-phone", "work_project.directory_request", project, {"path": self.data, "why": "Need the examples"})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.sweep()
        self.raw("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'agent_question',?,'[]','An agent asks',1,?)",
                 "dc-" + project[3:], project, "qq-" + project, "2026-10-30T00:00:00+00:00")
        self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'PENDING','controller','2026-10-30T00:00:00+00:00')", "dc-" + project[3:])
        return {"held": held, "cloud": cloud, "plan": plan, "clarify": clarify}

    def pending(self, project: str | None = None) -> list[dict]:
        return [item for item in self.decisions_all() if item["state"] == "PENDING" and item["work_project_id"] == (project or self.project)]

    def decisions_all(self) -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state FROM decisions d ORDER BY d.created_at,d.decision_id").fetchall()
        return [dict(row) for row in rows]

    def end(self, device: str = "alice-phone", reason: str = "No local model reads images", project: str | None = None) -> tuple[int, dict]:
        return self.try_intent(device, "work_project.end", project or self.project, {"reason": reason})

    def thread(self, project: str | None = None) -> list[str]:
        return [row[0] for row in self.sql("SELECT body FROM project_messages WHERE work_project_id=? ORDER BY seq", project or self.project)]


class EndSettlesDecisionsTests(EndWorld):
    def test_end_closes_every_pending_decision_cancels_the_held_request_and_archive_then_succeeds(self) -> None:
        ids = self.fill()
        self.assertEqual({"plan_confirmation", "clarification", "cloud_analysis", "directory_access", "agent_question"}, {item["source"] for item in self.pending()}, "one pending decision of every source")
        refused = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual(422, refused[0], refused)
        self.assertEqual("live_work_end_clears", refused[1]["error"]["code"], "pages key on the code, not on the words")
        waiting = len(self.pending())
        self.assertEqual(6, waiting, "the five sources, and the plan of the project's first request")
        self.assertIn("6 questions waiting for an answer", refused[1]["error"]["message"])
        before_calls, grants_before = self.planner_calls(), self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0]
        status, body = self.end()
        self.assertEqual((200, "SUCCEEDED", True, 6), (status, body["outcome"], body["result"]["ended"], body["result"]["decisions_superseded"]), body)
        self.assertIn("6 questions waiting for an answer were closed", body["result"]["message"])
        self.assertEqual([], self.pending())
        for item in self.decisions_all():
            if item["work_project_id"] != self.project:
                continue
            self.assertEqual("SUPERSEDED", item["state"], item["source"])
            events = self.sql("SELECT state,choice,answer_text,actor FROM decision_events WHERE decision_id=? ORDER BY event_id", item["decision_id"])
            self.assertEqual(["PENDING", "SUPERSEDED"], [row[0] for row in events], "nothing was answered or applied")
            self.assertEqual((None, "The project was ended: No local model reads images"), (events[1][1], events[1][2]))
            self.assertEqual(1, len(self.sql("SELECT 1 FROM project_messages WHERE source_event=?", f"decision:{item['decision_id']}:superseded")), "one thread message each")
            (message,) = self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{item['decision_id']}:superseded")
            self.assertEqual("This question was closed and needs no answer. The project was ended: No local model reads images. Nothing was allowed, answered or sent.", message[0])
        self.assertEqual(6, len(self.sql("SELECT 1 FROM audit_events WHERE event_type='DECISION_SETTLED' AND details_json LIKE '%work_project.end%'")), "one audit row each")
        self.assertEqual("CANCELLED", self.state_of(ids["held"]), "the held request was canceled")
        self.assertEqual("CANCELLED", self.state_of(ids["plan"]), "the unconfirmed plan's request was canceled")
        self.assertNotIn("ALLOW", self.cloud_events(ids["held"]), "nothing was allowed")
        self.assertEqual(before_calls, self.planner_calls(), "nothing was planned or sent to any route")
        self.assertEqual(grants_before, self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0], "no directory was granted")
        self.assertEqual("ENDED", self.sql("SELECT state FROM work_projects WHERE work_project_id=?", self.project)[0][0])
        status, archived = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual((200, "SUCCEEDED", "ARCHIVED"), (status, archived["outcome"], archived["result"]["state"]), archived)

    def test_a_question_closed_by_ending_cannot_be_answered_later_and_nothing_runs(self) -> None:
        self.fill()
        closed = [item for item in self.decisions_all() if item["work_project_id"] == self.project]
        self.assertEqual((200, "SUCCEEDED"), (self.end()[0], "SUCCEEDED"))
        calls, grants = self.planner_calls(), self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0]
        for item in closed:
            for choice in ("recommended", "alternative"):
                if item["source"] in ("clarification", "agent_question") and choice != "other":
                    continue
                status, body = self.try_intent("alice-phone", "decision.answer", item["decision_id"], {"choice": choice})
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), (item["source"], choice, body))
        self.assertEqual((calls, grants), (self.planner_calls(), self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0]))
        self.assertEqual({"SUPERSEDED"}, {item["state"] for item in self.decisions_all()})
        self.assertNotIn("ALLOW", self.cloud_events(self.sql("SELECT source_ref FROM decisions WHERE source='cloud_analysis'")[0][0]))

    def test_ending_again_is_refused_and_writes_nothing_and_the_sweep_does_not_reopen_anything(self) -> None:
        self.fill()
        self.assertEqual(200, self.end()[0])
        self.sweep()
        counts = (self.sql("SELECT COUNT(*) FROM decision_events")[0][0], len(self.sql("SELECT 1 FROM project_messages WHERE source_event LIKE 'decision:%'")))
        status, body = self.end()
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("already ended", body["error"]["message"])
        self.sweep()
        self.assertEqual(counts, (self.sql("SELECT COUNT(*) FROM decision_events")[0][0], len(self.sql("SELECT 1 FROM project_messages WHERE source_event LIKE 'decision:%'"))))

    def test_another_project_keeps_its_pending_decisions(self) -> None:
        other = self.begin(text="Another project")["work_project_id"]
        self.share(other, "Bob", "collaborator")
        self.fill()
        self.fill(other)
        self.assertEqual(200, self.end()[0])
        self.assertEqual(6, len(self.pending(other)), "all of the other project")

    def test_a_collaborator_cannot_end_and_nothing_is_closed(self) -> None:
        self.fill()
        before = len(self.pending())
        status, body = self.end("bob-phone")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(before, len(self.pending()))
        self.assertEqual("ACTIVE", self.sql("SELECT state FROM work_projects WHERE work_project_id=?", self.project)[0][0])

    def test_a_project_without_questions_ends_as_before(self) -> None:
        status, body = self.end()
        self.assertEqual((200, 0), (status, body["result"]["decisions_superseded"]), body)
        self.assertNotIn("closed", body["result"]["message"])


class AlreadyEndedTests(EndWorld):
    """The operator's case: the project ended BEFORE ending closed questions, so it is ENDED and its questions still wait.  Archive and delete close them in their own transaction."""

    def ended_with_waiting_questions(self) -> dict:
        ids = self.fill()
        with patch.object(self.service.decisions, "supersede_for_project", return_value=[]):      # (what End did before this fix)
            status, body = self.end()
        self.assertEqual((200, 0), (status, body["result"]["decisions_superseded"]), body)
        self.assertEqual(6, len(self.pending()), "the questions still wait")
        return ids

    def test_an_ended_project_with_waiting_questions_archives_and_closes_them_with_the_reason(self) -> None:
        ids = self.ended_with_waiting_questions()
        calls, grants = self.planner_calls(), self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0]
        status, body = self.try_intent("alice-phone", "work_project.archive", self.project, {})
        self.assertEqual((200, "SUCCEEDED", "ARCHIVED", 6), (status, body["outcome"], body["result"]["state"], body["result"]["decisions_superseded"]), body)
        self.assertIn("6 questions still waiting for an answer were closed.", body["result"]["message"])
        closed = [item for item in self.decisions_all() if item["work_project_id"] == self.project]
        self.assertEqual({"cloud_analysis", "directory_access", "plan_confirmation", "clarification", "agent_question"}, {item["source"] for item in closed})
        for item in closed:
            events = self.sql("SELECT state,choice,answer_text FROM decision_events WHERE decision_id=? ORDER BY event_id", item["decision_id"])
            self.assertEqual([("PENDING", None, None), ("SUPERSEDED", None, "The project was archived after it ended")], events, item["source"])
            (message,) = self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{item['decision_id']}:superseded")
            self.assertEqual("This question was closed and needs no answer. The project was archived after it ended. Nothing was allowed, answered or sent.", message[0])
        self.assertEqual(6, len(self.sql("SELECT 1 FROM audit_events WHERE event_type='DECISION_SETTLED' AND details_json LIKE '%work_project.archive%'")))
        self.assertEqual((calls, grants), (self.planner_calls(), self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0]), "nothing was planned, sent or granted")
        self.assertNotIn("ALLOW", self.cloud_events(ids["held"]))
        for item in closed:      # a closed question cannot be answered later
            for choice in ("recommended", "alternative"):
                if item["source"] in ("clarification", "agent_question"):
                    continue
                _status, answered = self.try_intent("alice-phone", "decision.answer", item["decision_id"], {"choice": choice})
                self.assertNotEqual("SUCCEEDED", answered.get("outcome"), (item["source"], answered))
        self.assertEqual(grants, self.sql("SELECT COUNT(*) FROM project_path_grants")[0][0])

    def test_an_ended_project_with_waiting_questions_deletes_the_same_way(self) -> None:
        self.ended_with_waiting_questions()
        name = self.sql("SELECT name FROM work_projects WHERE work_project_id=?", self.project)[0][0]
        status, body = self.try_intent("alice-phone", "work_project.delete", self.project, {"confirm_name": name})
        self.assertEqual((200, "SUCCEEDED", "DELETED", 6), (status, body["outcome"], body["result"]["state"], body["result"]["decisions_superseded"]), body)
        self.assertEqual({"The project was deleted after it ended"}, {row[0] for row in self.sql("SELECT answer_text FROM decision_events WHERE state='SUPERSEDED'")})

    def test_an_unfinished_step_still_blocks_an_ended_project_and_nothing_is_closed(self) -> None:
        self.ended_with_waiting_questions()
        name = self.sql("SELECT name FROM work_projects WHERE work_project_id=?", self.project)[0][0]
        with patch.object(self.service, "_wp_outside_work", return_value={"requests": 0, "steps": 1}):
            for intent, params, action in (("work_project.archive", {}, "archive"), ("work_project.delete", {"confirm_name": name}, "delete")):
                status, body = self.try_intent("alice-phone", intent, self.project, params)
                self.assertEqual(422, status, body)
                done = "archived" if action == "archive" else "deleted"
                self.assertEqual(f"This project still has work in progress (1 unfinished step), so it cannot be {done}. The project is already ended, so wait until they finish, then {action} it. Nothing was changed.",
                                 body["error"]["message"])
                self.assertNotIn("code", body["error"], "ending it again would change nothing, so no page offers it")
                self.assertEqual(6, len(self.pending()), "the closing was rolled back with the refusal")
        self.assertEqual("ENDED", self.sql("SELECT state FROM work_projects WHERE work_project_id=?", self.project)[0][0])


class WordingTests(EndWorld):
    def refusal(self, verb: str, **outside: int) -> str:
        from forgecommand.projects import WorkProjectError
        with self.assertRaises(WorkProjectError) as caught, self.db.transaction() as connection:
            self.service.work_projects._require_idle(connection, self.project, outside, verb)
        return str(caught.exception)

    def test_each_count_has_its_own_plural_for_archive_and_delete(self) -> None:
        cases = [({"requests": 1}, "1 unfinished request"), ({"requests": 2}, "2 unfinished requests"), ({"steps": 1}, "1 unfinished step"), ({"steps": 2}, "2 unfinished steps")]
        for verb, action in (("archived", "archive"), ("deleted", "delete")):
            for outside, phrase in cases:
                with self.subTest(verb=verb, phrase=phrase):
                    self.assertEqual(f"This project still has work in progress ({phrase}), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed.", self.refusal(verb, **outside))

    def test_questions_and_instructions_have_their_plural_too(self) -> None:
        for count, phrase in ((1, "1 question waiting for an answer"), (2, "2 questions waiting for an answer")):
            self.raw("DELETE FROM decision_events WHERE 0")
            for index in range(count):
                self.raw("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'clarification',?,'[]','Which?',1,?)",
                         f"dc-{count}{index:015x}", self.project, f"rq-{count}{index:015x}:q", "2026-10-30T00:00:00+00:00")
                self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'PENDING','controller','2026-10-30T00:00:00+00:00')", f"dc-{count}{index:015x}")
            with self.subTest(count=count):
                self.assertIn(f"({phrase}), so it cannot be archived. End the project to stop them, then archive it.", self.refusal("archived"))
            self.raw("INSERT INTO decision_events(decision_id,state,actor,created_at) SELECT decision_id,'EXPIRED','controller','2026-10-30T00:00:00+00:00' FROM decisions WHERE work_project_id=?", self.project)
        from forgecommand.project_instructions import ProjectInstructions
        for count, phrase in ((1, "1 queued or running instruction"), (2, "2 queued or running instructions")):
            ProjectInstructions(self.db).queue(self.project, f"Then do step {count}", author_id=self.account_ids["Alice"], principal_id="alice-phone", is_local=False, actor="alice-phone")
            if count == 2:
                continue
            with self.subTest(phrase=phrase):
                self.assertIn(f"({phrase}), so", self.refusal("archived"))
        ProjectInstructions(self.db).queue(self.project, "A third", author_id=self.account_ids["Alice"], principal_id="alice-phone", is_local=False, actor="alice-phone")
        self.assertIn("(3 queued or running instructions), so", self.refusal("archived"))

    def test_an_ended_project_is_not_told_to_end_again(self) -> None:
        self.raw("UPDATE work_projects SET state='ENDED',closed_at=? WHERE work_project_id=?", "2026-10-30T00:00:00+00:00", self.project)
        message = self.refusal("archived", steps=1)
        self.assertNotIn("End the project", message)
        self.assertIn("The project is already ended, so wait until they finish, then archive it.", message)

    def test_the_refusal_reaches_the_person_in_plain_words(self) -> None:
        self.fill()
        status, body = self.try_intent("alice-phone", "work_project.delete", self.project, {"confirm_name": self.sql("SELECT name FROM work_projects WHERE work_project_id=?", self.project)[0][0]})
        self.assertEqual(422, status, body)
        self.assertIn("so it cannot be deleted. End the project to stop them, then delete it. Nothing was changed.", body["error"]["message"])


# ================================================================================================ the page
from tests.test_work_project_lifecycle_page import sidebar      # noqa: E402  (the real sidebar.js under node, with the small DOM of the lifecycle page tests)
from tests.work_page_world import TEMPLATES                      # noqa: E402

LIVE = "This project still has work in progress (1 unfinished request, 2 questions waiting for an answer), so it cannot be {verb}. End the project to stop them, then {action} it. Nothing was changed."
HELPERS = r"""
const LIVE=(verb,action)=>%s.replace('{verb}',verb).replace('{action}',action);
const offer=()=>all(sheet(),x=>x.className==='proj-end-offer')[0]||null;
const openEnd=()=>all(offer(),x=>x.tag==='button'&&x.textContent==='End project')[0];
const reasonBox=()=>all(offer(),x=>x.tag==='input')[0];
const endConfirm=()=>all(offer(),x=>x.tag==='button'&&x.textContent==='End the project')[0];
const endError=()=>all(offer(),x=>x.className==='error')[0].textContent;
const status=()=>part(sheet(),x=>x.getAttribute&&x.getAttribute('role')==='status');
const archiveWorld=(ended)=>{
  FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
  postReply=envelope=>{
    if(envelope.intent_type==='work_project.end'){FACTS[pid(1)]={state:'ENDED',name:'Project 1'};return ended?ended(envelope):response(200,{outcome:'SUCCEEDED',result:{ended:true,complete:true,decisions_superseded:2}});}
    if(FACTS[pid(1)].state==='ACTIVE')return response(422,{error:{message:LIVE('archived','archive'),type:'LiveWorkBlocks',code:'live_work_end_clears'}});
    return response(200,{outcome:'SUCCEEDED',result:{}});
  };
};
""" % json.dumps(LIVE)


class PageTests(unittest.TestCase):
    def page(self, body: str) -> dict:
        return sidebar(self, HELPERS + body)

    def test_the_archive_window_offers_end_project_takes_a_reason_ends_and_archives_without_closing(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
archiveWorld();
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
out.before={offered:offer()!==null};
confirmButton().click();await sleep(120);
out.refused={error:sheetError(),offered:offer()!==null,hasEnd:!!openEnd(),expanded:openEnd().getAttribute('aria-expanded'),formHidden:reasonBox().parent.hidden,
  orderOk:sheet().children.indexOf(offer())>sheet().children.indexOf(all(sheet(),x=>x.className==='buttons')[0]),intro:offer().children[0].textContent};
openEnd().click();await sleep(20);
out.opened={expanded:openEnd().getAttribute('aria-expanded'),formHidden:reasonBox().parent.hidden,focus:focusLog[focusLog.length-1],label:all(offer(),x=>x.tag==='label')[0].textContent,max:reasonBox().maxLength};
endConfirm().click();await sleep(40);
out.empty={error:endError(),posts:posts.length};
reasonBox().value='No local model reads images';endConfirm().click();await sleep(250);
out.ended={posts:posted(),open:!sheet().hidden,title:sheetTitle(),offered:offer()!==null,confirmEnabled:!confirmButton().disabled,confirm:confirmButton().textContent,
  status:status().textContent,statusShown:!status().hidden,focus:focusLog[focusLog.length-1],said:said(),error:sheet()&&all(sheet(),x=>x.className==='error').map(x=>x.hidden)};
confirmButton().click();await sleep(150);
out.archived={posts:posted(),closed:sheet().hidden,said:said()};
""")
        self.assertFalse(seen["before"]["offered"], "the choice is not shown until live work refuses")
        refused = seen["refused"]
        self.assertIn("2 questions waiting for an answer", refused["error"])
        self.assertIn("End the project to stop them, then archive it.", refused["error"])
        self.assertEqual((True, True, "false", True), (refused["offered"], refused["hasEnd"], refused["expanded"], refused["formHidden"]))
        self.assertTrue(refused["orderOk"], "End project sits under the Archive button")
        self.assertIn("Nothing is deleted, allowed or answered for you", refused["intro"])
        opened = seen["opened"]
        self.assertEqual(("true", False, 500), (opened["expanded"], opened["formHidden"], opened["max"]))
        self.assertTrue(opened["focus"].startswith("|"), "the reason field (an input, no text) takes the focus")
        self.assertIn("(required;", opened["label"])
        self.assertEqual({"error": "Please say why you are ending this project. A reason is required.", "posts": 1}, seen["empty"], "an empty reason sends nothing (only the refused archive was sent)")
        sent = seen["ended"]["posts"]
        self.assertEqual(["work_project.archive", "work_project.end"], [item["intent"] for item in sent])
        end = sent[1]
        self.assertEqual(("pj-0000000000000001", {"reason": "No local model reads images"}, "e" * 64), (end["target"], end["params"], end["digest"]))
        self.assertTrue(end["key"])
        self.assertNotEqual(sent[0]["key"], end["key"])
        window = seen["ended"]
        self.assertEqual((True, "Archive this project", False, True, "Archive the project"), (window["open"], window["title"], window["offered"], window["confirmEnabled"], window["confirm"]),
                         "the window stayed open, was read again, and Archive works; the End choice is gone")
        self.assertIn("You can archive it now.", window["status"])
        self.assertTrue(window["statusShown"])
        self.assertTrue(window["focus"].endswith("Archive the project"), window["focus"])
        self.assertTrue(window["said"].startswith("Ended."))
        archive = seen["archived"]
        self.assertEqual(["work_project.archive", "work_project.end", "work_project.archive"], [item["intent"] for item in archive["posts"]])
        self.assertEqual(3, len({item["key"] for item in archive["posts"]}), "a key of its own for each")
        self.assertTrue(archive["closed"])
        self.assertTrue(archive["said"].startswith("Archived."))

    def test_the_reason_can_be_sent_with_the_keyboard_and_the_choice_can_be_folded_away(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
archiveWorld();
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(60);confirmButton().click();await sleep(120);
openEnd().click();await sleep(10);
const back=all(offer(),x=>x.tag==='button'&&x.textContent==='Do not end it')[0];back.click();await sleep(10);
out.folded={expanded:openEnd().getAttribute('aria-expanded'),formHidden:reasonBox().parent.hidden,focus:focusLog[focusLog.length-1]};
openEnd().click();await sleep(10);
reasonBox().value='Stale';const enter=key(reasonBox(),'Enter');await sleep(250);
out.enter={prevented:enter.prevented,intents:posted().map(p=>p.intent),confirmEnabled:!confirmButton().disabled};
const tabbable=all(sheet(),x=>(x.tag==='button'||x.tag==='input')&&!x.hidden&&!x.disabled);
out.tab=tabbable.length>0;
""")
        self.assertEqual("false", seen["folded"]["expanded"])
        self.assertTrue(seen["folded"]["formHidden"])
        self.assertTrue(seen["folded"]["focus"].endswith("End project"), "the focus goes back to the button that opened it")
        self.assertEqual((True, ["work_project.archive", "work_project.end"], True), (seen["enter"]["prevented"], seen["enter"]["intents"], seen["enter"]["confirmEnabled"]))

    def test_delete_has_the_same_choice_and_the_name_is_typed_again(self) -> None:
        seen = self.page(r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
postReply=envelope=>{
  if(envelope.intent_type==='work_project.end'){FACTS[pid(1)]={state:'ENDED',name:'Project 1'};return response(200,{outcome:'SUCCEEDED',result:{ended:true,complete:true}});}
  if(FACTS[pid(1)].state==='ACTIVE')return response(422,{error:{message:LIVE('deleted','delete'),type:'LiveWorkBlocks',code:'live_work_end_clears'}});
  return response(200,{outcome:'SUCCEEDED',result:{}});
};
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Delete');await sleep(60);
all(sheet(),x=>x.tag==='input')[0].value='Project 1';confirmButton().click();await sleep(120);
out.refused={error:sheetError(),offered:offer()!==null};
openEnd().click();reasonBox().value='Not needed';endConfirm().click();await sleep(250);
out.after={title:sheetTitle(),confirm:confirmButton().textContent,enabled:!confirmButton().disabled,status:status().textContent,nameBox:all(sheet(),x=>x.tag==='input').map(x=>x.value)};
""")
        self.assertIn("so it cannot be deleted. End the project to stop them, then delete it.", seen["refused"]["error"])
        self.assertTrue(seen["refused"]["offered"])
        self.assertEqual(("Delete this project", "Delete the project", True), (seen["after"]["title"], seen["after"]["confirm"], seen["after"]["enabled"]))
        self.assertIn("You can delete it now.", seen["after"]["status"])
        self.assertEqual([""], [value for value in seen["after"]["nameBox"] if value == ""][:1], "the name field is empty again: the name is typed again")

    def test_an_end_that_fails_says_why_in_plain_words_and_keeps_the_window(self) -> None:
        seen = self.page(r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
archiveWorld(()=>response(200,{outcome:'SUCCEEDED',result:{ended:false,complete:false,message:'1 of 2 items were stopped and 1 could not be stopped, so the work project was not ended.'}}));
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(60);confirmButton().click();await sleep(120);
openEnd().click();reasonBox().value='Done';endConfirm().click();await sleep(200);
out.notEnded={error:endError(),open:!sheet().hidden,retry:!endConfirm().disabled,title:sheetTitle()};
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
postReply=()=>response(403,{error:{message:'Your role in this project (collaborator) does not allow that. It needs the owner.'}});
endConfirm().click();await sleep(200);
out.refused={error:endError(),retry:!endConfirm().disabled};
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};postReply=()=>{throw new Error('network');};
endConfirm().click();await sleep(200);
out.noAnswer=endError();
""")
        self.assertIn("could not be stopped, so the work project was not ended", seen["notEnded"]["error"])
        self.assertEqual((True, True, "Archive this project"), (seen["notEnded"]["open"], seen["notEnded"]["retry"], seen["notEnded"]["title"]))
        self.assertIn("does not allow that", seen["refused"]["error"])
        self.assertTrue(seen["refused"]["retry"])
        self.assertIn("it is not known whether the project was ended", seen["noAnswer"])

    def test_an_ended_project_with_live_work_is_not_offered_to_end_again(self) -> None:
        seen = self.page(r"""
FACTS[pid(1)]={state:'ENDED',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1,{state:'ENDED'})])});await sleep(120);
postReply=()=>response(422,{error:{message:'This project still has work in progress (1 unfinished step), so it cannot be archived. The project is already ended, so wait until they finish, then archive it. Nothing was changed.',type:'WorkProjectError'}});
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(60);confirmButton().click();await sleep(120);
out.offered=offer()!==null;out.error=sheetError();
""")
        self.assertFalse(seen["offered"])
        self.assertIn("already ended", seen["error"])

    def test_the_stylesheet_and_script_for_the_choice_are_phone_ready_and_markup_free(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("@media (max-width:39.99rem){.proj-sheet .proj-end-offer>button{inline-size:100%;justify-self:stretch}}", css)
        line = next(item for item in css.splitlines() if item.startswith(".proj-sheet .proj-end-offer{"))
        self.assertNotRegex(line, r"#[0-9a-fA-F]{3,8}(?![\w-])")
        self.assertIn("min-block-size:44px", css[css.index(".proj-sheet .proj-end-offer>button"):][:120])
        script = (TEMPLATES / "sidebar.js").read_text()
        self.assertNotRegex(script, r"innerHTML|outerHTML|insertAdjacentHTML")
        self.assertIn("work_project.end", script)


if __name__ == "__main__":
    unittest.main()
