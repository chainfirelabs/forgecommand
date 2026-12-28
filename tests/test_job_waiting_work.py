"""FC-31.6k2 (D-168): on the Status page's Jobs card, "Work is waiting for this job" leads to that work.

Server: each job in the Jobs panel carries ``waiting_work`` = ``{count, items}``.  ``count`` is all the waiting work; ``items`` is at most five tasks this reader may read, each with a title and a link the
reader may open (the review page of its request, else its thread, else the Work page's "needs you" section for approval advice).  Work the reader may not read is counted and never named or linked.
Page (node, the same tiny fake DOM as the other Jobs tests): one item is a sentence with a link, several are a count with a short list and an "and N more." line, an unsafe link is text.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import project_messages as pm
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_job_pages import JOBS, run_status
from tests.test_status_pages import SHELL_DOM


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WaitingWorkTests(LevelWorld):
    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        self.request_id = self.running["request_id"]
        self.project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (self.request_id,))[0][0])
        self.service.work_projects.set_member(self.project, "Alice", "collaborator", "test")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='AUTOMATED_REVIEW' WHERE task_id=?", (self.task,))

    def waiting_for(self, device: str, job: str = "reviewer") -> dict:
        status, _headers, body = self.get("/api/v1/job-lists", self.people[device])
        self.assertEqual(200, status, body)
        return next(item for item in body["jobs"]["jobs"] if item["job"] == job)["waiting_work"]

    def opens(self, device: str, link: str) -> None:
        status, _headers, _body = self.get(link, self.people[device])
        self.assertEqual(200, status, link)

    def test_a_task_a_request_made_leads_to_its_review_page_and_the_link_opens(self) -> None:
        waiting = self.waiting_for("alice-phone")
        self.assertEqual(1, waiting["count"])
        self.assertEqual([self.task], [item["task_id"] for item in waiting["items"]])
        self.assertEqual(f"/review/{self.request_id}", waiting["items"][0]["link"])
        self.assertTrue(waiting["items"][0]["title"])
        self.opens("alice-phone", waiting["items"][0]["link"])

    def test_a_task_with_no_request_leads_to_its_thread_and_the_link_opens(self) -> None:
        with self.db.transaction() as connection:
            pm.append(connection, self.project, "event", "controller", "A step is in review", "audit:test-1", refs={"task": self.task})
        with patch("forgecommand.queries._requests_of_tasks", return_value={}):      # (a task no request made; the link rows are an immutable ledger)
            item = self.waiting_for("alice-phone")["items"][0]
        self.assertRegex(item["link"], r"^/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}$")
        self.opens("alice-phone", item["link"])

    def test_a_task_the_reader_may_not_read_is_counted_and_never_named_or_linked(self) -> None:
        waiting = self.waiting_for("bob-phone")
        self.assertEqual(1, waiting["count"])
        self.assertEqual([], waiting["items"])
        status, _headers, body = self.get("/api/v1/job-lists", self.people["bob-phone"])
        self.assertNotIn(self.task, json.dumps(body))
        self.assertNotIn(self.request_id, json.dumps(body))

    def test_approval_advice_that_is_waiting_leads_to_the_work_page_when_nothing_better_exists(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (self.task,))
        with patch("forgecommand.queries._requests_of_tasks", return_value={}):
            item = self.waiting_for("alice-phone", "approval_recommender")["items"][0]
        self.assertEqual("/work#needs-heading", item["link"])

    def test_with_no_reading_there_are_no_items_and_a_failure_keeps_the_count(self) -> None:
        job_intents = self.service.job_intents
        subjects = {"reviewer": [self.task, "task-b"], "answerer": []}
        none = job_intents.waiting_work(subjects, None)
        self.assertEqual({"count": 2, "items": []}, none["reviewer"])

        class Broken:
            def task_ok(self, *_args):
                raise RuntimeError("unreadable")
        self.assertEqual({"count": 2, "items": []}, job_intents.waiting_work(subjects, Broken())["reviewer"])

    def test_at_most_five_items_are_listed_in_task_order(self) -> None:
        job_intents = self.service.job_intents
        reading = self.service.reading(self.principal("root-phone"))
        subjects = {"reviewer": [f"task-{number}" for number in range(8, 0, -1)]}
        shown = job_intents.waiting_work(subjects, reading)["reviewer"]
        self.assertEqual(8, shown["count"])
        self.assertLessEqual(len(shown["items"]), 5)
        self.assertEqual([item["task_id"] for item in shown["items"]], sorted(item["task_id"] for item in shown["items"]))


CASES = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  const run=async(waiting)=>{const L=JOBLISTS();const reviewer=L.jobs.jobs[1];reviewer.work_waiting=true;if(waiting)reviewer.waiting_work=waiting;
    jboot(OPERATOR,L);await sleep(400);
    const card=all(E('jobs'),n=>n.dataset&&n.dataset.job==='reviewer')[0];
    const links=all(card,n=>n.tag==='a').map(n=>({text:n.textContent,href:n.getAttribute('href'),label:n.getAttribute('aria-label')}));
    return {text:card.textContent,links:links};};
  out.one=await run({count:1,items:[{task_id:'task-1',title:'Fix the login page',link:'/review/rq-0123456789abcdef'}]});
  out.oneHidden=await run({count:1,items:[]});
  out.noShape=await run(null);
  out.many=await run({count:4,items:[{task_id:'task-1',title:'Fix the login page',link:'/review/rq-0123456789abcdef'},{task_id:'task-2',title:'Second',link:'/work/pj-0123456789abcdef/m-0123456789abcdef'},{task_id:'task-3',title:'Plain'}]});
  out.unsafe=await run({count:1,items:[{task_id:'task-9',title:'Bad',link:'javascript:alert(1)'}]});
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class WaitingWorkPageTests(unittest.TestCase):
    def test_one_piece_of_work_is_a_sentence_with_a_link_and_a_hidden_one_is_the_old_sentence(self) -> None:
        seen = run_status(self, CASES)
        self.assertIn("Work is waiting for this job: Fix the login page.", seen["one"]["text"])
        self.assertEqual([{"text": "Fix the login page", "href": "/review/rq-0123456789abcdef", "label": "open the review of Fix the login page"}], seen["one"]["links"])
        for key in ("oneHidden", "noShape"):
            self.assertIn("Work is waiting for this job.", seen[key]["text"])
            self.assertEqual([], seen[key]["links"])

    def test_several_are_counted_listed_and_the_ones_that_cannot_be_opened_are_said(self) -> None:
        many = run_status(self, CASES)["many"]
        self.assertIn("4 pieces of work are waiting for this job.", many["text"])
        self.assertEqual(["/review/rq-0123456789abcdef", "/work/pj-0123456789abcdef/m-0123456789abcdef"], [link["href"] for link in many["links"]])
        self.assertIn("Plain", many["text"])
        self.assertIn("and 1 more.", many["text"])

    def test_a_link_outside_the_safe_paths_is_shown_as_text(self) -> None:
        unsafe = run_status(self, CASES)["unsafe"]
        self.assertEqual([], unsafe["links"])
        self.assertIn("Bad", unsafe["text"])


if __name__ == "__main__":
    unittest.main()
