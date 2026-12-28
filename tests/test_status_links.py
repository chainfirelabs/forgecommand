"""F-108: the Status page's "Waiting for your decision" count and its active work items lead somewhere.

Server side: the dashboard snapshot adds (never changes) ``work_counts_effective`` (a step a person approved in SHADOW mode is "Approved, not merged", by the one rule
``operator_state.approval_record``), and each active work item carries the ``request_id`` of the request that made it and a ``link`` path, resolved for the whole list
without a query per row.  A request id is sent only to a reader who may open that request, and never on a row shown only as a shape.

Page side (node, the same tiny fake DOM the other Status tests use): the count and the work item are real links; every other count is a plain number; a row with no
link, and an anonymised row, have none.
"""
from __future__ import annotations

import io
import json
import shutil
import sqlite3
import subprocess
import unittest

from forgecommand import visibility
from forgecommand.queries import QueryService
from forgecommand.service import make_handler
from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND
from tests.test_attention import AttentionWorld
from tests.test_request_pages import TEMPLATES
from tests import test_shadow_approval_settled as settled
from tests.test_status_pages import SHELL_DOM
from tests.composed_pages import page_text

RQ_ONE = "rq-0123456789abcdef"
RQ_SET = "rq-fedcba9876543210"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SnapshotLinkTests(AttentionWorld):
    """The dashboard snapshot, with the SHADOW fixture the F-086 tests use (a step a person approved stays in its decision state)."""

    prepare, approve = settled.SettledApprovalTests.prepare, settled.SettledApprovalTests.approve
    objective = settled.SettledObjectiveTests.objective

    def snapshot(self, reading: visibility.Reading | None = None) -> dict:
        return QueryService(self.controller.db.path).project("dashboard", limit=50, reading=reading)["data"]

    def link_request(self, plan_id: str, request_id: str, linked_at: str = "2026-10-07T00:00:00+00:00") -> None:
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan_id, request_id, linked_at))
        raw.commit()

    def row(self, snapshot: dict, task_id: str) -> dict:
        return next(row for row in snapshot["active_tasks"] if row["task_id"] == task_id)

    # ---- the counts
    def test_an_approved_step_is_counted_as_approved_not_merged_and_the_stored_counts_stay_as_they_are(self) -> None:
        self.prepare("T1")
        self.ready_for_review("T2", state="HUMAN_APPROVAL_REQUIRED")
        stored_before = self.snapshot()["work_counts"]
        self.assertEqual(2, stored_before["HUMAN_APPROVAL_REQUIRED"])
        self.assertEqual(2, self.snapshot()["work_counts_effective"]["HUMAN_APPROVAL_REQUIRED"], "nothing is approved yet: both wait for a person")
        self.assertNotIn("APPROVED_NOT_MERGED", self.snapshot()["work_counts_effective"])
        self.approve("T1")
        data = self.snapshot()
        self.assertEqual(stored_before, data["work_counts"], "additive: the stored-state counts are unchanged")
        effective = data["work_counts_effective"]
        self.assertEqual(1, effective["HUMAN_APPROVAL_REQUIRED"])
        self.assertEqual(1, effective["APPROVED_NOT_MERGED"])
        self.assertEqual(sum(stored_before.values()), sum(effective.values()), "every work item is still counted exactly once")
        self.assertEqual(sorted(effective), list(effective), "stable order")

    def test_when_every_decision_is_approved_no_waiting_count_remains(self) -> None:
        self.prepare("T1")
        self.approve("T1")
        effective = self.snapshot()["work_counts_effective"]
        self.assertNotIn("HUMAN_APPROVAL_REQUIRED", effective)
        self.assertEqual(1, effective["APPROVED_NOT_MERGED"])

    def test_a_new_entry_into_the_decision_state_is_waiting_again(self) -> None:
        self.prepare("T1")
        self.approve("T1")
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="re-entered", controller_version="t", policy_version="t",
                          task_id="T1", details={"from": "REWORK", "to": "HUMAN_APPROVAL_REQUIRED"})
        effective = self.snapshot()["work_counts_effective"]
        self.assertEqual(1, effective["HUMAN_APPROVAL_REQUIRED"])
        self.assertNotIn("APPROVED_NOT_MERGED", effective)

    # ---- the active work items
    def test_a_task_a_request_made_links_to_that_requests_review_page(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        row = self.row(self.snapshot(), "T1")
        self.assertEqual((RQ_ONE, f"/review/{RQ_ONE}"), (row["request_id"], row["link"]))
        self.assertTrue(row["needs_decision"])

    def test_the_newest_link_wins_when_a_plan_was_linked_twice(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, "rq-aaaaaaaaaaaaaaaa", "2026-10-06T00:00:00+00:00")
        self.link_request(plan_id + "-x", "rq-bbbbbbbbbbbbbbbb", "2026-10-08T00:00:00+00:00")   # another plan: not this task's
        self.assertEqual("rq-aaaaaaaaaaaaaaaa", self.row(self.snapshot(), "T1")["request_id"])

    def test_a_step_of_a_set_of_work_across_a_group_links_to_the_sets_request(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)",
                    ("set-0123456789abcdef", RQ_SET, "group-1", 1, "[]", 0, "2026-10-07T00:00:00+00:00", "test"))
        raw.execute("INSERT INTO work_set_members(set_id,repository_id,version,objective_plan_id,base_sha,created_at) VALUES(?,?,?,?,?,?)",
                    ("set-0123456789abcdef", "example/forgecommand", 1, plan_id, "a" * 40, "2026-10-07T00:00:00+00:00"))
        raw.commit()
        self.assertEqual(f"/review/{RQ_SET}", self.row(self.snapshot(), "T1")["link"])

    def test_a_task_no_request_made_that_needs_a_decision_links_to_the_work_page_section_and_otherwise_has_no_link(self) -> None:
        self.prepare("T1")                                       # made from the command line, waiting for a person
        self.ready_for_review("T2", state="READY")                # made from the command line, nothing to decide
        data = self.snapshot()
        waiting, plain = self.row(data, "T1"), self.row(data, "T2")
        self.assertEqual(("/work#needs-heading", True), (waiting["link"], waiting["needs_decision"]))
        self.assertNotIn("request_id", waiting)
        self.assertNotIn("link", plain)
        self.assertNotIn("request_id", plain)
        self.assertFalse(plain["needs_decision"])

    def test_an_approved_step_is_settled_in_words_and_no_longer_sends_a_person_to_decide(self) -> None:
        self.prepare("T1")
        self.approve("T1")
        row = self.row(self.snapshot(), "T1")
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", row["state"], "the stored state is unchanged")
        self.assertEqual("APPROVED_NOT_MERGED", row["effective_state"])
        self.assertTrue(row["approval_recorded"])
        self.assertFalse(row["needs_decision"])
        self.assertNotIn("link", row, "approved, no request: nothing is waiting, so the Work page has nothing to show for it")

    def test_the_whole_list_is_resolved_without_a_query_per_row(self) -> None:
        self.prepare("T1")
        self.objective("T1")
        import forgecommand.queries as queries
        real = queries._requests_of_tasks
        calls: list[int] = []

        def counted(connection, task_ids):
            calls.append(len(task_ids))
            return real(connection, task_ids)
        queries._requests_of_tasks = counted
        try:
            shown = len(self.snapshot()["active_tasks"])
        finally:
            queries._requests_of_tasks = real
        self.assertEqual([shown], calls, "one resolution for the whole list")
        self.assertGreaterEqual(shown, 4, "several rows, one resolution")

    # ---- who may be sent a request id
    def test_a_reader_who_cannot_open_the_request_is_sent_no_request_id_and_a_task_that_needs_a_decision_still_leads_to_the_work_page(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        opened: list[str] = []

        def nobody(request_id: str) -> bool:
            opened.append(request_id)
            return False
        reading = visibility.Reading(False, False, lambda task_id, repository_id: True, lambda repository_id: True, nobody)
        row = self.row(self.snapshot(reading), "T1")
        self.assertEqual([RQ_ONE], opened)
        self.assertNotIn("request_id", row)
        self.assertEqual("/work#needs-heading", row["link"])
        self.assertNotIn(RQ_ONE, json.dumps(self.snapshot(reading)))

    def test_a_reader_who_can_open_the_request_gets_the_link(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        reading = visibility.Reading(False, False, lambda task_id, repository_id: True, lambda repository_id: True, lambda request_id: request_id == RQ_ONE)
        self.assertEqual(f"/review/{RQ_ONE}", self.row(self.snapshot(reading), "T1")["link"])

    def test_a_row_the_reader_may_not_read_is_a_shape_with_no_task_no_request_and_no_link(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        reading = visibility.Reading(False, False, lambda task_id, repository_id: False, lambda repository_id: False, lambda request_id: True)
        rows = self.snapshot(reading)["active_tasks"]
        text = json.dumps(rows)
        for secret in ('"T1"', '"task_id"', RQ_ONE, "/review/", "example/forgecommand", "request_id", "link", "needs_decision", "effective_state"):
            self.assertNotIn(secret, text, secret)
        self.assertTrue(all(row.get("anonymous") for row in rows))
        self.assertEqual({"anonymous", "title", "state", "updated_at"}, set(rows[0]))

    def test_an_administrator_sees_the_link_only_while_the_request_still_exists(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        self.assertEqual(f"/review/{RQ_ONE}", self.row(self.snapshot(visibility.Reading(True, True, request_ok=lambda request_id: True)), "T1")["link"])
        gone = self.row(self.snapshot(visibility.Reading(True, True, request_ok=lambda request_id: False)), "T1")
        self.assertNotIn("request_id", gone)
        self.assertEqual("/work#needs-heading", gone["link"])

    def test_the_workstations_own_use_with_no_reading_is_unchanged(self) -> None:
        self.prepare("T1")
        plan_id = self.objective("T1")
        self.link_request(plan_id, RQ_ONE)
        self.assertEqual(RQ_ONE, self.row(self.snapshot(), "T1")["request_id"])

    def test_the_read_only_loopback_dashboard_serves_no_review_page_so_it_is_sent_no_request_id(self) -> None:
        self.prepare("T1")
        self.link_request(self.objective("T1"), RQ_ONE)
        handler_type = make_handler(str(self.controller.db.path))
        handler = object.__new__(handler_type)
        handler.path = "/api/v1/dashboard?limit=50"
        handler.wfile = io.BytesIO()
        response: dict = {}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda name, value: None
        handler.end_headers = lambda: None
        handler.do_GET()
        self.assertEqual(200, response["status"])
        text = handler.wfile.getvalue().decode()
        self.assertNotIn(RQ_ONE, text)
        row = self.row(json.loads(text)["data"], "T1")
        self.assertEqual("/work#needs-heading", row["link"])
        self.assertIn("work_counts_effective", json.loads(text)["data"])


class VisibilityLinkTests(unittest.TestCase):
    def test_work_link_is_never_a_guess(self) -> None:
        self.assertEqual(f"/review/{RQ_ONE}", visibility.work_link(RQ_ONE, False))
        self.assertEqual(f"/review/{RQ_ONE}", visibility.work_link(RQ_ONE, True))
        self.assertEqual("/work#needs-heading", visibility.work_link(None, True))
        self.assertIsNone(visibility.work_link(None, False))
        for bad in ("rq-short", "../../admin", "rq-0123456789ABCDEF", "javascript:alert(1)"):
            self.assertIsNone(visibility.work_link(bad, False), bad)

    def test_the_loopback_dashboard_serves_no_review_page_so_it_is_sent_no_request_id(self) -> None:
        data = {"active_tasks": [{"task_id": "T1", "request_id": RQ_ONE, "link": f"/review/{RQ_ONE}", "needs_decision": True},
                                 {"task_id": "T2", "request_id": RQ_ONE, "link": f"/review/{RQ_ONE}", "needs_decision": False}]}
        rows = visibility.strip_request_links(data)["active_tasks"]
        self.assertEqual([{"task_id": "T1", "needs_decision": True, "link": "/work#needs-heading"}, {"task_id": "T2", "needs_decision": False}], rows)
        self.assertEqual(RQ_ONE, data["active_tasks"][0]["request_id"], "the input is not changed")

    def test_the_full_reading_returns_the_same_snapshot_object(self) -> None:
        data = {"active_tasks": [{"task_id": "T1", "request_id": RQ_ONE, "link": f"/review/{RQ_ONE}", "needs_decision": False}], "work_counts": {}}
        self.assertIs(data, visibility.anonymise_dashboard(data, visibility.FULL))


class RequestLinkAccessTests(LevelWorld):
    """Through the real read route and real accounts: a request id reaches only a reader who may open that request, never on an anonymised row."""

    def setUp(self) -> None:
        super().setUp()
        self.bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        self.bobs_tasks = self.confirm("bob-phone", self.bobs)

    def active(self, principal: str) -> list[dict]:
        status, body = self.read(principal, "/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        return body["data"]["active_tasks"]

    def test_the_reader_is_sent_the_review_link_of_her_own_requests_only(self) -> None:
        rows = {row.get("task_id"): row for row in self.active("bob-phone")}
        mine = rows[self.bobs_tasks[0]]
        self.assertEqual((self.bobs["request_id"], f"/review/{self.bobs['request_id']}"), (mine["request_id"], mine["link"]))
        everything = json.dumps(self.active("bob-phone"))
        alice_request = self.running["request_id"]
        self.assertNotIn(alice_request, everything)
        for row in self.active("bob-phone"):
            if row.get("anonymous"):
                self.assertEqual({"anonymous", "title", "state", "updated_at"}, set(row))

    def test_an_administrator_is_sent_every_review_link(self) -> None:
        rows = {row["task_id"]: row for row in self.active("root-phone")}
        self.assertEqual(f"/review/{self.bobs['request_id']}", rows[self.bobs_tasks[0]]["link"])
        self.assertEqual(f"/review/{self.running['request_id']}", rows[self.tasks[0]]["link"])

    def test_a_grant_to_read_makes_the_other_projects_request_openable_and_so_linked(self) -> None:
        self.assertNotIn(self.running["request_id"], json.dumps(self.active("bob-phone")))
        self.grant("Bob", "read")
        rows = {row.get("task_id"): row for row in self.active("bob-phone")}
        self.assertEqual(f"/review/{self.running['request_id']}", rows[self.tasks[0]]["link"])

    def test_the_review_page_link_is_one_the_reader_can_really_open(self) -> None:
        for row in self.active("bob-phone"):
            if row.get("request_id"):
                status, _body = self.read("bob-phone", f"/api/v1/requests/{row['request_id']}")
                self.assertEqual(200, status, row)


PAGE = SHELL_DOM + r"""
const ANON=extra=>Object.assign({anonymous:true,title:'a task in a project not shared with you'},extra||{});
const RQ='rq-0123456789abcdef';
const ACTIVE=[
  {task_id:'T-REQ',display_name:'Item REQ',repository_id:'acme/one',state:'RUNNING',current_attempt:1,attempt_limit:3,request_id:RQ,link:'/review/'+RQ,needs_decision:false},
  {task_id:'T-DECIDE',display_name:'Item DECIDE',repository_id:'acme/one',state:'HUMAN_APPROVAL_REQUIRED',current_attempt:1,attempt_limit:3,needs_decision:true,link:'/work#needs-heading'},
  {task_id:'T-DONE',display_name:'Item DONE',repository_id:'acme/one',state:'HUMAN_APPROVAL_REQUIRED',effective_state:'APPROVED_NOT_MERGED',approval_recorded:true,current_attempt:2,attempt_limit:3,request_id:RQ,link:'/review/'+RQ,needs_decision:false},
  {task_id:'T-CLI',display_name:'Item CLI',repository_id:'acme/one',state:'READY',current_attempt:0,attempt_limit:3,needs_decision:false},
  ANON({state:'READY',updated_at:'u',link:'/review/'+RQ,request_id:RQ}),
  {task_id:'T-EVIL',display_name:'Item EVIL',repository_id:'acme/one',state:'READY',current_attempt:0,attempt_limit:3,link:'//evil.example/steal'}];
const COUNTS={QUEUED:2,HUMAN_APPROVAL_REQUIRED:3,CANCELED:7};
const EFFECTIVE={APPROVED_NOT_MERGED:1,CANCELED:7,HUMAN_APPROVAL_REQUIRED:3,QUEUED:2};
const links=node=>all(node,n=>n.tag==='a');
const view=node=>links(node).map(a=>({text:a.textContent,href:a.getAttribute('href'),label:a.getAttribute('aria-label'),tabIndex:a.tabIndex}));
(async()=>{
  const out={};
  const snapshot=data=>({data:Object.assign({local_integration:[],publications:[]},data),meta:{collected_at:'t',audit_high_watermark:1}});
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],has_more:false,kind:null,kinds:[]},meta:{}},'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':snapshot({work_counts:COUNTS,work_counts_effective:EFFECTIVE,active_tasks:ACTIVE})});
  await sleep(150);
  win.ForgeCards.get('counts').set(true);win.ForgeCards.get('active').set(true);await sleep(80);
  out.counts=all(ids.counts,n=>n.tag==='div'&&n.kids.some(k=>k.tag==='dt')).map(w=>({label:w.kids.find(k=>k.tag==='dt').textContent,value:w.kids.find(k=>k.tag==='dd').textContent,linked:links(w).length}));
  out.countLinks=view(ids.counts);
  out.rows=all(ids.active,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>{const cells=r.kids.filter(k=>k.tag==='td');return {item:cells[0].textContent,links:view(cells[0]),state:cells[2].textContent,otherLinks:cells.slice(1).reduce((s,c)=>s+links(c).length,0)};});
  // an older snapshot without the effective counts shows the stored states, still with the one link
  Object.keys(ids).forEach(k=>delete ids[k]);fetches=[];timers.length=0;
  const second=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],has_more:false,kind:null,kinds:[]},meta:{}},'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':snapshot({work_counts:{HUMAN_APPROVAL_REQUIRED:1,QUEUED:4},active_tasks:[]})});
  await sleep(150);second.ForgeCards.get('counts').set(true);await sleep(80);
  out.olderCounts=view(ids.counts);out.olderText=ids.counts.textContent;
  // nothing waiting: no link at all
  Object.keys(ids).forEach(k=>delete ids[k]);fetches=[];timers.length=0;
  const third=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],has_more:false,kind:null,kinds:[]},meta:{}},'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':snapshot({work_counts:{HUMAN_APPROVAL_REQUIRED:1},work_counts_effective:{APPROVED_NOT_MERGED:1},active_tasks:[]})});
  await sleep(150);third.ForgeCards.get('counts').set(true);await sleep(80);
  out.settledCounts=view(ids.counts);out.settledText=ids.counts.textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class StatusLinkPageTests(unittest.TestCase):
    def run_page(self) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        body = PAGE.replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))).replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
        done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_only_the_counts_that_lead_somewhere_are_links_and_each_names_where(self) -> None:
        seen = self.run_page()
        by_label = {item["label"]: item for item in seen["counts"]}
        self.assertEqual({"Approved, not merged", "Canceled", "Waiting for your decision", "Waiting to start"}, set(by_label))
        # FC-31.0 (D-087): Waiting to start (and Needs a fix) and Canceled lead to filtered views on the Status page, as the waiting count leads to the Work page; the rest stay plain numbers
        self.assertEqual(["Canceled", "Waiting for your decision", "Waiting to start"], sorted(label for label, item in by_label.items() if item["linked"]))
        links = {link["text"]: link for link in seen["countLinks"]}
        self.assertEqual({"text": "7", "href": "#status-log", "label": "7 canceled: show the cancellation log", "tabIndex": 0}, links["7"])
        self.assertEqual({"text": "3", "href": "/work#needs-heading", "label": "3 waiting for your decision: open what needs you", "tabIndex": 0}, links["3"])
        self.assertEqual({"text": "2", "href": "#card-active", "label": "2 waiting to start: show only those active requests", "tabIndex": 0}, links["2"])
        self.assertEqual(3, len(seen["countLinks"]))
        self.assertEqual("1", by_label["Approved, not merged"]["value"])
        self.assertEqual("7", by_label["Canceled"]["value"])
        self.assertEqual(0, by_label["Approved, not merged"]["linked"])

    def test_a_snapshot_without_the_effective_counts_still_links_the_waiting_count(self) -> None:
        seen = self.run_page()
        self.assertEqual(["/work#needs-heading", "#card-active"], [link["href"] for link in seen["olderCounts"]])
        self.assertIn("Waiting for your decision", seen["olderText"])

    def test_with_every_decision_approved_there_is_nothing_waiting_to_link(self) -> None:
        seen = self.run_page()
        self.assertEqual([], seen["settledCounts"])
        self.assertIn("Approved, not merged", seen["settledText"])
        self.assertNotIn("Waiting for your decision", seen["settledText"])

    def test_the_work_item_is_a_link_to_the_place_for_it_and_only_where_the_server_named_one(self) -> None:
        rows = {row["item"]: row for row in self.run_page()["rows"] if row["item"]}
        review = {"text": "Item REQ", "href": "/review/rq-0123456789abcdef", "label": "open the review of Item REQ", "tabIndex": 0}
        self.assertEqual([review], rows["Item REQ"]["links"])
        self.assertEqual([{"text": "Item DECIDE", "href": "/work#needs-heading", "label": "open what needs you for Item DECIDE", "tabIndex": 0}], rows["Item DECIDE"]["links"])
        self.assertEqual([{**review, "text": "Item DONE", "label": "open the review of Item DONE"}], rows["Item DONE"]["links"])
        self.assertEqual([], rows["Item CLI"]["links"], "made from the command line with nothing to decide: plain text, as before")
        self.assertEqual("Item CLI", rows["Item CLI"]["item"])
        self.assertEqual([], rows["Item EVIL"]["links"], "only a path this site really has is ever followed")
        self.assertTrue(all(row["otherLinks"] == 0 for row in rows.values()))

    def test_a_settled_step_says_approved_not_merged_and_the_stored_state_is_not_shown_as_waiting(self) -> None:
        rows = {row["item"]: row for row in self.run_page()["rows"] if row["item"]}
        self.assertEqual("Approved, not merged", rows["Item DONE"]["state"])
        self.assertEqual("Waiting for your decision", rows["Item DECIDE"]["state"])

    def test_a_row_shown_only_as_a_shape_has_no_link_even_if_one_were_sent(self) -> None:
        rows = self.run_page()["rows"]
        anonymous = next(row for row in rows if row["item"] == "a task in a project not shared with you")
        self.assertEqual([], anonymous["links"])
        self.assertEqual(0, anonymous["otherLinks"])


class WorkPageAnchorTests(unittest.TestCase):
    def test_the_work_page_has_the_section_the_status_page_links_to_and_it_is_not_inside_anything_collapsed(self) -> None:
        html = page_text("dashboard.html")
        self.assertEqual(1, html.count('id="needs-heading"'))
        heading = html[html.index('id="needs-heading"'):][:120]
        self.assertIn("User attention required", heading)
        before = html[:html.index('id="needs-heading"')]
        self.assertEqual(before.count("<details"), before.count("</details>"), "not inside a <details> that is closed")
        self.assertNotIn("hidden", html[html.rindex("<section", 0, html.index('id="needs-heading"')):html.index('id="needs-heading"')])

    def test_the_status_page_link_target_is_the_one_the_work_page_scrolls_to(self) -> None:
        status = (TEMPLATES / "status.js").read_text()
        work = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("'/work#needs-heading'", status)
        self.assertIn("':target'", work)
        self.assertIn("hashchange", work)
        self.assertNotIn("location.hash", work, "the page never reads the address")

    def test_the_work_page_scrolls_to_and_focuses_the_section_once_it_has_loaded(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        source = (TEMPLATES / "dashboard.js").read_text()
        start = source.index("function arriveAtHash")
        end = source.index("\n", source.index("window.addEventListener('hashchange'"))
        script = r"""
const calls=[];
const heading={id:'needs-heading',attrs:{},setAttribute(k,v){this.attrs[k]=v;},scrollIntoView:o=>calls.push(['scroll',o.block]),focus:o=>calls.push(['focus',o.preventScroll])};
let targeted=heading;
const document={querySelector:selector=>selector===':target'?targeted:null};
const listeners={};
const window={addEventListener:(t,f)=>{listeners[t]=f;}};
""" + source[start:end] + r"""
arriveAtHash();arriveAtHash();                 // loaded twice (a refresh): scrolled once
const first=calls.length;
listeners.hashchange();                                          // the person followed the link again
const again=calls.length;
targeted=null;calls.length=0;arriveAtHash(true);                 // the address points at nothing: nothing
targeted={id:'requests-heading',scrollIntoView:()=>calls.push(['wrong'])};arriveAtHash(true);   // some other section: not this one's business
console.log(JSON.stringify({first,again,other:calls.length,tabindex:heading.attrs.tabindex}));
"""
        done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-1500:])
        self.assertEqual({"first": 2, "again": 4, "other": 0, "tabindex": "-1"}, json.loads(done.stdout.strip().splitlines()[-1]))


if __name__ == "__main__":
    unittest.main()
