"""ECO-D-231, ECO-D-232: the Status page's task detail panel, opened by an address that ends ``#task=<id>``.

The real served page and the real ``shell.js`` and ``status.js`` run under node (``tests/modal_world.py``).  The panel shows only the ``detail`` key of ``GET /api/v1/tasks/{id}``;
an answer without it, and a refused read, show no task data at all.
"""
from __future__ import annotations

import json
import unittest

from tests.modal_world import run_scenario
from tests.test_modal_sheets import STATUS

HOSTILE = "<img src=x onerror=alert(1)><a href='/admin'>open</a>"


def detail(task_id: str = "T1", title: str = "Update the tax table", **extra: object) -> dict:
    value = {
        "schema_version": "1.0",
        "task": {"task_id": task_id, "title": title, "state": "REWORK", "risk": "LOW", "created_at": "2026-12-01T09:00:00+00:00", "updated_at": "2026-12-01T10:00:00+00:00",
                 "attempts_used": 2, "attempts_allowed": 3},
        "project": {"work_project_id": "pj-0123456789abcdef", "name": "Example storefront", "state": "ACTIVE"},
        "repository": {"repository_id": "example/repository", "paused": True},
        "request_id": "rq-0123456789abcdef",
        "step": {"plan_id": "wp-0123456789abcdef", "node_id": "n1", "name": "Change the table", "position": 1},
        "attempt": {"attempt_id": "attempt-two", "number": 2, "status": "FAILED", "started_at": "2026-12-01T09:10:00+00:00", "completed_at": None, "base_sha": "a" * 40,
                    "result_commit_sha": None,
                    "lease": {"state": "RELEASED", "worker_id": "worker-one", "worker_state": "IDLE", "machine_id": "local", "expires_at": None, "last_heartbeat": None},
                    "run": {"runner_id": "run-one", "kind": "process", "state": "EXITED", "machine_id": "local", "started_at": None, "last_heartbeat": None, "completed_at": None,
                            "exit_code": 7, "reason": "The worker stopped early"},
                    "machine_job": None},
        "holds": {"task": {"mode": "after_attempt", "reason": "Waiting for the new rates", "actor": "ada", "since": "2026-12-01T09:30:00+00:00"}, "work_project": None,
                  "repository_paused": True,
                  "waiting": {"code": "dependency", "words": "It waits for another task.", "forever": False, "evidence": None,
                              "blockers": [{"task_id": "T0", "title": "Load the rates", "state": "RUNNING", "state_words": "being worked on"}], "blockers_truncated": True}},
        "problem": {"stopped": {"cause": "check", "cause_label": "A check failed", "what": "The unit check failed.", "why": "A total was wrong.", "failing_check": "unit",
                                "check_output": "expected 4, got 5", "worker_said": "I changed one row."},
                    "retry_decision": None, "event": {"audit_id": 4, "event_type": "VERIFICATION_FAILED", "occurred_at": "2026-12-01T09:40:00+00:00", "reason": "unit failed", "attempt_id": "attempt-two"},
                    "refused_action": {"intent_type": "task.retry", "outcome": "refused", "at": "2026-12-01T09:50:00+00:00", "reason": "The task is held."}},
        "next": {"help": ["Release the hold, then retry."], "command": "forgecommand task release-hold T1"},
        "write_scope": {"items": ["src/tax/"], "truncated": True},
        "files": {"items": [{"kind": "run_log", "label": "Run log", "path": "/srv/example/runs/two/supervisor.log", "attempt_number": 2, "machine_id": "local"},
                            {"kind": "repository_checkout", "label": "Repository checkout", "path": "/srv/example/checkout", "attempt_number": None, "machine_id": "local"}],
                  "truncated": True},
    }
    value.update(extra)
    return value


SUMMARY = {"task_id": "T1", "objective": "SUMMARY-SECRET", "state": "REWORK", "repository_id": "example/summary-secret"}


def answer(body: object) -> dict:
    return {"schema_version": "1.0", "meta": {"collected_at": "2026-12-01T10:00:00+00:00"}, "data": SUMMARY, **({} if body is None else {"detail": body})}


# the Status page's usual answers, with the task read answered by TASK(url) (an [status, body] pair, a promise of one, or a throw); the page is booted by ``start(hash)``
PAGE = STATUS.split("boot([")[0] + r"""
let TASK=()=>[404,{}];let HEALTHNOW=null;
const usual=ROUTES;
ROUTES=(url,method,body)=>url.startsWith('/api/v1/tasks/')?TASK(url):(HEALTHNOW&&url.startsWith('/api/v1/health-summary'))?HEALTHNOW:usual(url,method,body);
const replaced=[];win.history.replaceState=(state,title,path)=>{replaced.push(path);win.location.hash='';};
const start=async hash=>{win.location.hash=hash;boot(['shell.js','sidebar.js','fleet.js','status.js']);await sleep(350);};
const go=async(hash,type)=>{win.location.hash=hash;fire(win,type||'hashchange',{bubbles:false});await sleep(80);};
const asked=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/tasks/')).map(f=>f.method+' '+f.url);
const panel=()=>$('task-detail');
const shown=()=>panel().textContent;
"""

TYPED = "A person canceled a task (T1). Reason: see (T9), #task=T9 and <a href='/admin'>open</a>."


def event(audit_id: int, sentence: str, task: str | None = None) -> dict:
    return {"audit_id": audit_id, "occurred_at": "2026-12-01T09:00:00+00:00", "kind": "dispatch", "kind_label": "Dispatch", "sentence": sentence, **({} if task is None else {"sentence_task": task})}


EVENTS = [event(9, "A worker started (T1).", "T1"), event(8, TYPED, "T1"), event(7, "A request was canceled. Reason: duplicate of (T1)."),
          event(6, "A worker started (a task in a project not shared with you)."), event(5, "A worker started (group/T1).", "group/T1")]

# the same page with the events above, read by an administrator or not
LISTED = "const EVENTS=%s;\n" % json.dumps(EVENTS) + r"""
let ADMIN=true;
const listed=ROUTES;
ROUTES=(url,method,body)=>url.startsWith('/api/v1/timeline?limit=100')?[200,{data:{events:EVENTS,has_more:false,kinds:[]},meta:{}}]
  :url.startsWith('/api/v1/session')?[200,Object.assign(SESSION(ACTIONS),{admin_page:{available:ADMIN,session:{active:false}}})]:listed(url,method,body);
const rows=()=>select($('events'),'li');
const links=()=>select($('events'),'a').map(a=>[a.getAttribute('href'),a.textContent]);
const said=()=>rows().map((row,index)=>row.textContent.includes(EVENTS[index].sentence));
"""


class HealthTaskLinkTests(unittest.TestCase):
    """ECO-D-232: the Controller card names the task a failing step is for as a link, only for an administrator, and only when the controller sent the id for this reader."""

    SCENARIO = r"""
const got=usual('/api/v1/health-summary','GET');const row=got[1].data.rows.find(item=>item.area==='controller');
row.facts=Object.assign({},row.facts,%s);HEALTHNOW=got;
await start('');out.links=select(doc,'[data-area=controller] a').map(a=>[a.getAttribute('href'),a.textContent]);
"""

    def run_page(self, admin: bool, facts: dict) -> dict:
        return run_scenario(self, "status.html", "/status", PAGE + LISTED + ("ADMIN=%s;" % ("true" if admin else "false")) + self.SCENARIO % json.dumps(facts))

    def test_an_administrator_gets_a_link_to_the_task_detail(self) -> None:
        self.assertEqual([["#task=T1", "T1"]], self.run_page(True, {"maintenance_task": "T1"})["links"])

    def test_anyone_else_gets_no_link(self) -> None:
        self.assertEqual([], self.run_page(False, {"maintenance_task": "T1"})["links"])

    def test_no_id_from_the_controller_means_no_link(self) -> None:
        self.assertEqual([], self.run_page(True, {})["links"])


class TimelineTaskLinkTests(unittest.TestCase):
    """ECO-D-231: in recent events the task id of a sentence is, for an administrator, a link that opens the panel."""

    def run_page(self, scenario: str) -> dict:
        return run_scenario(self, "status.html", "/status", PAGE + LISTED + scenario)

    def test_an_administrator_gets_a_link_on_the_entrys_own_task_id_and_nothing_else(self) -> None:
        seen = self.run_page("await start('');out.links=links();out.said=said();out.rows=rows().length;")
        self.assertEqual([["#task=T1", "T1"], ["#task=T1", "T1"]], seen["links"])      # (the typed reason, the request's reason, the hidden work and an id the panel cannot take stay text)
        self.assertEqual((5, [True] * 5), (seen["rows"], seen["said"]))

    def test_anyone_else_reads_plain_text(self) -> None:
        seen = self.run_page("ADMIN=false;await start('');out.links=links();out.said=said();out.rows=rows().length;")
        self.assertEqual([], seen["links"])
        self.assertEqual((5, [True] * 5), (seen["rows"], seen["said"]))

    def test_closing_the_panel_returns_focus_to_the_same_link_after_the_list_is_drawn_again(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail())) + r"""
await start('');$('card-events-body').hidden=false;      // (the person has opened the card)
const before=select($('events'),'a')[1];before.focus();out.held=doc.activeElement===before;await go('#task=T1');
win.ForgeShell.refreshNow();await sleep(300);
const after=select($('events'),'a')[1];out.redrawn=before!==after;before.isConnected=false;      // (as a browser reports a node the redraw removed; this harness keeps no such flag)
$('task-detail-close').click();await sleep(40);
out.closed=!!panel().hidden;out.focus=doc.activeElement===after;
""")
        self.assertEqual((True, True, True, True), (seen["held"], seen["redrawn"], seen["closed"], seen["focus"]))


def logged(audit_id: int, name: str, task: str | None = None, thread: str | None = None) -> dict:
    extra = {"outcome": "canceled", "by": "A person", "what": "No reason was given.", "work_item": name}
    return {**event(audit_id, "A task was canceled.", task), **extra, **({} if thread is None else {"thread_link": thread})}


THREAD = "/work/pj-0123456789abcdef/m-0123456789abcdef"
LOGGED = [logged(19, "Update the tax table", "T1", THREAD), logged(18, "Load the rates", "T2"), logged(17, "A request"), logged(16, "a task in a project not shared with you"),
          logged(15, "Grouped work", "group/T1")]

# the page of LISTED, with these entries as the cancellation log
LOGPAGE = LISTED + "const LOGGED=%s;\n" % json.dumps(LOGGED) + r"""
const unlogged=ROUTES;
ROUTES=(url,method,body)=>url.startsWith('/api/v1/timeline?log=')?[200,{data:{events:LOGGED,has_more:false},meta:{}}]:unlogged(url,method,body);
const items=()=>select($('status-log-table'),'td').filter(cell=>cell.dataset.label==='Request');
const logLinks=()=>items().map(cell=>select(cell,'a').map(a=>[a.getAttribute('href'),a.textContent]));
const itemWords=()=>items().map(cell=>cell.textContent);
"""


class LogTaskLinkTests(unittest.TestCase):
    """ECO-D-231: in the logs table an administrator also gets the task id of a row about a task, as a link that opens the panel."""

    def run_page(self, scenario: str) -> dict:
        return run_scenario(self, "status.html", "/status", PAGE + LOGPAGE + scenario)

    def test_an_administrator_gets_the_task_id_beside_the_work_item(self) -> None:
        seen = self.run_page("await start('');out.links=logLinks();out.words=itemWords();out.classes=select($('status-log-table'),'a').map(a=>a.className);"
                             "out.label=select(items()[1],'a')[0].getAttribute('aria-label');")
        self.assertEqual([[[THREAD, "Update the tax table"], ["#task=T1", "T1"]], [["#task=T2", "T2"]], [], [], []], seen["links"])
        self.assertEqual(["Update the tax tableT1", "Load the ratesT2", "A request", "a task in a project not shared with you", "Grouped work"], seen["words"])
        self.assertEqual(["work-link"] * 3, seen["classes"])      # (the class whose long ids wrap on a phone)
        self.assertEqual("open the details of task T2", seen["label"])

    def test_a_task_with_no_name_shows_its_id_once(self) -> None:
        unnamed = logged(14, "T4", "T4")      # (the controller's own fallback: the id stands in for the name)
        seen = self.run_page("LOGGED.push(%s);await start('');out.words=itemWords();out.links=logLinks();" % json.dumps(unnamed))
        self.assertEqual("T4", seen["words"][-1])
        self.assertEqual([["#task=T4", "T4"]], seen["links"][-1])

    def test_anyone_else_reads_the_table_as_before(self) -> None:
        seen = self.run_page("ADMIN=false;await start('');out.links=logLinks();out.words=itemWords();out.inside=items().map(cell=>cell.children.length);")
        self.assertEqual([[[THREAD, "Update the tax table"]], [], [], [], []], seen["links"])
        self.assertEqual([item["work_item"] for item in LOGGED], seen["words"])

    def test_closing_the_panel_returns_focus_to_the_log_link_after_the_table_is_drawn_again(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail())) + r"""
await start('');
const find=()=>select(items()[0],'a')[1];
const before=find();before.focus();out.held=doc.activeElement===before;await go('#task=T1');
win.ForgeShell.refreshNow();await sleep(300);
const after=find();out.redrawn=before!==after;
$('task-detail-close').click();await sleep(40);
out.closed=!!panel().hidden;out.focus=doc.activeElement===after;
""")
        self.assertEqual((True, True, True, True), (seen["held"], seen["redrawn"], seen["closed"], seen["focus"]))


class TaskDetailPanelFocusRingTests(unittest.TestCase):
    def test_the_heading_has_a_focus_ring_and_room_for_it(self) -> None:
        from pathlib import Path
        css = (Path(__file__).resolve().parent.parent / "src" / "forgecommand" / "templates" / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn("#task-detail-heading:focus-visible{outline:3px solid var(--accent-text);outline-offset:3px}", css)
        self.assertIn("#task-detail-heading{margin-inline:.5rem;margin-block-start:.5rem}", css)


class TaskDetailPanelTests(unittest.TestCase):
    def run_page(self, scenario: str) -> dict:
        return run_scenario(self, "status.html", "/status", PAGE + scenario)

    def test_a_valid_address_opens_the_panel_with_everything_the_detail_holds(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail())) + r"""
await start('#task=T1');
out.asked=asked();out.open=!panel().hidden;out.role=panel().getAttribute('role');out.modal=panel().getAttribute('aria-modal');out.focus=doc.activeElement.id;
out.text=shown();out.links=select(panel(),'a').length;out.buttons=select(panel(),'button').map(b=>b.textContent);out.lines=select(panel(),'li').map(n=>n.textContent);
""")
        self.assertEqual(["GET /api/v1/tasks/T1"], seen["asked"])
        self.assertEqual((True, "dialog", "true", "task-detail-heading"), (seen["open"], seen["role"], seen["modal"], seen["focus"]))
        for words in ("Update the tax table", "T1", "Needs a fix","Example storefront", "example/repository", "Change the table", "2 of 3", "attempt-two", "run-one", "exit code 7",
                      "The worker stopped early", "Waiting for the new rates", "It waits for another task.", "Load the rates", "This repository is paused.", "A check failed",
                      "The unit check failed.", "A total was wrong.", "expected 4, got 5", "I changed one row.", "unit failed", "The task is held.", "Release the hold, then retry.",
                      "forgecommand task release-hold T1", "src/tax/"):
            self.assertIn(words, seen["text"])
        self.assertIn("Run log: /srv/example/runs/two/supervisor.log (machine local, attempt 2)", seen["lines"])
        self.assertIn("Repository checkout: /srv/example/checkout (machine local)", seen["lines"])
        for note in ("More tasks are blocking this one than are listed.", "The list of files it may write is cut short.", "The list of file locations is cut short."):
            self.assertIn(note, seen["text"])
        self.assertNotIn("SUMMARY-SECRET", seen["text"])
        self.assertEqual((0, ["Close"]), (seen["links"], seen["buttons"]))

    def test_an_empty_detail_says_so_and_claims_no_cut(self) -> None:
        bare = detail(project=None, step=None, attempt=None, request_id=None, holds={"task": None, "work_project": None, "repository_paused": False, "waiting": None},
                      problem={"stopped": None, "retry_decision": None, "event": None, "refused_action": None}, next={"help": [], "command": None},
                      write_scope={"items": [], "truncated": False}, files={"items": [], "truncated": False})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.text=shown();" % json.dumps(answer(bare)))
        for words in ("No attempt is recorded.", "No hold or wait is recorded.", "No problem is recorded.", "The controller names no next step.", "None recorded.", "No file location is recorded."):
            self.assertIn(words, seen["text"])
        self.assertNotIn("cut short", seen["text"])

    def test_a_held_task_names_its_next_step_and_who_holds_it_in_words(self) -> None:
        held = {"mode": "FINISH_STEP", "reason": "Waiting for the new rates", "actor": "local:uid:1000", "since": "2026-12-01T09:30:00+00:00",
                "next_step": "This task is held by a person, so no new step starts. Release the hold to continue."}
        body = detail(holds={"task": held, "work_project": None, "repository_paused": False, "waiting": None}, next={"help": [], "command": None})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.text=shown();out.lines=select(panel(),'li').map(n=>n.textContent);" % json.dumps(answer(body)))
        self.assertNotIn("The controller names no next step.", seen["text"])
        self.assertIn("This task is held by a person, so no new step starts. Release the hold to continue.", seen["lines"])
        self.assertNotIn("The Agent Map has the control", seen["text"])
        self.assertIn("Held by: a local account on this machine (user id 1000)", seen["lines"])
        self.assertNotIn("local:uid:1000", seen["text"])

    def test_a_template_hold_shows_the_controllers_own_sentence_as_the_next_step(self) -> None:
        sentence = "A plan template confirmed this high-risk plan and no person did, so no step starts until an administrator releases the plan."
        held = {"mode": "FINISH_STEP", "reason": None, "actor": "controller", "since": None, "next_step": sentence}
        body = detail(holds={"task": held, "work_project": None, "repository_paused": False, "waiting": None}, next={"help": [], "command": None})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.lines=select(panel(),'li').map(n=>n.textContent);" % json.dumps(answer(body)))
        self.assertIn(sentence, seen["lines"])
        self.assertFalse([line for line in seen["lines"] if "Release the hold" in line])

    def test_the_other_ways_a_holder_is_recorded_are_said_in_words(self) -> None:
        for actor, said in (("local-uid-42", "a local account on this machine (user id 42)"), ("session:abc", "a person signed in with a password"), ("machine:worker-a", "the machine worker-a"),
                            ("ada", "ada")):
            with self.subTest(actor):
                held = {"mode": "INTERRUPT", "reason": None, "actor": actor, "since": None}
                body = detail(holds={"task": held, "work_project": None, "repository_paused": False, "waiting": None})
                seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.lines=select(panel(),'li').map(n=>n.textContent);" % json.dumps(answer(body)))
                self.assertIn("Held by: " + said, seen["lines"])

    def test_a_refused_action_is_said_as_a_sentence_with_state_words(self) -> None:
        refused = {"intent_type": "task.approve", "outcome": "failed", "at": "2026-12-01T09:50:00+00:00", "reason": "The task is in state RUNNING and cannot be approved."}
        body = detail(problem={"stopped": None, "retry_decision": None, "event": None, "refused_action": refused})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.lines=select(panel(),'li').map(n=>n.textContent);" % json.dumps(answer(body)))
        self.assertIn("Last action that did not go through: Approving the task failed.", seen["lines"])
        self.assertIn("Why it did not: The task is in state being worked on and cannot be approved.", seen["lines"])
        other = dict(refused, intent_type="task.something_new", outcome="refused", reason=None)
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.lines=select(panel(),'li').map(n=>n.textContent);" % json.dumps(answer(detail(problem={"stopped": None, "retry_decision": None, "event": None, "refused_action": other}))))
        self.assertIn("Last action that did not go through: The action task something new was refused.", seen["lines"])

    def test_a_command_in_why_it_is_waiting_is_drawn_as_code(self) -> None:
        waiting = {"code": "DISPATCH_REFUSED", "words": "No model here can take this task. Cancel it with `forgecommand task cancel T1`.", "forever": True, "evidence": None,
                   "blockers": [], "blockers_truncated": False}
        body = detail(holds={"task": None, "work_project": None, "repository_paused": False, "waiting": waiting})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.text=shown();out.code=[];const seek=n=>{if(String(n.tagName||n.tag).toLowerCase()==='code')out.code.push(n.textContent);"
                             "Array.from(n.childNodes||n.kids||[]).forEach(seek);};seek(panel());" % json.dumps(answer(body)))
        self.assertEqual(["forgecommand task cancel T1"], seen["code"])
        self.assertNotIn("`", seen["text"])

    def test_only_a_task_id_is_ever_put_in_an_address(self) -> None:
        seen = self.run_page(r"""
await start('#task=../admin');
out.first=[asked(),!!panel().hidden];
for(const bad of ['#task=','#task=a%2Fb','#task=a/b','#task=a?x=1','#task=%E0%A4%A','#task=.hidden','#task=<b>','#task=a%20b','#task='+'a'.repeat(129),'#tasks=T1'])await go(bad);
out.after=[asked(),!!panel().hidden,doc.body.getAttribute('data-sheet')];
await go('#task=run.1:a-b_c');await go('#task=x%3Ay');
out.good=asked();
""")
        self.assertEqual([[], True], seen["first"])
        self.assertEqual([[], True, None], seen["after"])
        self.assertEqual(["GET /api/v1/tasks/run.1%3Aa-b_c", "GET /api/v1/tasks/x%3Ay"], seen["good"])

    def test_without_a_detail_no_task_data_is_shown(self) -> None:
        refused = "Task details are shown only to a signed-in administrator."
        cases = {"no detail": ([200, answer(None)], refused), "401": ([401, {"message": "SUMMARY-SECRET"}], refused), "403": ([403, {"message": "SUMMARY-SECRET"}], refused),
                 "404": ([404, {"message": "SUMMARY-SECRET"}], "The controller has no task with this id that you can read."),
                 "500": ([500, {"message": "SUMMARY-SECRET"}], "The task details could not be read (status 500)."),
                 "unavailable": ([200, answer({"unavailable": True})], "The controller could not read the details of this task."),
                 "unusable": ([200, answer({"task": None})], "The controller answered, but the task details could not be used.")}
        for name, (given, words) in cases.items():
            with self.subTest(name):
                seen = self.run_page("TASK=()=>(%s);await start('#task=T1');out.message=$('task-detail-message').textContent;out.body=$('task-detail-body').textContent;out.text=shown();" % json.dumps(given))
                self.assertEqual((words, ""), (seen["message"], seen["body"]))
                self.assertNotIn("SUMMARY-SECRET", seen["text"])
                self.assertNotIn("summary-secret", seen["text"])

    def test_a_network_failure_says_so(self) -> None:
        seen = self.run_page("TASK=()=>{throw new Error('down');};await start('#task=T1');out.message=$('task-detail-message').textContent;out.body=$('task-detail-body').textContent;")
        self.assertEqual(("The controller did not answer, so the task details could not be read.", ""), (seen["message"], seen["body"]))

    def test_hostile_text_stays_text(self) -> None:
        hostile = detail(title=HOSTILE, files={"items": [{"label": HOSTILE, "path": HOSTILE, "attempt_number": None, "machine_id": None}], "truncated": False},
                         next={"help": [HOSTILE], "command": HOSTILE})
        seen = self.run_page("TASK=()=>[200,%s];await start('#task=T1');out.text=shown();out.made=select(panel(),'img,a,script').length;" % json.dumps(answer(hostile)))
        self.assertIn(HOSTILE, seen["text"])
        self.assertEqual(0, seen["made"])

    def test_a_late_answer_for_another_task_is_dropped_and_nothing_stays_while_loading(self) -> None:
        seen = self.run_page("const ONE=%s,TWO=%s;" % (json.dumps(answer(detail(title="FIRST TITLE"))), json.dumps(answer(detail("T2", "SECOND TITLE")))) + r"""
const held={};TASK=url=>new Promise(done=>{held[url.split('/').pop()]=done;});
await start('#task=T1');
await go('#task=T2');held.T2([200,TWO]);await sleep(60);held.T1([200,ONE]);await sleep(60);
out.late=shown();
await go('#task=T1');out.loading=[shown(),$('task-detail-body').textContent];
await go('');held.T1([200,ONE]);await sleep(60);
out.closed=[!!panel().hidden,$('task-detail-body').textContent];
""")
        self.assertIn("SECOND TITLE", seen["late"])
        self.assertNotIn("FIRST TITLE", seen["late"])
        self.assertIn("Loading the task details", seen["loading"][0])
        self.assertEqual("", seen["loading"][1])
        self.assertEqual([True, ""], seen["closed"])

    def test_a_failure_after_a_good_read_leaves_nothing_of_the_earlier_task(self) -> None:
        seen = self.run_page("const ONE=%s;" % json.dumps(answer(detail(title="FIRST TITLE"))) + r"""
TASK=url=>{if(url.endsWith('/T1'))return [200,ONE];throw new Error('down');};
await start('#task=T1');await go('#task=T2','popstate');out.text=shown();
""")
        self.assertNotIn("FIRST TITLE", seen["text"])
        self.assertNotIn("/srv/example", seen["text"])

    def test_close_removes_the_address_part_and_returns_focus(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail())) + r"""
await start('');
const trigger=$('refresh');trigger.focus();await go('#task=T1');
out.open=[!panel().hidden,inertIds().length>0];
$('task-detail-close').click();await sleep(40);
out.button=[!!panel().hidden,replaced.slice(),win.location.hash,doc.activeElement===trigger,inertIds(),$('task-detail-body').textContent];
trigger.focus();await go('#task=T1');const used=press('Escape');await sleep(40);
out.escape=[used.defaultPrevented,!!panel().hidden,replaced.length,doc.activeElement===trigger];
await go('#task=T1');await go('','popstate');
out.back=[!!panel().hidden,replaced.length,inertIds()];
""")
        self.assertEqual([True, True], seen["open"])
        self.assertEqual([True, ["/status"], "", True, [], ""], seen["button"])
        self.assertEqual([True, True, 2, True], seen["escape"])
        self.assertEqual([True, 2, []], seen["back"])

    def test_the_card_addresses_still_open_their_card_and_no_panel(self) -> None:
        seen = self.run_page("await start('#card-fleet');out.panel=!!panel().hidden;out.asked=asked();out.card=$('card-fleet').scrolled||0;")
        self.assertEqual((True, [], 1), (seen["panel"], seen["asked"], seen["card"]))

    def test_a_sign_out_takes_the_task_data_off_the_screen(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail(title="FIRST TITLE"))) + r"""
await start('#task=T1');out.before=shown();
HEALTHNOW=[401,{}];win.ForgeShell.refreshNow();await sleep(250);
out.after=shown();out.message=$('task-detail-message').textContent;
""")
        self.assertIn("FIRST TITLE", seen["before"])
        self.assertNotIn("FIRST TITLE", seen["after"])
        self.assertEqual("Task details are shown only to a signed-in administrator.", seen["message"])

    def test_leaving_the_page_keeps_no_task_data_and_coming_back_reads_again(self) -> None:
        seen = self.run_page("TASK=()=>[200,%s];" % json.dumps(answer(detail(title="FIRST TITLE"))) + r"""
await start('#task=T1');fire(win,'pagehide',{bubbles:false});out.gone=shown();
fire(win,'pageshow',{bubbles:false,persisted:true});await sleep(80);out.back=shown();out.reads=asked().length;
""")
        self.assertNotIn("FIRST TITLE", seen["gone"])
        self.assertIn("FIRST TITLE", seen["back"])
        self.assertEqual(2, seen["reads"])


if __name__ == "__main__":
    unittest.main()
