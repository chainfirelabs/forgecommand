"""FC-22.3 (D-064): the actions of the Agent Map page, run under node against a fake page.

* Each action (Steer, Hold, Release hold, Cancel the task, Respond, Stop the set) is offered only on a node whose evidence fits it and only when the shell says the sign-in may send its intent; a task the reader
  may not read and a configured agent get none; a page without a shell offers none.
* The confirm sheet shows the facts the controller read now, in words (for a set: every step that will be stopped), sends the intent with the ``attempt_id`` of the node and the digest it read,
  and handles the controller's answers: 412 (read again, new key), 409 (the moved-on words, nothing more is possible), 401 (sign in again), 403, a refusal, a network failure (the same key is
  sent again) and success (one refresh of the map).
* The sheet is a modal dialog: focus moves into it, Tab and Shift+Tab stay inside it, Escape closes it and gives the focus back, and the page behind it is inert while it is open.
* The page sets every server word as text.  Without node the scenarios skip.
"""
from __future__ import annotations

import json
import re
import unittest

from tests import fast_fixtures
from tests.test_agent_map_page import FIXTURE, TEMPLATES, page_elements, run_node, MAP_NODE, parse

UNKNOWN_CAUSE = ("The controller's records do not say why this task stopped, so it will not guess whether to re-plan it or retry it. Read the details, then cancel it. "
                 "If you believe the cause was temporary, use Retry on the task's Work page instead (Respond needs a known cause).")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PRELUDE = r"""
const REQ='rq-0123456789abcdef';
const clone=o=>JSON.parse(JSON.stringify(o));
const nodeOf=(answer,id)=>answer.nodes.find(n=>n.id===id);
let ALLOW=null;                       /* null: everything the shell is asked about is allowed */
SHELL.allowed=intent=>ALLOW===null||ALLOW.includes(intent);
SHELL.act.buildEnvelope=(intent,target,params,digest,key)=>({intent_type:intent,target:target,params:params,idempotency_key:key,precondition_digest:digest});
const reads=[];let facts=null;let readError=null;
SHELL.act.readPrecondition=async(intent,target,extra)=>{reads.push({intent:intent,target:target,extra:extra||null});
  if(readError)throw readError;
  const f=typeof facts==='function'?facts(intent,target,extra):(facts||{});
  return {precondition_digest:'d'.repeat(63)+String(reads.length%10),facts:f};};
const fx=extra=>clone(Object.assign({},FIX,extra||{}));
const labelsFor=text=>{dispatch(menuOf(text),'click');const l=all(ids['map-menu'],n=>n.tag==='button').map(b=>b.textContent);docKey('Escape');return l;};
const menuLabels=nodeLabel=>{const n=nodeWith(nodeLabel);dispatch(n,'keydown',{key:'F10',shiftKey:true});const l=all(ids['map-menu'],b=>b.tag==='button').map(b=>b.textContent);docKey('Escape');return l;};
const actionsOnly=l=>l.filter(x=>x!=='Show details'&&x!=='Copy task id');
// FC-37.6a (D-111): the sheet no longer makes the page inert or traps Tab itself; it asks the shell's one modal helper (tests/test_modal_sheets.py runs the real helper on the real page)
const modalCalls=[];let modalClose=null;
SHELL.modal={open:(box,close)=>{modalCalls.push(['open',box.id]);modalClose=close;},close:box=>{modalCalls.push(['close',box.id]);return true;}};
const sheetOpen=()=>!ids['map-sheet'].hidden;
const click=id=>dispatch(ids[id],'click');
const pick=(label,nodeLabelText)=>{dispatch(menuOf(nodeLabelText),'click');const b=all(ids['map-menu'],n=>n.tag==='button').find(x=>x.textContent===label);dispatch(b,'click');};
const agentFetches=()=>fetches.filter(f=>f.url.startsWith('/api/v1/agent-map')).length;
"""


def scenario(case: unittest.TestCase, body: str) -> dict:
    script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(FIXTURE))
    return run_node(case, script + PRELUDE + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


class WhichActionsAreOffered(unittest.TestCase):
    def test_each_node_is_offered_only_the_actions_its_evidence_fits(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          out.running=menuLabels('Task: Objective of T-a.');
          out.held=menuLabels('Task: Objective of T-b.');
          out.blocked=menuLabels('Task: Objective of T-c.');
          out.attempt=menuLabels('Attempt: T-a attempt 1.');
          out.set=menuLabels('Set of work: Set of work for group example-group');
          out.hidden=menuLabels('Task: '+%s);
          out.machine=menuLabels('Machine: machine-1.');
          out.capability=menuLabels('Configured agent (worker capability)');
          out.connection=menuLabels('Configured agent (job connection): Planner.');
          out.request=menuLabels('Request: Request rq-0123456789abcdef');
          out.plan=menuLabels('Plan: Plan plan-1.');
        """ % json.dumps("a task in a project not shared with you"))
        stop_set = "Stop the whole set…"
        self.assertEqual(["Show details", "Copy task id", "Steer…", "Hold…", "Cancel the task…", stop_set], seen["running"])
        self.assertEqual(["Show details", "Copy task id", "Release hold…", "Cancel the task…", stop_set], seen["held"])         # (held and waiting: release, not hold; nothing is running to steer)
        self.assertEqual(["Show details", "Copy task id", "Hold…", "Cancel the task…", "Respond…", stop_set], seen["blocked"])      # (a cause is shown: Respond)
        self.assertEqual(["Show details", "Steer…", "Hold…", "Cancel the task…", stop_set], seen["attempt"])
        self.assertEqual(["Show details", stop_set], seen["set"])
        for name in ("hidden", "machine", "capability", "connection", "request", "plan"):
            with self.subTest(name):
                self.assertEqual(["Show details"], seen[name])       # (no action on a task you may not read, on a configured agent, or on a request or a plan)

    def test_an_action_is_offered_only_when_the_shell_says_this_sign_in_may_send_its_intent(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const t='Task: Objective of T-a.';
          const run=list=>{ALLOW=list;return actionsOnly(menuLabels(t));};
          out.none=run([]);out.cancel=run(['task.cancel']);out.hold=run(['task.hold']);out.steer=run(['request.direction']);out.set=run(['changeset.stop']);out.release=run(['task.release_hold']);out.respond=run(['task.retry_with_directions']);
          ALLOW=null;
          const t2='Task: Objective of T-b.';
          ALLOW=['task.hold','task.cancel'];out.heldWithoutRelease=actionsOnly(menuLabels(t2));
          ALLOW=['task.release_hold'];out.heldWithRelease=actionsOnly(menuLabels(t2));
        """)
        self.assertEqual([], seen["none"])
        self.assertEqual(["Cancel the task…"], seen["cancel"])
        self.assertEqual(["Hold…"], seen["hold"])
        self.assertEqual(["Steer…"], seen["steer"])
        self.assertEqual(["Stop the whole set…"], seen["set"])
        self.assertEqual([], seen["release"])                      # (it is not held)
        self.assertEqual([], seen["respond"])                      # (it is not stopped)
        self.assertEqual(["Cancel the task…"], seen["heldWithoutRelease"])      # (a held task cannot be held again)
        self.assertEqual(["Release hold…"], seen["heldWithRelease"])

    def test_a_page_without_a_shell_or_with_one_that_cannot_answer_offers_nothing(self) -> None:
        seen = scenario(self, """
          boot(ROUTES(),{shell:false});await sleep(60);
          out.noShell=actionsOnly(menuLabels('Task: Objective of T-a.'));
        """)
        self.assertEqual([], seen["noShell"])
        seen = scenario(self, """
          SHELL.allowed=undefined;
          boot(ROUTES());await sleep(60);
          out.noAnswer=actionsOnly(menuLabels('Task: Objective of T-a.'));
        """)
        self.assertEqual([], seen["noAnswer"])

    def test_the_evidence_decides_ended_work_a_stop_in_progress_a_missing_request_and_an_ended_set(self) -> None:
        seen = scenario(self, """
          const base=clone(FIX);
          const change=(mutate)=>{const copy=clone(base);mutate(copy);return copy;};
          const labels=async(answer,text)=>{boot(ROUTES({'/api/v1/agent-map':answer}));await sleep(60);return actionsOnly(menuLabels(text));};
          const A='Task: Objective of T-a.';
          out.ended=await labels(change(a=>{nodeOf(a,'task:T-a').state='ACCEPTED';}),A);
          out.failed=await labels(change(a=>{const n=nodeOf(a,'task:T-c');n.state='FAILED';}),'Task: Objective of T-c.');
          out.canceled=await labels(change(a=>{nodeOf(a,'task:T-a').state='CANCELED';}),A);
          out.stopping=await labels(change(a=>{nodeOf(a,'task:T-a').state='CANCEL_REQUESTED';}),A);
          out.noRequest=await labels(change(a=>{delete nodeOf(a,'task:T-a').request_id;}),A);
          out.setEnded=await labels(change(a=>{nodeOf(a,'work_set:set-0123456789abcdef').set_state='CANCELLED';}),A);
          out.setUnknown=await labels(change(a=>{delete nodeOf(a,'work_set:set-0123456789abcdef').set_state;}),A);
          out.queuedNoAttempt=await labels(change(a=>{const n=nodeOf(a,'task:T-a');n.state='QUEUED';}),A);
          out.stale=await labels(change(a=>{a.nodes.push(Object.assign(clone(nodeOf(a,'attempt:att-1')),{id:'attempt:att-0',attempt_id:'att-0',attempt_number:0,label:'T-a attempt 0',state:'INTERRUPTED'}));}),'Attempt: T-a attempt 0.');
        """)
        stop_set = "Stop the whole set…"
        self.assertEqual([stop_set], seen["ended"])                  # (nothing to hold, stop or steer on accepted work; the set may still have steps)
        self.assertEqual(["Respond…", stop_set], seen["failed"])          # (failed work cannot be held or stopped again, but it can be responded to)
        self.assertEqual([stop_set], seen["canceled"])
        self.assertEqual([stop_set], seen["stopping"])      # (a stop is already requested: it is not offered again, nothing is running to steer, and holding work that is winding down means nothing)
        self.assertEqual(["Hold…", "Cancel the task…", stop_set], seen["noRequest"])      # (the reader may not open the request, so no Steer)
        self.assertEqual(["Steer…", "Hold…", "Cancel the task…"], seen["setEnded"])
        self.assertEqual(["Steer…", "Hold…", "Cancel the task…", stop_set], seen["setUnknown"])
        self.assertEqual(["Hold…", "Cancel the task…", stop_set], seen["queuedNoAttempt"])      # (a task that is not running is not steered)
        self.assertEqual([stop_set], seen["stale"])                      # (an earlier attempt is history: no action is aimed at it)

    def test_the_panel_lists_the_same_actions_as_buttons_and_says_why_a_node_has_none(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const open=text=>{const n=nodeWith(text);down(n,10,10);up(10,10);};
          const listed=()=>all(ids['map-panel-actions-list'],n=>n.tag==='button').map(b=>[b.textContent,b.attrs['data-action'],b.attrs.type]);
          open('Task: Objective of T-a.');out.running=listed();out.runningNote=ids['map-panel-actions-note'].textContent;
          open('Task: Objective of T-b.');out.held=listed().map(x=>x[1]);
          open('Task: '+%s);out.hiddenList=listed();out.hiddenNote=ids['map-panel-actions-note'].textContent;
          open('Machine: machine-1.');out.machineList=listed();out.machineNote=ids['map-panel-actions-note'].textContent;out.machineLinks=all(ids['map-panel-agents'],n=>n.tag==='a').map(a=>[a.attrs.href,a.textContent]);
          open('Request: Request rq-0123456789abcdef');out.requestNote=ids['map-panel-actions-note'].textContent;
          ALLOW=[];open('Task: Objective of T-a.');out.none=listed();out.noneNote=ids['map-panel-actions-note'].textContent;
        """ % json.dumps("a task in a project not shared with you"))
        self.assertEqual([["Steer…", "steer", "button"], ["Hold…", "hold", "button"], ["Cancel the task…", "stop", "button"], ["Stop the whole set…", "stop-set", "button"]], seen["running"])
        self.assertEqual("", seen["runningNote"])
        self.assertEqual(["release", "stop", "stop-set"], seen["held"])
        self.assertEqual(([], "No action is offered on work you may not read."), (seen["hiddenList"], seen["hiddenNote"]))
        self.assertEqual([], seen["machineList"])
        self.assertIn("configured agent, not a piece of work", seen["machineNote"])
        self.assertIn("Nothing is reassigned from here", seen["machineNote"])
        self.assertEqual([["/status#jobs-panel", "Jobs and their model lists on the Status page"], ["/status#card-fleet", "Fleet and qualification on the Status page"]], seen["machineLinks"])
        self.assertIn("Work actions are on the tasks", seen["requestNote"])
        self.assertEqual(([], True), (seen["none"], "your access does not allow one" in seen["noneNote"]))

    def test_an_unavailable_agent_is_named_in_the_panel_with_links_and_nothing_is_reassigned(self) -> None:
        seen = scenario(self, """
          const answer=clone(FIX);nodeOf(answer,'capability:cap-1').state='UNAVAILABLE';nodeOf(answer,'capability:cap-1').words='Not available';nodeOf(answer,'capability:cap-1').condition='UNAVAILABLE';nodeOf(answer,'capability:cap-1').condition_words='Not available';
          boot(ROUTES({'/api/v1/agent-map':answer}));await sleep(60);
          const n=nodeWith('Task: Objective of T-a.');down(n,10,10);up(10,10);
          out.agents=ids['map-panel-agents'].textContent;out.links=all(ids['map-panel-agents'],x=>x.tag==='a').map(a=>a.attrs.href);
          out.buttons=all(ids['map-panel-actions-list'],b=>b.tag==='button').map(b=>b.attrs['data-action']);
          const healthy=clone(FIX);
          const m=nodeWith('Task: Objective of T-a.');
        """)
        self.assertIn("An agent this work depends on is not available: ep-1 (Not available)", seen["agents"])
        self.assertIn("Nothing is reassigned automatically, and there is no reassignment action here.", seen["agents"])
        self.assertEqual(["/status#jobs-panel", "/status#card-fleet"], seen["links"])
        self.assertNotIn("reassign", " ".join(seen["buttons"]))


class TheConfirmSheet(unittest.TestCase):
    def test_stop_shows_the_facts_reads_the_digest_for_the_attempt_and_sends_the_attempt_id(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-a',state:'RUNNING',current_attempt:1,current_attempt_id:'att-1',attempt_id:'att-1'};
          boot(ROUTES());await sleep(60);
          pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);
          out.open=sheetOpen();out.title=ids['map-sheet-title'].textContent;out.intro=ids['map-sheet-intro'].textContent;out.facts=ids['map-sheet-facts'].textContent;
          out.read=reads.slice();out.confirmLabel=ids['map-sheet-confirm'].textContent;out.confirmDisabled=ids['map-sheet-confirm'].disabled;
          out.fields=['map-sheet-text-wrap','map-sheet-interrupt-wrap','map-sheet-mode-wrap','map-sheet-reason-wrap'].map(id=>ids[id].hidden);
          out.modal=modalCalls.slice();out.focus=doc.activeElement===ids['map-sheet-title'];
          out.reasonLabel=ids['map-sheet-reason-label'].textContent;
          click('map-sheet-confirm');await sleep(30);out.noReason=ids['map-sheet-error'].textContent;out.sentNothing=intents.length;      /* (without a reason nothing is sent) */
          ids['map-sheet-reason'].value=' Not needed any more ';const before=agentFetches();
          click('map-sheet-confirm');await sleep(30);
          out.sent=intents.slice();out.closed=!sheetOpen();out.note=ids['map-note'].textContent;out.refreshed=agentFetches()-before;out.modalAfter=modalCalls.slice();
        """)
        self.assertTrue(seen["open"])
        self.assertEqual("Cancel the task", seen["title"])
        self.assertIn("Cancels the task. The work already produced is kept as evidence; nothing is deleted.", seen["intro"])
        for expected in ("TaskObjective of T-a", "Projectexample/example-project", "Staterunning", "Attemptatt-1 (attempt 1)"):
            self.assertIn(expected, seen["facts"])
        self.assertEqual([{"intent": "task.cancel", "target": "T-a", "extra": {"attempt_id": "att-1"}}], seen["read"])
        self.assertEqual(("Cancel the task", False), (seen["confirmLabel"], seen["confirmDisabled"]))
        self.assertEqual([True, True, True, False], seen["fields"])         # (FC-31.2: a stop asks for the reason, and for no other words)
        self.assertEqual("Why are you stopping it? (required; shown in the Status log and kept in the audit record)", seen["reasonLabel"])
        self.assertEqual(([["close", "map-sheet"], ["open", "map-sheet"]], True), (seen["modal"], seen["focus"]))      # (was: main inert and focus on the title; the inert page is now the shell helper's, asked for here)
        (sent,) = seen["sent"]
        self.assertEqual("Please say why you are stopping this task. It is shown in the Status log and kept in the audit record.", seen["noReason"])
        self.assertEqual(0, seen["sentNothing"])
        self.assertEqual(("task.cancel", "T-a", {"attempt_id": "att-1", "reason": "Not needed any more"}), (sent["intent_type"], sent["target"], sent["params"]))
        self.assertRegex(sent["precondition_digest"], r"^d{63}\d$")
        self.assertRegex(sent["idempotency_key"], r"^ui-test-")
        self.assertTrue(seen["closed"])
        self.assertEqual("Cancel requested for Objective of T-a. The map shows its state as the controller records it.", seen["note"])
        self.assertEqual(1, seen["refreshed"])                                  # (the map is refreshed once)
        self.assertEqual([["close", "map-sheet"], ["open", "map-sheet"], ["close", "map-sheet"]], seen["modalAfter"])      # (was: main no longer inert; the helper is told to put the page back)

    def test_hold_offers_the_two_choices_states_the_consequence_and_sends_the_mode_the_reason_and_the_attempt(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-a',state:'RUNNING',current_attempt_id:'att-1'};
          boot(ROUTES());await sleep(60);
          pick('Hold\\u2026','Objective of T-a');await sleep(20);
          out.fields=['map-sheet-text-wrap','map-sheet-interrupt-wrap','map-sheet-mode-wrap','map-sheet-reason-wrap'].map(id=>ids[id].hidden);
          out.interruptShown=ids['map-sheet-mode-interrupt-label'].hidden;out.interruptOff=ids['map-sheet-mode-interrupt'].disabled;out.finishChecked=ids['map-sheet-mode-finish'].checked;
          out.note=ids['map-sheet-mode-note'].textContent;out.intro=ids['map-sheet-intro'].textContent;
          ids['map-sheet-mode-finish'].checked=false;ids['map-sheet-mode-interrupt'].checked=true;ids['map-sheet-reason'].value='  wait for the design  ';
          click('map-sheet-confirm');await sleep(30);
          out.sent=intents.slice();
          /* a task that is not running has nothing to interrupt */
          pick('Hold\\u2026','Objective of T-c');await sleep(20);
          out.cInterruptHidden=ids['map-sheet-mode-interrupt-label'].hidden;out.cInterruptDisabled=ids['map-sheet-mode-interrupt'].disabled;out.cNote=ids['map-sheet-mode-note'].textContent;
          out.cRead=reads[reads.length-1];
          click('map-sheet-confirm');await sleep(30);out.cSent=intents[intents.length-1];
        """)
        self.assertEqual([True, True, False, False], seen["fields"])
        self.assertEqual((False, False, True), (seen["interruptShown"], seen["interruptOff"], seen["finishChecked"]))
        self.assertIn("the running step is canceled and its partial work is kept", seen["note"])   # FC-31.0: American English in what the page says (the word in an API value is unchanged)
        self.assertIn("starts again with a new attempt", seen["note"])
        self.assertIn("It does not pause the running agent", seen["intro"])
        (sent,) = seen["sent"]
        self.assertEqual(("task.hold", "T-a", {"mode": "INTERRUPT", "reason": "wait for the design", "attempt_id": "att-1"}), (sent["intent_type"], sent["target"], sent["params"]))
        self.assertEqual((True, True), (seen["cInterruptHidden"], seen["cInterruptDisabled"]))
        self.assertIn("nothing to interrupt", seen["cNote"])
        self.assertEqual({"intent": "task.hold", "target": "T-c", "extra": None}, seen["cRead"])       # (no attempt node is on the map for it, so nothing is aimed at)
        self.assertEqual({"mode": "FINISH_STEP"}, seen["cSent"]["params"])

    def test_release_sends_no_attempt_and_an_optional_reason(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-b',state:'QUEUED',current_attempt_id:null,held:4};
          boot(ROUTES());await sleep(60);
          pick('Release hold\\u2026','Objective of T-b');await sleep(20);
          out.read=reads.slice();out.fields=['map-sheet-reason-wrap'].map(id=>ids[id].hidden);out.facts=ids['map-sheet-facts'].textContent;
          click('map-sheet-confirm');await sleep(30);out.sent=intents.slice();
        """)
        self.assertEqual([{"intent": "task.release_hold", "target": "T-b", "extra": None}], seen["read"])
        self.assertEqual([False], seen["fields"])
        self.assertIn("(held by a person)", seen["facts"])
        (sent,) = seen["sent"]
        self.assertEqual(("task.release_hold", "T-b", {}), (sent["intent_type"], sent["target"], sent["params"]))

    def test_steer_needs_words_sends_the_request_the_direction_the_interrupt_choice_and_the_attempt(self) -> None:
        seen = scenario(self, """
          facts={request_id:REQ,state:'WORKING',running_attempts:{'T-a':'att-1'},attempt_id:'att-1'};
          boot(ROUTES());await sleep(60);
          pick('Steer\\u2026','Objective of T-a');await sleep(20);
          out.fields=['map-sheet-text-wrap','map-sheet-interrupt-wrap'].map(id=>ids[id].hidden);out.label=ids['map-sheet-text-label'].textContent;out.max=ids['map-sheet-text'].attrs.maxlength;
          out.read=reads.slice();out.facts=ids['map-sheet-facts'].textContent;
          click('map-sheet-confirm');await sleep(20);
          out.empty=ids['map-sheet-error'].textContent;out.noSend=intents.length;out.stillOpen=sheetOpen();
          ids['map-sheet-text'].value='  Use the existing helper.  ';ids['map-sheet-interrupt'].checked=true;
          click('map-sheet-confirm');await sleep(30);
          out.sent=intents.slice();
        """)
        self.assertEqual([False, False], seen["fields"])
        self.assertEqual(("Your direction", "20000"), (seen["label"], seen["max"]))
        self.assertEqual([{"intent": "request.direction", "target": "rq-0123456789abcdef", "extra": {"attempt_id": "att-1"}}], seen["read"])
        self.assertIn("Requestrq-0123456789abcdef", seen["facts"])
        self.assertEqual(("Please write the direction. It is advice for the planner and the workers.", 0), (seen["empty"], seen["noSend"]))
        (sent,) = seen["sent"]
        self.assertEqual(("request.direction", "rq-0123456789abcdef", {"direction": "Use the existing helper.", "interrupt": True, "attempt_id": "att-1"}), (sent["intent_type"], sent["target"], sent["params"]))

    def test_respond_shows_the_cause_needs_directions_and_refuses_an_unknown_cause_in_the_controllers_words(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-c',state:'BLOCKED',cause:'WORKER_OUTCOME',current_attempt:1,current_attempt_id:null};
          boot(ROUTES());await sleep(60);
          pick('Respond\\u2026','Objective of T-c');await sleep(20);
          out.facts=ids['map-sheet-facts'].textContent;out.label=ids['map-sheet-text-label'].textContent;out.max=ids['map-sheet-text'].attrs.maxlength;out.intro=ids['map-sheet-intro'].textContent;
          ids['map-sheet-text'].value='x'.repeat(1001);click('map-sheet-confirm');await sleep(20);out.long=ids['map-sheet-error'].textContent;out.sentLong=intents.length;
          ids['map-sheet-text'].value=' Keep the change small. ';click('map-sheet-confirm');await sleep(30);out.sent=intents.slice();
          docKey('Escape');
          const unknown=clone(FIX);const c=nodeOf(unknown,'task:T-c');c.cause='UNKNOWN';c.cause_label='reason unknown';
          boot(ROUTES({'/api/v1/agent-map':unknown}));await sleep(60);
          pick('Respond\\u2026','Objective of T-c');await sleep(20);
          out.unknownError=ids['map-sheet-error'].textContent;out.unknownDisabled=ids['map-sheet-confirm'].disabled;
        """)
        self.assertIn("Why it stoppedThe worker's result was not accepted", seen["facts"])
        self.assertEqual("Your directions for the next attempt (at most 1,000 characters)", seen["label"])
        self.assertEqual("1000", seen["max"])
        self.assertIn("never change the checks or the files the task may change", seen["intro"])
        self.assertIn("longer than 1,000 characters", seen["long"])
        self.assertEqual(0, seen["sentLong"])
        (sent,) = seen["sent"]
        self.assertEqual(("task.retry_with_directions", "T-c", {"directions": "Keep the change small."}), (sent["intent_type"], sent["target"], sent["params"]))
        self.assertEqual((UNKNOWN_CAUSE, True), (seen["unknownError"], seen["unknownDisabled"]))

    def test_stop_the_set_lists_every_affected_task_before_confirmation_and_reports_what_could_not_be_stopped(self) -> None:
        seen = scenario(self, """
          facts={set_id:'set-0123456789abcdef',state:'COLLECTING',steps:[{task_id:'T-a',repository_id:'example/example-project',state:'RUNNING',current_attempt_id:'att-1'},
            {task_id:'T-b',repository_id:'example/second',state:'QUEUED',current_attempt_id:null},{task_id:'T-c',repository_id:'example/third',state:'BLOCKED',current_attempt_id:'att-3'}]};
          boot(ROUTES());await sleep(60);
          pick('Stop the whole set\\u2026','Objective of T-a');await sleep(20);
          out.facts=ids['map-sheet-facts'].textContent;out.steps=all(ids['map-sheet-steps'],n=>n.tag==='li').map(n=>n.textContent);out.intro=ids['map-sheet-intro'].textContent;
          out.read=reads.slice();out.reason=ids['map-sheet-reason-wrap'].hidden;out.confirm=ids['map-sheet-confirm'].textContent;out.sentBefore=intents.length;
          intentHandler=env=>({status:200,body:{outcome:'SUCCEEDED',result:{set_id:'set-0123456789abcdef',stopped:['T-a','T-b'],could_not_stop:[{task_id:'T-c',repository_id:'example/third',reason:'the machine did not answer'}],
            complete:false,message:'2 of 3 steps were stopped. 1 could not be stopped; each is listed with its reason, and the work already produced is kept. Look at those steps and stop them one by one.'}}});
          out.label=ids['map-sheet-reason-label'].textContent;
          click('map-sheet-confirm');await sleep(20);out.emptyErr=ids['map-sheet-error'].textContent;out.sentEmpty=intents.length;
          ids['map-sheet-reason'].value='the plan was wrong';
          click('map-sheet-confirm');await sleep(30);
          out.sent=intents.slice();out.note=ids['map-note'].textContent;
        """)
        self.assertEqual("Why are you stopping the set? (required; shown in the Status log and kept in the audit record)", seen["label"])
        self.assertEqual(("Please say why you are stopping this set. It is shown in the Status log and kept in the audit record.", 0), (seen["emptyErr"], seen["sentEmpty"]))
        self.assertIn("Set of workset-0123456789abcdef", seen["facts"])
        self.assertIn("3 steps", seen["facts"])
        self.assertEqual(["Objective of T-a: example/example-project, running, att-1", "Objective of T-b: example/second, queued, no attempt yet", "Objective of T-c: example/third, blocked, att-3"], seen["steps"])
        self.assertIn("separate action from stopping one task", seen["intro"])
        self.assertEqual([{"intent": "changeset.stop", "target": "set-0123456789abcdef", "extra": None}], seen["read"])
        self.assertEqual((False, "Stop every unfinished step of the set", 0), (seen["reason"], seen["confirm"], seen["sentBefore"]))
        (sent,) = seen["sent"]
        self.assertEqual(("changeset.stop", "set-0123456789abcdef", {"reason": "the plan was wrong"}), (sent["intent_type"], sent["target"], sent["params"]))
        self.assertIn("2 of 3 steps were stopped.", seen["note"])
        self.assertIn("Not stopped: Objective of T-c (example/third): the machine did not answer.", seen["note"])


class WhatTheControllerAnswers(unittest.TestCase):
    OPEN = """
      facts={task_id:'T-a',state:'RUNNING',current_attempt_id:'att-1',attempt_id:'att-1'};
      boot(ROUTES());await sleep(60);
      pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);
      ids['map-sheet-reason'].value='Not needed any more';      /* (FC-31.2: a person says why they stop a task) */
      const before=agentFetches();
    """

    def test_a_precondition_failure_says_the_work_changed_reads_the_facts_again_uses_a_new_key_and_can_be_confirmed(self) -> None:
        seen = scenario(self, self.OPEN + """
          let calls=0;
          intentHandler=env=>{calls+=1;return calls===1?{status:412,body:{error:'precondition_failed',message:'T-a changed since this request was prepared, so nothing was done.'}}:null;};
          const firstKey=null;
          click('map-sheet-confirm');await sleep(40);
          out.error=ids['map-sheet-error'].textContent;out.errorShown=!ids['map-sheet-error'].hidden;out.reads=reads.length;out.open=sheetOpen();out.enabled=!ids['map-sheet-confirm'].disabled;
          out.refreshed=agentFetches()-before;
          click('map-sheet-confirm');await sleep(40);
          out.keys=intents.map(e=>e.idempotency_key);out.digests=intents.map(e=>e.precondition_digest);out.closed=!sheetOpen();
        """)
        self.assertIn("This changed while you were looking. The facts above were read again.", seen["error"])
        self.assertEqual((True, 2, True, True), (seen["errorShown"], seen["reads"], seen["open"], seen["enabled"]))
        self.assertEqual(1, seen["refreshed"])
        self.assertEqual(2, len(set(seen["keys"])))                       # (a new key for the new reading)
        self.assertNotEqual(seen["digests"][0], seen["digests"][1])
        self.assertTrue(seen["closed"])

    def test_a_moved_on_attempt_shows_the_controllers_words_closes_every_door_and_refreshes_once(self) -> None:
        seen = scenario(self, self.OPEN + """
          const words='This command was for attempt att-1, but the task has moved on to attempt att-2. Nothing was done. Look at the task again and decide.';
          intentHandler=env=>({status:409,body:{schema_version:'1.0',error:'conflict',message:words}});
          click('map-sheet-confirm');await sleep(40);
          out.error=ids['map-sheet-error'].textContent;out.disabled=ids['map-sheet-confirm'].disabled;out.open=sheetOpen();out.refreshed=agentFetches()-before;
          click('map-sheet-confirm');await sleep(20);out.posts=intents.length;
        """)
        self.assertEqual("This command was for attempt att-1, but the task has moved on to attempt att-2. Nothing was done. Look at the task again and decide.", seen["error"])
        self.assertEqual((True, True, 1, 1), (seen["disabled"], seen["open"], seen["refreshed"], seen["posts"]))      # (it cannot be sent again)

    def test_the_sheet_notices_before_confirming_that_the_attempt_it_was_aimed_at_is_not_current_any_more(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-a',state:'RUNNING',current_attempt_id:'att-2'};
          boot(ROUTES());await sleep(60);
          pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);
          out.error=ids['map-sheet-error'].textContent;out.disabled=ids['map-sheet-confirm'].disabled;
          facts={task_id:'T-a',state:'RUNNING',current_attempt_id:null};docKey('Escape');
          pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);out.none=ids['map-sheet-error'].textContent;
        """)
        self.assertEqual(("This command was for attempt att-1, but the task has moved on to attempt att-2. Nothing was done. Look at the task again and decide.", True), (seen["error"], seen["disabled"]))
        self.assertIn("moved on to no running step", seen["none"])

    def test_a_sign_in_that_ended_a_missing_right_a_refusal_and_a_silent_controller_are_each_said_in_words(self) -> None:
        seen = scenario(self, self.OPEN + """
          intentHandler=env=>({status:401,body:{error:'unauthenticated',message:'x'}});
          click('map-sheet-confirm');await sleep(30);out.unauth=ids['map-sheet-error'].textContent;out.unauthDisabled=ids['map-sheet-confirm'].disabled;
          docKey('Escape');pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);ids['map-sheet-reason'].value='Not needed any more';
          intentHandler=env=>({status:403,body:{error:'forbidden',message:'Your account needs edit access to this project.'}});
          click('map-sheet-confirm');await sleep(30);out.forbidden=ids['map-sheet-error'].textContent;
          intentHandler=env=>({status:200,body:{outcome:'FAILED',error:{type:'ConductorError',message:'Task T-a has already ended, so there is nothing to hold.'}}});
          click('map-sheet-confirm');await sleep(30);out.failed=ids['map-sheet-error'].textContent;out.failedEnabled=!ids['map-sheet-confirm'].disabled;
          intentHandler=env=>({status:500,body:{}});
          click('map-sheet-confirm');await sleep(30);out.other=ids['map-sheet-error'].textContent;
          let n=0;intentHandler=env=>{n+=1;if(n===1)throw new Error('network');return null;};
          const sentBefore=intents.length;
          click('map-sheet-confirm');await sleep(30);out.silent=ids['map-sheet-error'].textContent;
          click('map-sheet-confirm');await sleep(30);
          const retried=intents.slice(sentBefore);out.sameKey=retried.length===2&&retried[0].idempotency_key===retried[1].idempotency_key;out.closed=!sheetOpen();
        """)
        self.assertEqual(("Your sign-in ended. Sign in again, then come back to the map. Nothing was done.", True), (seen["unauth"], seen["unauthDisabled"]))
        self.assertEqual("Your account needs edit access to this project.", seen["forbidden"])
        self.assertEqual(("Task T-a has already ended, so there is nothing to hold.", True), (seen["failed"], seen["failedEnabled"]))
        self.assertIn("The request was not accepted (status 500). Nothing was done.", seen["other"])
        self.assertIn("it is not known whether this was done", seen["silent"])
        self.assertTrue(seen["sameKey"] and seen["closed"])                                # (the same request is sent again with the same key, so it cannot run twice)

    def test_a_precondition_read_that_fails_says_why_and_a_401_asks_for_a_new_sign_in(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          readError=Object.assign(new Error('Your sign-in ended or is not accepted. Sign in again; nothing was done.'),{status:401});
          pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);
          out.unauth=ids['map-sheet-error'].textContent;out.disabled=ids['map-sheet-confirm'].disabled;
          docKey('Escape');
          readError=Object.assign(new Error('The controller could not read the current state, so nothing was done.'),{status:503});
          pick('Cancel the task\\u2026','Objective of T-a');await sleep(20);out.down=ids['map-sheet-error'].textContent;out.posts=intents.length;
        """)
        self.assertEqual(("Your sign-in ended. Sign in again, then come back to the map. Nothing was done.", True), (seen["unauth"], seen["disabled"]))
        self.assertEqual(("The controller could not read the current state, so nothing was done.", 0), (seen["down"], seen["posts"]))

    def test_server_words_are_set_as_text_and_never_become_elements(self) -> None:
        seen = scenario(self, self.OPEN + """
          const evil='<img src=x onerror=alert(1)> moved on';
          intentHandler=env=>({status:409,body:{error:'conflict',message:evil}});
          click('map-sheet-confirm');await sleep(30);
          out.text=ids['map-sheet-error'].textContent;out.images=all(ids['map-sheet'],n=>n.tag==='img').length+all(ids['map-note'],n=>n.tag==='img').length;
        """)
        self.assertEqual("<img src=x onerror=alert(1)> moved on", seen["text"])
        self.assertEqual(0, seen["images"])


class TheSheetIsAModalDialog(unittest.TestCase):
    def test_focus_moves_in_and_returns_and_the_shell_helper_makes_the_page_modal(self) -> None:
        # FC-37.6a (D-111): this sheet no longer sets inert on <main> or keeps Tab inside by itself (its own copy of both is removed); it asks the shell's modal helper,
        # and tests/test_modal_sheets.py runs the real helper on the real page (inert, Tab and Shift+Tab, Escape, focus back).  What stays here is this page's part.
        seen = scenario(self, """
          facts={request_id:REQ,state:'WORKING',running_attempts:{'T-a':'att-1'}};
          boot(ROUTES());await sleep(60);
          const trigger=menuOf('Objective of T-a');
          dispatch(trigger,'click');
          const steer=all(ids['map-menu'],n=>n.tag==='button').find(x=>x.textContent==='Steer\\u2026');dispatch(steer,'click');await sleep(20);
          out.modal=modalCalls.slice();out.titleFocus=doc.activeElement===ids['map-sheet-title'];out.closeIsTheSheetsOwn=typeof modalClose==='function';
          const esc=dispatch(ids['map-sheet'],'keydown',{key:'Escape'});
          out.escape=[esc.prevented,!sheetOpen(),modalCalls.length,doc.activeElement===trigger];
        """)
        self.assertEqual([["close", "map-sheet"], ["open", "map-sheet"]], seen["modal"])      # (opening first closes any earlier sheet, which the helper ignores when none is open)
        self.assertTrue(seen["titleFocus"])
        self.assertTrue(seen["closeIsTheSheetsOwn"])
        self.assertEqual([True, True, 3, True], seen["escape"])      # (Escape is used, the sheet is closed, the helper is told, and focus is back on the control that opened it)

    def test_escape_pressed_anywhere_closes_the_sheet_first_and_cancel_closes_it_too(self) -> None:
        seen = scenario(self, """
          facts={task_id:'T-a',state:'RUNNING',current_attempt_id:'att-1'};
          boot(ROUTES());await sleep(60);
          const n=nodeWith('Task: Objective of T-a.');down(n,10,10);up(10,10);
          const stop=all(ids['map-panel-actions-list'],b=>b.tag==='button').find(b=>b.attrs['data-action']==='stop');dispatch(stop,'click');await sleep(20);
          out.open=sheetOpen();docKey('Escape');
          out.afterEscape=[sheetOpen(),ids['map-panel'].hidden,doc.activeElement===stop];
          dispatch(stop,'click');await sleep(20);click('map-sheet-cancel');out.afterCancel=[sheetOpen(),modalCalls[modalCalls.length-1].join(':')==='close:map-sheet',intents.length];
        """)
        self.assertTrue(seen["open"])
        self.assertEqual([False, False, True], seen["afterEscape"])      # (the sheet closed; the panel behind it is still open)
        self.assertEqual([False, True, 0], seen["afterCancel"])


TEMPLATE_PRELUDE = r"""
const TEMPLATE_WORDS='Waiting for an administrator to release the plan';
const NOTE='A plan template confirmed this high-risk plan, so its tasks are held. An administrator can release the plan, or a person can confirm a corrected plan for this task.';
const templated=()=>{const a=clone(FIX);const b=nodeOf(a,'task:T-b');b.template_hold=true;b.plan_id='plan-1';b.words=TEMPLATE_WORDS;b.condition_words=TEMPLATE_WORDS;return a;};
const LIVE={admin_page:{available:true,needs_session:true,session:{expires_at:'2026-10-20T12:00:00+00:00'}}};
SHELL.session=()=>LIVE;
/* the shell's one door, as the real shell.js offers it: the step-up goes through it, and here it lands in the same recorded fetch */
SHELL.net=Object.assign({},SHELL.net||{},{request:(kind,url,init)=>bootFetch(url,init)});
SHELL.headers=SHELL.headers||(extra=>Object.assign({},extra||{}));
const B='Task: Objective of T-b.';
const stepUps=()=>fetches.filter(f=>f.url==='/api/v1/step-up');
const account={password:{set:true},authenticator:'none'};
"""


def template_scenario(case: unittest.TestCase, body: str) -> dict:
    return scenario(case, TEMPLATE_PRELUDE + body)


class TheReleasePlanControl(unittest.TestCase):
    """R23-HIGH-RISK-HOLD item 3b: a task a plan template's confirmation holds is released by an administrator, plan by plan, with a step-up; never by the person's Release."""

    def test_an_administrator_with_a_live_session_is_offered_the_plan_release_and_never_the_persons_release(self) -> None:
        seen = template_scenario(self, """
          boot(ROUTES({'/api/v1/agent-map':templated()}));await sleep(60);
          out.admin=actionsOnly(menuLabels(B));
          out.person=actionsOnly(menuLabels('Task: Objective of T-a.'));
          const n=nodeWith(B);down(n,10,10);up(10,10);
          out.buttons=all(ids['map-panel-actions-list'],b=>b.tag==='button').map(b=>[b.textContent,b.attrs['data-action']]);out.note=ids['map-panel-actions-note'].textContent;
        """)
        self.assertEqual(["Release plan…", "Cancel the task…", "Stop the whole set…"], seen["admin"])      # (no "Release hold…": the controller would refuse it)
        self.assertEqual(["Steer…", "Hold…", "Cancel the task…", "Stop the whole set…"], seen["person"])
        self.assertEqual([["Release plan…", "release-plan"], ["Cancel the task…", "stop"], ["Stop the whole set…", "stop-set"]], seen["buttons"])
        self.assertEqual("", seen["note"])

    def test_anyone_else_gets_no_control_and_one_sentence_saying_an_administrator_releases_it(self) -> None:
        seen = template_scenario(self, """
          const run=async(setup)=>{setup();boot(ROUTES({'/api/v1/agent-map':templated()}));await sleep(60);
            const labels=actionsOnly(menuLabels(B));const n=nodeWith(B);down(n,10,10);up(10,10);
            return {labels:labels,note:ids['map-panel-actions-note'].textContent};};
          out.noAdminSession=await run(()=>{SHELL.session=()=>({admin_page:{available:true,needs_session:true,session:null}});});
          out.notAdmin=await run(()=>{SHELL.session=()=>({admin_page:{available:false,needs_session:false,session:null}});});
          out.noAnswer=await run(()=>{SHELL.session=undefined;});
          out.noScope=await run(()=>{SHELL.session=()=>LIVE;ALLOW=['task.cancel','task.release_hold'];});
        """)
        for name in ("noAdminSession", "notAdmin", "noAnswer", "noScope"):
            with self.subTest(name):
                self.assertEqual(["Cancel the task…", "Stop the whole set…"] if name != "noScope" else ["Cancel the task…"], [x for x in seen[name]["labels"] if x != "Release hold…"], name)
                self.assertNotIn("Release hold…", seen[name]["labels"])      # (not even for a person's Release permission)
                self.assertNotIn("Release plan…", seen[name]["labels"])
                self.assertEqual(1, seen[name]["note"].count("a person can confirm a corrected plan for this task"), seen[name]["note"])
                self.assertIn("A plan template confirmed this high-risk plan", seen[name]["note"])

    def test_a_task_without_a_plan_id_is_offered_no_release(self) -> None:
        seen = template_scenario(self, """
          const a=templated();delete nodeOf(a,'task:T-b').plan_id;
          boot(ROUTES({'/api/v1/agent-map':a}));await sleep(60);
          out.labels=actionsOnly(menuLabels(B));
        """)
        self.assertEqual(["Cancel the task…", "Stop the whole set…"], seen["labels"])

    def test_the_waiting_words_are_the_servers_and_say_nothing_about_a_person(self) -> None:
        seen = template_scenario(self, """
          boot(ROUTES({'/api/v1/agent-map':templated()}));await sleep(60);
          out.label=nodeWith(B).attrs['aria-label'];
        """)
        self.assertIn("Waiting for an administrator to release the plan", seen["label"])
        self.assertNotIn("held by a person", seen["label"])

    def test_the_sheet_lists_the_held_tasks_asks_for_a_reason_and_the_password_and_sends_the_intent_with_the_proof(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11'],['T-zzz','12']]};
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':account,'/api/v1/step-up':(url,method)=>({status:200,ok:true,json:async()=>({step_up:{proof:'proof-1'}}),headers:{get:()=>null}})}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          out.read=reads.slice();out.title=ids['map-sheet-title'].textContent;out.intro=ids['map-sheet-intro'].textContent;out.facts=ids['map-sheet-facts'].textContent;
          out.steps=all(ids['map-sheet-steps'],n=>n.tag==='li').map(n=>n.textContent);
          out.fields=['map-sheet-text-wrap','map-sheet-interrupt-wrap','map-sheet-mode-wrap','map-sheet-reason-wrap','map-sheet-stepup-wrap'].map(id=>ids[id].hidden);
          out.reasonLabel=ids['map-sheet-reason-label'].textContent;out.confirm=ids['map-sheet-confirm'].textContent;out.disabled=ids['map-sheet-confirm'].disabled;
          click('map-sheet-confirm');await sleep(30);out.noReason=ids['map-sheet-error'].textContent;out.sent0=intents.length;out.stepUps0=stepUps().length;
          ids['map-sheet-reason'].value=' Read the plan and the template ';
          click('map-sheet-confirm');await sleep(30);out.noSecret=ids['map-sheet-error'].textContent;out.stepUps1=stepUps().length;
          ids['map-sheet-password'].value='correct horse';
          const before=agentFetches();click('map-sheet-confirm');await sleep(60);
          out.stepUp=stepUps().map(f=>({method:f.method,body:JSON.parse(f.body)}));out.sent=intents.slice();out.passwordAfter=ids['map-sheet-password'].value;
          out.closed=!sheetOpen();out.note=ids['map-note'].textContent;out.refreshed=agentFetches()-before;
        """)
        self.assertEqual([{"intent": "plan.release_high_risk", "target": "plan-1", "extra": None}], seen["read"])
        self.assertEqual("Release plan", seen["title"])
        self.assertIn("none of its tasks starts", seen["intro"])
        self.assertIn("A task that a person held stays held", seen["intro"])
        self.assertIn("Planplan-1", seen["facts"])
        self.assertIn("2 tasks", seen["facts"])
        self.assertEqual(["Objective of T-b", "T-zzz"], seen["steps"])      # (named from the map when the map has it, by id when it does not)
        self.assertEqual([True, True, True, False, False], seen["fields"])      # (a reason and the step-up, and no other fields)
        self.assertEqual("Why are you releasing it? (required; kept in the audit record, with your name)", seen["reasonLabel"])
        self.assertEqual(("Release the plan", False), (seen["confirm"], seen["disabled"]))
        self.assertEqual(("Please say why you are releasing this plan. It is kept in the audit record, with your name.", 0, 0), (seen["noReason"], seen["sent0"], seen["stepUps0"]))
        self.assertIn("Type your password.", seen["noSecret"])      # (this account has a password and no authenticator)
        self.assertEqual(0, seen["stepUps1"])
        (proved,) = seen["stepUp"]
        self.assertEqual("POST", proved["method"])
        self.assertEqual({"purpose": "plan.release_high_risk", "password": "correct horse"}, {key: proved["body"][key] for key in ("purpose", "password")})
        (sent,) = seen["sent"]
        self.assertEqual(("plan.release_high_risk", "plan-1", {"reason": "Read the plan and the template", "step_up": "proof-1"}), (sent["intent_type"], sent["target"], sent["params"]))
        self.assertEqual(proved["body"]["target"], sent["precondition_digest"])      # (the proof is earned for the very digest the sheet read, and the intent carries it)
        self.assertEqual("", seen["passwordAfter"])
        self.assertTrue(seen["closed"])
        self.assertEqual("Done.", seen["note"])
        self.assertEqual(1, seen["refreshed"])

    def test_a_wrong_password_sends_no_intent_and_the_person_may_try_again(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          let status=401;
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':account,'/api/v1/step-up':()=>({status:status,ok:status===200,json:async()=>status===200?{step_up:{proof:'proof-2'}}:{error:'unauthorized'},headers:{get:()=>null}})}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          ids['map-sheet-reason'].value='Looked at it';ids['map-sheet-password'].value='wrong';
          click('map-sheet-confirm');await sleep(40);
          out.error=ids['map-sheet-error'].textContent;out.sent=intents.length;out.open=sheetOpen();out.enabled=!ids['map-sheet-confirm'].disabled;out.cleared=ids['map-sheet-password'].value;
          status=200;ids['map-sheet-password'].value='right';
          click('map-sheet-confirm');await sleep(40);
          out.after=intents.length;out.stepUps=stepUps().length;
        """)
        # (this account has only a password, so the refusal says "password" alone)
        self.assertIn("That password was not accepted. Nothing was released, and you are still signed in. Check it and try again.", seen["error"])
        self.assertEqual((0, True, True, ""), (seen["sent"], seen["open"], seen["enabled"], seen["cleared"]))
        self.assertEqual((1, 2), (seen["after"], seen["stepUps"]))

    def test_a_refused_proof_names_only_the_factor_the_account_has(self) -> None:
        for account, start in (("{password:{set:false},authenticator:'active'}", "That code was not accepted. Nothing was released, and you are still signed in. Check it and try again ("),
                               ("{password:{set:true},authenticator:'active'}", "That password or code was not accepted. Nothing was released, and you are still signed in. Check them and try again (")):
            with self.subTest(account):
                seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          const both=""" + account + """;
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':both,'/api/v1/step-up':()=>({status:401,ok:false,json:async()=>({error:'unauthorized'}),headers:{get:()=>null}})}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          ids['map-sheet-reason'].value='Looked at it';ids['map-sheet-password'].value='wrong';ids['map-sheet-code'].value='123456';
          click('map-sheet-confirm');await sleep(40);
          out.error=ids['map-sheet-error'].textContent;
        """)
                self.assertTrue(seen["error"].startswith(start), seen["error"])

    def test_a_refusal_from_the_controller_is_said_and_the_next_try_earns_a_new_proof(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          intentHandler=env=>({status:200,body:{outcome:'FAILED',error:{message:'The plan was not released: one of its tasks changed. Your confirmation was used and nothing was released. Read the plan again, confirm and release it.'}}});
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':account,'/api/v1/step-up':()=>({status:200,ok:true,json:async()=>({step_up:{proof:'proof-3'}}),headers:{get:()=>null}})}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          ids['map-sheet-reason'].value='Looked at it';ids['map-sheet-password'].value='pw';
          click('map-sheet-confirm');await sleep(40);
          out.error=ids['map-sheet-error'].textContent;out.open=sheetOpen();out.enabled=!ids['map-sheet-confirm'].disabled;
          ids['map-sheet-password'].value='pw2';click('map-sheet-confirm');await sleep(40);
          out.stepUps=stepUps().length;out.sent=intents.length;
        """)
        self.assertIn("Your confirmation was used and nothing was released", seen["error"])
        self.assertEqual((True, True), (seen["open"], seen["enabled"]))
        self.assertEqual((2, 2), (seen["stepUps"], seen["sent"]))      # (a refused send may have spent the proof, so the next try asks again)

    def test_a_plan_with_nothing_waiting_and_an_account_without_a_password_or_code_cannot_be_confirmed(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[]};
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':account}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          out.empty=ids['map-sheet-error'].textContent;out.emptyDisabled=ids['map-sheet-confirm'].disabled;out.emptyStepUp=ids['map-sheet-stepup-wrap'].hidden;
          closeSheetNow=()=>docKey('Escape');closeSheetNow();
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':{password:{set:false},authenticator:'none'}}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          out.none=ids['map-sheet-error'].textContent;out.noneDisabled=ids['map-sheet-confirm'].disabled;
        """)
        self.assertEqual("Nothing is waiting on this plan any more, so there is nothing to release.", seen["empty"])
        self.assertEqual((True, True), (seen["emptyDisabled"], seen["emptyStepUp"]))
        self.assertIn("forgecommand plan release-hold plan-1", seen["none"])
        self.assertIn("Nothing was released.", seen["none"])
        self.assertTrue(seen["noneDisabled"])

    def test_a_code_alone_is_sent_when_the_account_has_an_authenticator_and_no_password(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':{password:{set:false},authenticator:'active'},'/api/v1/step-up':()=>({status:200,ok:true,json:async()=>({step_up:{proof:'proof-4'}}),headers:{get:()=>null}})}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          out.hidden=[ids['map-sheet-password'].hidden,ids['map-sheet-code'].hidden];out.words=ids['map-sheet-stepup-intro'].textContent;
          ids['map-sheet-reason'].value='Looked at it';ids['map-sheet-code'].value=' 123456 ';
          click('map-sheet-confirm');await sleep(40);
          out.body=JSON.parse(stepUps()[0].body);out.sent=intents.length;
        """)
        self.assertEqual([True, False], seen["hidden"])
        self.assertEqual("This plan is high-risk, so confirm it is you: enter a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.", seen["words"])
        self.assertEqual({"purpose": "plan.release_high_risk", "code": "123456"}, {key: seen["body"][key] for key in ("purpose", "code")})
        self.assertNotIn("password", seen["body"])
        self.assertEqual(1, seen["sent"])

    def test_the_step_up_sentence_names_only_the_factors_the_account_has(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          const words={};
          for(const [name,acct] of [['password',{password:{set:true},authenticator:'none'}],['both',{password:{set:true},authenticator:'active'}]]){
            boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':acct}));await sleep(60);
            pick('Release plan\\u2026','Objective of T-b');await sleep(40);
            words[name]=ids['map-sheet-stepup-intro'].textContent;
          }
          out.words=words;
        """)
        self.assertEqual("This plan is high-risk, so confirm it is you: enter your password. It is sent once, to the controller only, and is not kept on this page.", seen["words"]["password"])
        self.assertEqual("This plan is high-risk, so confirm it is you: enter your password or a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.", seen["words"]["both"])

    def test_the_empty_field_error_names_only_the_factors_the_account_has(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          const errors={};
          for(const [name,acct] of [['password',{password:{set:true},authenticator:'none'}],['code',{password:{set:false},authenticator:'active'}],['both',{password:{set:true},authenticator:'active'}]]){
            boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':acct}));await sleep(60);
            pick('Release plan\\u2026','Objective of T-b');await sleep(40);
            ids['map-sheet-reason'].value='Looked at it';
            click('map-sheet-confirm');await sleep(30);
            errors[name]=ids['map-sheet-error'].textContent;
          }
          out.errors=errors;
        """)
        self.assertEqual("Type your password. It confirms that it is you releasing this plan.", seen["errors"]["password"])
        self.assertEqual("Type a code from your authenticator app. It confirms that it is you releasing this plan.", seen["errors"]["code"])
        self.assertEqual("Type your password or a code from your authenticator app. It confirms that it is you releasing this plan.", seen["errors"]["both"])

    def test_closing_the_sheet_clears_the_password(self) -> None:
        seen = template_scenario(self, """
          facts={plan_id:'plan-1',held_tasks:[['T-b','11']]};
          boot(ROUTES({'/api/v1/agent-map':templated(),'/api/v1/account':account}));await sleep(60);
          pick('Release plan\\u2026','Objective of T-b');await sleep(40);
          ids['map-sheet-password'].value='secret words';docKey('Escape');
          out.password=ids['map-sheet-password'].value;out.wrap=ids['map-sheet-stepup-wrap'].hidden;out.closed=!sheetOpen();
        """)
        self.assertEqual(("", True, True), (seen["password"], seen["wrap"], seen["closed"]))


class TheMarkup(unittest.TestCase):
    def test_the_sheet_is_a_labelled_modal_dialog_outside_main_with_labelled_fields(self) -> None:
        html, collector = parse("agent-map.html")
        sheet = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "map-sheet")
        self.assertEqual(("dialog", "true", "map-sheet-title", "map-sheet-intro"), (sheet.get("role"), sheet.get("aria-modal"), sheet.get("aria-labelledby"), sheet.get("aria-describedby")))
        self.assertIn("hidden", sheet)
        self.assertLess(html.index("</main>"), html.index('id="map-sheet"'))              # (outside <main>, which is made inert while it is open)
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for field in ("map-sheet-text", "map-sheet-interrupt", "map-sheet-mode-finish", "map-sheet-mode-interrupt", "map-sheet-reason"):
            self.assertIn(field, labels, field)
        for needed in ("map-sheet-confirm", "map-sheet-cancel", "map-sheet-error", "map-sheet-facts", "map-sheet-steps"):
            self.assertTrue(any(attrs.get("id") == needed for _t, attrs in collector.tags), needed)
        error = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "map-sheet-error")
        self.assertEqual("alert", error.get("role"))

    def test_the_script_sends_exactly_the_intents_of_the_actions_and_no_inline_handler_or_markup(self) -> None:
        js = (TEMPLATES / "agent-map.js").read_text()
        for intent in ("request.direction", "task.hold", "task.release_hold", "task.cancel", "task.retry_with_directions", "changeset.stop", "ui.layout.save", "ui.layout.reset"):
            self.assertIn(f"'{intent}'", js, intent)
        named = {first or second for first, second in re.findall(r"intent:'([a-z_.]+)'|buildEnvelope\('([a-z_.]+)'", js)}
        self.assertEqual({"request.direction", "task.hold", "task.release_hold", "task.cancel", "task.retry_with_directions", "changeset.stop", "runtime.declare_ended", "plan.release_high_risk", "ui.layout.save", "ui.layout.reset"}, named)      # (the only things it sends)
        self.assertNotIn("innerHTML", js)
        self.assertNotRegex(js, r"\.on[a-z]+\s*=[^=]")
        self.assertIn("act.readPrecondition(", js)                                       # (the shared helper of shell.js, not a copy)
        self.assertIn("async function readPrecondition(intent,target,extra)", (TEMPLATES / "shell.js").read_text())


if __name__ == "__main__":
    unittest.main()
