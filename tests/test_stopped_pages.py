"""Stage 16g (D-031, F-052): the request card, "What needs you" and the review page for work that stopped, run under node with a hand-rolled DOM.

The same fake DOM and fake API the request-page tests use: the real scripts draw a stopped task (what happened, why, what was tried, what will
help, collapsed details) and send the right intents with directions, a reason and the precondition digest the controller gave.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests.test_request_pages import FAKE_DOM, TEMPLATES

FALLBACK_LINE = "This needs a change on the workstation (configuration, a credential or a model), so there is no button for it."
STOPPED = r"""
const stopped={cause:'PLAN_DEFECT',cause_label:'The plan cannot run',what:'The plan needed to run `pytest -q`, which the sandbox does not provide.',
  why:'Nothing was started, and starting it again would fail in the same place, so a plain retry is not offered.',
  tried:['Attempts used: 0 of 3.'],help:['Retry with directions: the planner makes a corrected plan, and you confirm it before anything starts.','Or cancel the task.'],
  retry:{plain:false,directions:true,mode:'REPLAN',words:'The controller will ask the planner for a new plan using your original request, what went wrong and your directions. Nothing starts until you confirm the new plan.',blocked_words:null},
  actions:[{key:'d',label:'Retry with directions',intent:'task.retry_with_directions',target:'T-9',needs_directions:true,effect:'x'},{key:'c',label:'Cancel the task',intent:'task.cancel',target:'T-9',effect:'y'}],
  failed_runtime:{runner_id:'runner-failed-1'},
  details:{cause:'PLAN_DEFECT',cause_label:'The plan cannot run',failing:'pytest -q',attempts:'0 of 3',partial_work:'Nothing was started for this task, so there is no partial work to keep.',note:null,
    timeline:[{at:'2026-10-09T10:00:00+00:00',text:'A task was created (T-9).'},{at:'2026-10-09T10:00:05+00:00',text:'The plan asks for something the sandbox does not allow, so the task was stopped before it started (T-9).'}]}};
"""

DASHBOARD = FAKE_DOM + STOPPED + r"""
const RID='rq-0123456789abcdef';
const view={request_id:RID,created_at:'2026-10-09T10:00:00+00:00',age_seconds:75,server_time:'2026-10-09T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',review:null,result:null,needs_choice:null,kind_source:'model',sort_reason:null,
  text:'generate a simple python script',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',
  next_steps:['A task stopped and needs you: read what happened below it, then retry with directions or cancel it. Nothing already produced is deleted.'],
  tasks:[{task_id:'T-9',title:'Write the script',state:'STALLED',state_label:'Stopped making progress',age_seconds:30,can_cancel:true,
    waiting:{code:'STALLED',forever:false,words:'The work stopped making progress and the controller will not decide what happens next; a person must look at it.'},stopped}]};
const item={kind:'REWORK_DECISION',subject:'T-9',title:'Task T-9 cannot run as planned and needs a decision',state:'NEEDS_OPERATOR_ACTION',
  facts:[{label:'Task',value:'T-9'},{label:'What happened',value:stopped.what},{label:'Why it matters',value:stopped.why},{label:'What will help',value:stopped.help.join(' ')}],evidence:[],
  choices:[{key:'d',label:'Retry with directions',effect:stopped.retry.words,intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'e'.repeat(64),params:{}},
           {key:'c',label:'Cancel the task',effect:'z',intent:'task.cancel',target:'T-9',human_only:false,precondition_digest:'c'.repeat(64),params:{}}],
  command:'forgecommand task retry-with-directions T-9 --directions "<what to do differently>"',details:stopped.details};
const ACTIONS=process.env.READ_ONLY==='1'?[]:['work.submit','task.cancel','task.retry_with_directions','runtime.acknowledge_failure'];
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:ACTIONS},
 '/api/v1/requests':{requests:[view]},
 '/api/v1/attention':{items:[item]},
 '/api/v1/repositories':{data:[{repository_id:'local/notes'}]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'STALLED',current_attempt:0,attempt_limit:3}},
};
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const requests=ids.requests;const card=all(requests,n=>n.className.includes('request-card'))[0];
  const out={text:requests.textContent,labels:buttons(card).map(b=>b.textContent),needsLabels:buttons(ids['needs-you']).map(b=>b.textContent),needs:ids['needs-you'].textContent};
  const body=all(card,n=>n.className.includes('details-body'))[0];
  out.detailsHiddenAtFirst=body.hidden;
  labelled(card,'Show details').click();
  out.detailsShown=!body.hidden;out.detailsText=body.textContent;out.toggleLabel=buttons(card).map(b=>b.textContent).filter(t=>t.includes('details'));
  labelled(card,'Hide details').click();out.detailsHiddenAgain=body.hidden;
  if(process.env.READ_ONLY==='1'){console.log(JSON.stringify(out));process.exit(0);}
  // Retry with directions from the card: directions are required, the sheet says what it will do and why, then one intent is sent.
  labelled(card,'Retry with directions').click();await sleep(60);
  out.sheetTitle=ids['sheet-title'].textContent;out.sheetIntro=ids['sheet-intro'].textContent;out.directionsShown=!ids['sheet-directions-wrap'].hidden;out.reasonShown=!ids['sheet-reason-wrap'].hidden;
  ids['sheet-confirm'].click();await sleep(60);
  out.emptyError=ids['sheet-error'].textContent;out.postedWithoutDirections=posts.length;
  ids['sheet-directions'].value='check with python3 -m py_compile';ids['sheet-confirm'].click();await sleep(60);
  out.retryPost=posts.find(p=>p.intent_type==='task.retry_with_directions')||null;
  // Acknowledge the failed worker.
  labelled(card,'Acknowledge the failed worker').click();await sleep(60);
  out.ackTitle=ids['sheet-title'].textContent;out.ackReasonShown=!ids['sheet-reason-wrap'].hidden;out.ackDirectionsHidden=ids['sheet-directions-wrap'].hidden;
  ids['sheet-confirm'].click();await sleep(60);
  out.ackPost=posts.find(p=>p.intent_type==='runtime.acknowledge_failure')||null;
  // The same action from "What needs you" carries the digest the controller gave for that item.
  labelled(ids['needs-you'],'Retry with directions').click();await sleep(60);
  ids['sheet-directions'].value='use the standard library only';ids['sheet-confirm'].click();await sleep(60);
  out.needsPost=posts.filter(p=>p.intent_type==='task.retry_with_directions')[1]||null;
  // Cancel stays what it was.
  labelled(card,'Cancel the task').click();await sleep(60);ids['sheet-confirm'].click();await sleep(60);out.cancelNoReason=ids['sheet-error'].textContent;out.cancelPosted=posts.some(p=>p.intent_type==='task.cancel');   // (FC-31.2: a person says why)
  ids['sheet-reason'].value='Not needed any more';ids['sheet-confirm'].click();await sleep(60);
  out.cancelPost=posts.find(p=>p.intent_type==='task.cancel')||null;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

REVIEW = FAKE_DOM + STOPPED + r"""
const RID='rq-0123456789abcdef';
const data={request:{request_id:RID,text:'generate a simple python script',state:'WORKING',state_label:'Working',risk:'MEDIUM',repository_id:'local/notes',new_project:null},result:null,
  tasks:[{task_id:'T-9',title:'Write the script',state:'STALLED',state_label:'Stopped making progress',can_cancel:true,waiting:null,summary:null,stopped,publication:null,
    choices:[{key:'d',label:'Retry with directions',effect:stopped.retry.words,intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'p'.repeat(64),params:{}}]}],
  next_steps:[]};
const routes={
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:process.env.READ_ONLY==='1'?[]:['task.cancel','task.retry_with_directions','runtime.acknowledge_failure']},
 ['/api/v1/requests/'+RID+'/review']:data,
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
};
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  const out={state:ids.state.textContent,tasks:ids.tasks.textContent,labels:buttons(ids.tasks).map(b=>b.textContent),quiet:ids.tasks.textContent};
  labelled(ids.tasks,'Show details').click();
  out.details=all(ids.tasks,n=>n.className.includes('details-body'))[0].textContent;
  if(process.env.READ_ONLY==='1'){console.log(JSON.stringify(out));process.exit(0);}
  labelled(ids.tasks,'Retry with directions').click();await sleep(60);
  out.directionsShown=!ids['sheet-directions-wrap'].hidden;
  ids['sheet-confirm'].click();await sleep(60);out.emptyError=ids['sheet-error'].textContent;
  ids['sheet-directions'].value='check with python3 -m py_compile';ids['sheet-confirm'].click();await sleep(60);
  out.post=posts.find(p=>p.intent_type==='task.retry_with_directions')||null;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


class StoppedPagesTests(unittest.TestCase):
    def run_node(self, scenario: str, script: str, *, read_only: bool = False) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        import os
        environment = {**os.environ, "READ_ONLY": "1" if read_only else "0"}
        done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=60, env=environment)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_the_request_card_says_what_happened_why_what_was_tried_and_what_will_help(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js")
        for phrase in ("The plan cannot run", "The plan needed to run `pytest -q`, which the sandbox does not provide.", "starting it again would fail in the same place",
                       "What the controller already tried", "Attempts used: 0 of 3.", "What will help", "Retry with directions: the planner makes a corrected plan",
                       "A task stopped and needs you"):
            self.assertIn(phrase, seen["text"], phrase)
        self.assertNotIn("a person must look at it", seen["text"])  # the old generic line no longer stands in for an explanation
        for label in ("Show details", "Retry with directions", "Cancel the task", "Acknowledge the failed worker"):
            self.assertIn(label, seen["labels"], label)
        self.assertNotIn("Retry", seen["labels"])  # a retry that cannot succeed is not offered

    def test_details_are_collapsed_until_asked_for_and_hold_the_timeline_and_the_failing_check(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js")
        self.assertTrue(seen["detailsHiddenAtFirst"])
        self.assertTrue(seen["detailsShown"])
        for phrase in ("Why it stopped: The plan cannot run", "The check that cannot run: pytest -q", "Attempts used: 0 of 3", "Partial work: Nothing was started",
                       "What the controller recorded, oldest first", "A task was created (T-9).", "stopped before it started"):
            self.assertIn(phrase, seen["detailsText"], phrase)
        self.assertIn("Hide details", seen["toggleLabel"])
        self.assertTrue(seen["detailsHiddenAgain"])

    def test_retry_with_directions_needs_directions_states_what_it_will_do_and_sends_one_intent(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js")
        self.assertEqual("Retry with directions: Write the script", seen["sheetTitle"])
        self.assertIn("ask the planner for a new plan", seen["sheetIntro"])
        self.assertIn("Nothing starts until you confirm the new plan.", seen["sheetIntro"])
        self.assertTrue(seen["directionsShown"])
        self.assertFalse(seen["reasonShown"])
        self.assertIn("say in plain words what the next attempt should do differently", seen["emptyError"])
        self.assertEqual(0, seen["postedWithoutDirections"])
        post = seen["retryPost"]
        self.assertEqual(("task.retry_with_directions", "T-9", {"directions": "check with python3 -m py_compile"}, "f" * 64),
                         (post["intent_type"], post["target"], post["params"], post["precondition_digest"]))
        self.assertRegex(post["idempotency_key"], r"^ui-[0-9a-f]{32}$")

    def test_the_directions_button_and_its_sheet_follow_the_label_the_controller_gave(self) -> None:
        """F-082: a step with no attempts left offers "Plan again with directions"; no page hard-codes "Retry with directions"."""
        again = "Plan again with directions"
        seen = self.run_node(DASHBOARD.replace("Retry with directions", again), "dashboard.js")
        self.assertIn(again, seen["labels"])
        self.assertNotIn("Retry with directions", seen["labels"])
        self.assertIn(again, seen["needsLabels"])
        self.assertEqual(again + ": Write the script", seen["sheetTitle"])
        self.assertEqual("task.retry_with_directions", seen["retryPost"]["intent_type"])
        review = self.run_node(REVIEW.replace("Retry with directions", again), "review.js")
        self.assertEqual(1, review["labels"].count(again))
        self.assertNotIn("Retry with directions", review["labels"])
        self.assertEqual("task.retry_with_directions", review["post"]["intent_type"])

    def test_a_failed_worker_is_acknowledged_with_a_reason_through_the_existing_intent(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js")
        self.assertEqual("Acknowledge the failed worker for Write the script", seen["ackTitle"])
        self.assertTrue(seen["ackReasonShown"])
        self.assertTrue(seen["ackDirectionsHidden"])
        post = seen["ackPost"]
        self.assertEqual(("runtime.acknowledge_failure", "runner-failed-1"), (post["intent_type"], post["target"]))
        self.assertEqual("Failure reviewed; the preserved result was handled", post["params"]["reason"])

    def test_what_needs_you_shows_the_same_summary_with_details_and_the_directions_button(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js")
        self.assertIn("Task T-9 cannot run as planned and needs a decision", seen["needs"])
        self.assertIn("The plan needed to run `pytest -q`", seen["needs"])
        self.assertIn("Show details", seen["needsLabels"])
        self.assertIn("Retry with directions", seen["needsLabels"])
        post = seen["needsPost"]
        self.assertEqual(("task.retry_with_directions", "T-9", "e" * 64, {"directions": "use the standard library only"}),
                         (post["intent_type"], post["target"], post["precondition_digest"], post["params"]))
        self.assertEqual((False, "Please say why you are canceling this task."), (seen["cancelPosted"], seen["cancelNoReason"]))
        self.assertEqual(("task.cancel", {"reason": "Not needed any more"}), (seen["cancelPost"]["intent_type"], seen["cancelPost"]["params"]))

    def test_a_read_only_device_sees_the_summary_and_the_details_but_no_action_buttons(self) -> None:
        seen = self.run_node(DASHBOARD, "dashboard.js", read_only=True)
        self.assertIn("The plan needed to run `pytest -q`", seen["text"])
        self.assertIn("Show details", seen["labels"])
        for label in ("Retry with directions", "Cancel the task", "Acknowledge the failed worker"):
            self.assertNotIn(label, seen["labels"], label)
        self.assertNotIn("Retry with directions", seen["needsLabels"])
        self.assertTrue(seen["detailsShown"])
        self.assertIn("The check that cannot run: pytest -q", seen["detailsText"])

    def test_the_review_page_shows_the_summary_and_details_and_decides_with_directions(self) -> None:
        seen = self.run_node(REVIEW, "review.js")
        for phrase in ("The plan cannot run", "The plan needed to run `pytest -q`", "What the controller already tried", "What will help"):
            self.assertIn(phrase, seen["tasks"], phrase)
        self.assertEqual(1, seen["labels"].count("Retry with directions"))  # one button, from the controller's decision list
        self.assertIn("Show details", seen["labels"])
        self.assertIn("The check that cannot run: pytest -q", seen["details"])
        self.assertTrue(seen["directionsShown"])
        self.assertIn("say in plain words what the next attempt should do differently", seen["emptyError"])
        post = seen["post"]
        self.assertEqual(("task.retry_with_directions", "T-9", "p" * 64, {"directions": "check with python3 -m py_compile"}),
                         (post["intent_type"], post["target"], post["precondition_digest"], post["params"]))

    def test_the_review_page_for_a_read_only_device_has_the_summary_and_no_decision(self) -> None:
        seen = self.run_node(REVIEW, "review.js", read_only=True)
        self.assertIn("The plan needed to run `pytest -q`", seen["tasks"])
        self.assertNotIn("Retry with directions", seen["labels"])
        self.assertIn("The check that cannot run: pytest -q", seen["details"])

    def test_an_interrupted_request_is_drawn_in_what_needs_you_with_its_served_reason_and_a_link_to_check_it(self) -> None:
        """R45: the controller serves a request it recorded as interrupted with interrupted:true and a plain title; the page knows it by the marker."""
        reason = "The widget.rename request for a task was interrupted before it finished (the controller stopped). Nothing was reported as done; check the target's state, then send it again with a new idempotency key if it is still wanted."
        served = ("{kind:'OTHER',subject:'intent:i-demo-1',interrupted:true,title:'An interrupted request needs attention',state:'NEEDS_OPERATOR_ACTION',facts:[{label:'What',value:" + json.dumps(reason) + "}],"
                  "evidence:[],choices:[],command:'forgecommand status',details:null}")
        links_js = "out.needsLinks=all(ids['needs-you'],n=>n.tag==='a').map(n=>[n.textContent,n.getAttribute('href')]);out.detailsHiddenAtFirst=body.hidden;"

        def drawn(item: str) -> dict:
            scenario = DASHBOARD.replace("'/api/v1/attention':{items:[item]}", "'/api/v1/attention':{items:[" + item + "]}")
            return self.run_node(scenario.replace("out.detailsHiddenAtFirst=body.hidden;", links_js), "dashboard.js", read_only=True)
        seen = drawn(served)
        self.assertIn("An interrupted request needs attention", seen["needs"])
        self.assertIn(reason, seen["needs"])
        self.assertEqual([["Check Recent events on the Status page", "/status#card-events"]], seen["needsLinks"])
        old_style = drawn(served.replace("interrupted:true,", "").replace("An interrupted request needs attention", "Intent i-demo-1 needs attention"))
        self.assertEqual([], old_style["needsLinks"])  # the old title without the marker is any other generic item
        self.assertIn(FALLBACK_LINE, old_style["needs"])
        with_task = drawn(served.replace("interrupted:true,", "interrupted:true,task_id:'T-77',"))
        self.assertEqual([["T-77", "/status#task=T-77"], ["Check Recent events on the Status page", "/status#card-events"]], with_task["needsLinks"])
        self.assertEqual([["Check Recent events on the Status page", "/status#card-events"]], seen["needsLinks"])  # no task field: no id is shown
        self.assertNotIn("T-77", seen["needs"])
        bad_task = drawn(served.replace("interrupted:true,", "interrupted:true,task_id:'a b/../c',"))
        self.assertEqual([["Check Recent events on the Status page", "/status#card-events"]], bad_task["needsLinks"])
        other = self.run_node(DASHBOARD.replace("'/api/v1/attention':{items:[item]}", "'/api/v1/attention':{items:[{kind:'OTHER',subject:'runner-1',title:'Runner runner-1 needs attention',state:'BLOCKED',facts:[{label:'What',value:'It stopped.'}],evidence:[],choices:[],command:'forgecommand status'}]}").replace(
            "out.detailsHiddenAtFirst=body.hidden;", "out.needsLinks=all(ids['needs-you'],n=>n.tag==='a').map(n=>n.textContent);out.detailsHiddenAtFirst=body.hidden;"), "dashboard.js", read_only=True)
        self.assertEqual([], other["needsLinks"])  # another generic item gets no such link
        self.assertNotIn(FALLBACK_LINE, seen["needs"])  # the reason already says what to do, so the line about a change on the workstation is not shown
        self.assertIn("For reference, the command on the workstation: forgecommand status", seen["needs"])
        self.assertIn(FALLBACK_LINE, other["needs"])  # another generic item keeps it
    def needs_text(self, served: str) -> str:
        scenario = DASHBOARD.replace("'/api/v1/attention':{items:[item]}", "'/api/v1/attention':{items:[" + served + "]}")
        return self.run_node(scenario, "dashboard.js", read_only=True)["needs"]

    def test_an_ended_task_or_a_diverged_publication_with_no_choice_does_not_claim_it_needs_a_change_on_the_workstation(self) -> None:
        ended = ("{kind:'OTHER',subject:'T-4',task_id:'T-4',title:'Task T-4 ended and needs a look',state:'NEEDS_OPERATOR_ACTION',"
                 "facts:[{label:'What you can do',value:'The task has ended and nothing can be restarted from here.'}],evidence:[],choices:[],command:'forgecommand task show T-4'}")
        publication = ("{kind:'PUBLICATION',subject:'p-1',title:'Publication p-1 is waiting for you',state:'FAILED',"
                       "facts:[{label:'Where it stands',value:'The remote shows a different commit than the one approved.'}],evidence:[],choices:[],command:'forgecommand publication status p-1'}")
        for served in (ended, publication):
            text = self.needs_text(served)
            self.assertNotIn(FALLBACK_LINE, text)
            self.assertIn("For reference, the command on the workstation: forgecommand", text)
        task_less = ("{kind:'OTHER',subject:'runner-1',title:'Runner runner-1 needs attention',state:'BLOCKED',facts:[{label:'What',value:'It stopped.'}],evidence:[],choices:[],command:'forgecommand status'}")
        self.assertIn(FALLBACK_LINE, self.needs_text(task_less))


if __name__ == "__main__":
    unittest.main()
