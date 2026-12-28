"""Stage 18a (D-037): the Work page's live activity panel for a running step, run under node against the tiny fake DOM and a fake controller.

The controller keeps and redacts the feed (see test_activity.py).  Here the page is checked to show a running step's activity in plain words as it arrives, to say that it is the
agent's own unverified account, to offer the existing steer, interrupt and cancel actions beside it, to stop asking when the step is over or the feed is not available, and to
type nothing into the running step.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.script_rules import fetch_targets, page_script, post_destinations
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def run_node(case: unittest.TestCase, scenario: str, script: str = "dashboard.js") -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


PRELUDE = FAKE_DOM + r"""
const RID='rq-0123456789abcdef',ATTEMPT='attempt-0123';
const event=(seq,type,body)=>({seq,type,recorded_at:'2026-10-13T10:00:00+00:00',body});
const history=[
 event(1,'message',{text:'I will read the config first.'}),
 event(2,'command_started',{command_id:'t-1',command:'python3 -m unittest discover -s tests -q'}),
 event(3,'command_finished',{command_id:'t-1',exit_code:1,output_sha256:'d'.repeat(64),output_bytes:2048,truncated:false}),
 event(4,'check_result',{command:'python3 -m unittest discover -s tests -q',exit_code:1,output_sha256:'d'.repeat(64)}),
 event(5,'file_changed',{path:'/workspace/src/app.py'}),
];
const later=[event(6,'check_result',{command:'python3 -m unittest discover -s tests -q',exit_code:0,output_sha256:'e'.repeat(64)}),event(7,'truncated',{reason:'event limit'})];
let running=true;
const task=()=>({task_id:'T-1',attempt_id:running?ATTEMPT:null,title:'Add the feature',state:running?'RUNNING':'HUMAN_APPROVAL_REQUIRED',state_label:running?'Being worked on':'Ready for your review',age_seconds:30,can_cancel:true,running:running,waiting:null,step:1,step_count:1});
const view=()=>({request_id:RID,created_at:'2026-10-13T10:00:00+00:00',age_seconds:75,server_time:'2026-10-13T10:01:15+00:00',risk:'LOW',repository_id:null,new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:true,can_switch:false,switch_to:'QUESTION',review:null,result:null,next_steps:[],needs_choice:null,kind_source:'operator',sort_reason:null,
  text:'Add the feature',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',can_direct:true,can_interrupt:true,tasks:[task()]});
let activityCalls=[];let activityStatus=200;let served=0;
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:['work.submit','request.direction','task.cancel','request.cancel']},
 '/api/v1/requests':()=>({requests:[view()]}),
 '/api/v1/attention':{items:[]},
 '/api/v1/repositories':{data:[{repository_id:'example/forgecommand'}]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'WORKING',directions:0}},
 '/api/v1/attempts/':url=>{activityCalls.push(url);
   const after=Number((url.match(/after=(\d+)/)||[0,0])[1]);
   const pool=served>=1?history.concat(later):history;
   if(url.includes('/activity?')){served+=1;}
   return {events:pool.filter(e=>e.seq>after),next_after:pool.length,running:running,truncated:pool.length>7,event_count:pool.length};},
};
"""

PANEL = PRELUDE + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(300);
  const out={};
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const panel=all(card,n=>n.className==='activity-panel')[0];
  out.hasPanel=!!panel;
  out.heading=panel?all(panel,n=>n.tag==='h4').map(n=>n.textContent):[];
  out.notVerified=panel?panel.textContent.includes('not checked'):false;
  out.firstText=panel?panel.textContent:'';
  out.labels=buttons(card).map(b=>b.textContent);
  await sleep(2400);
  const again=all(ids.requests,n=>n.className.includes('request-card'))[0];
  out.laterText=all(again,n=>n.className==='activity-panel')[0].textContent;
  out.firstUrl=activityCalls[0];out.secondUrl=activityCalls[1];
  // interrupt: opens the direction sheet with "stop it now" ticked
  const nowBox=doc.getElementById('direction-now');nowBox.checked=false;nowBox.disabled=false;
  labelled(card,'Interrupt and redirect').click();await sleep(80);
  out.interruptTicked=nowBox.checked===true;out.sheetHidden=doc.getElementById('direction-sheet').hidden;
  // the step ends: the polling stops
  running=false;
  await sleep(2400);
  const callsAfterEnd=activityCalls.length;
  await sleep(2600);
  out.stoppedAfterEnd=activityCalls.length===callsAfterEnd;
  out.panelGone=all(ids.requests,n=>n.className==='activity-panel').length===0;
  out.posts=posts.length;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

DIRECTION_RESET = PRELUDE + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(300);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const nowBox=doc.getElementById('direction-now');nowBox.checked=false;nowBox.disabled=false;
  labelled(card,'Interrupt and redirect').click();await sleep(80);
  const ticked=nowBox.checked===true;
  doc.getElementById('direction-cancel').click();await sleep(40);
  const again=all(ids.requests,n=>n.className.includes('request-card'))[0];
  labelled(again,'Add direction').click();await sleep(80);
  console.log(JSON.stringify({ticked:ticked,tickedAfterPlainAdd:nowBox.checked===true,sheetOpen:doc.getElementById('direction-sheet').hidden===false}));
  process.exit(0);
})();
"""

NOT_AVAILABLE = PRELUDE + r"""
(async()=>{
  const without=Object.assign({},routes);delete without['/api/v1/attempts/'];   // the controller answers 404: the feed is not available to this reader
  run(process.argv[1],'/dashboard',without);
  await sleep(300);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={text:all(card,n=>n.className==='activity-panel')[0].textContent,labels:buttons(card).map(b=>b.textContent)};
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


class ActivityPanelTests(unittest.TestCase):
    def test_a_running_step_shows_its_activity_in_words_with_the_existing_actions_beside_it(self) -> None:
        out = run_node(self, PANEL)
        self.assertTrue(out["hasPanel"])
        self.assertEqual(["What this step is doing"], out["heading"])
        self.assertTrue(out["notVerified"], "the panel says the account is the agent's own and not checked")
        first = out["firstText"]
        for words in ("The agent said", "I will read the config first.", "Started a command", "python3 -m unittest discover -s tests -q", "A command finished", "exit code 1",
                      "A check did not pass (exit code 1)", "Changed a file", "/workspace/src/app.py"):
            self.assertIn(words, first)
        self.assertNotIn("d" * 64, first, "an output digest is not shown")
        self.assertEqual(["Add direction", "Interrupt and redirect", "Cancel the task", "Add direction", "Cancel"], [item for item in out["labels"] if item in {"Add direction", "Interrupt and redirect", "Cancel the task", "Cancel"}])
        self.assertIn("A check passed", out["laterText"], "events that arrive later are added")
        self.assertIn("Older activity is not shown", out["laterText"])
        self.assertIn("after=0", out["firstUrl"])
        self.assertIn("after=5", out["secondUrl"], "the page asks only for what it has not seen")
        self.assertTrue(out["interruptTicked"] and not out["sheetHidden"], "interrupting opens the direction sheet with stop-now chosen; nothing is typed into the running step")
        self.assertTrue(out["stoppedAfterEnd"], "polling stops when the step is over")
        self.assertTrue(out["panelGone"])
        self.assertEqual(0, out["posts"], "opening the panel and the sheet sends nothing")

    def test_add_direction_never_inherits_the_interrupt_choice_of_an_earlier_sheet(self) -> None:
        """S-ACT4: the stop-now box ticked by "Interrupt and redirect" is cleared whenever the sheet is opened again."""
        out = run_node(self, DIRECTION_RESET)
        self.assertTrue(out["ticked"], "interrupting does tick it")
        self.assertTrue(out["sheetOpen"])
        self.assertFalse(out["tickedAfterPlainAdd"], "a later plain Add direction does not interrupt the step")

    def test_a_feed_that_is_not_available_is_said_plainly_and_the_step_still_shows(self) -> None:
        out = run_node(self, NOT_AVAILABLE)
        self.assertIn("The live view is not available for this step.", out["text"])
        self.assertIn("Cancel the task", out["labels"])

    def test_the_page_only_reads_the_feed_and_never_posts_to_it(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual({"/api/v1/attempts/"}, set(re.findall(r"'(/api/v1/attempts/)'", js)))
        for forbidden in ("EventSource", "WebSocket", "innerHTML"):
            self.assertNotIn(forbidden, page_script(js))
        self.assertEqual({"/api/v1/intents", "/api/v1/documents", "/api/v1/step-up"}, post_destinations(js), "no new POST: the panel reads only")      # (intent door, documents upload, and PX-1i-2's step-up for Finalize this result)
        self.assertEqual(["/api/v1/documents", "/api/v1/intents", "/api/v1/step-up", "var:path"], fetch_targets(js), "no other fetch: the panel reads through apiGet")

    def test_polling_is_visible_only_bounded_and_backs_off(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("Math.min(30000,FEED_POLL_MS", js)
        self.assertIn("pageHidden()", js)
        self.assertIn("resumeFeeds", js)
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".activity-panel{", css)
        self.assertIn("max-block-size:16rem", css)


if __name__ == "__main__":
    unittest.main()
