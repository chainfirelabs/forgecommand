"""FC-37.15e2: the Work page offers "Stop this run" on a security assessment step that can be stopped, only to a person who may stop it, and sends ``assessments.stop`` with the step's position."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const can=level=>({read:true,edit:level!=='read',review:level==='review'||level==='approve',approve:level==='approve'});
const step=(position,stoppable,state)=>({position:position,connection:'scanner',profile:'quick',target:'staging',state:state,words:'running at the assessment service',counts:null,stoppable:stoppable});
const view=level=>({request_id:'rq-aaaaaaaaaaaaaaaa',created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,
  questions:null,answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  text:'Add the feature',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,
  access:{level:level,mine:true,shared:false,can:can(level)},
  tasks:[{task_id:'T-1',title:'Do it',state:'VERIFIED',state_label:'Being checked',age_seconds:5,can_cancel:false,waiting:null,
    assessments:[step(0,true,'running'),step(1,false,'passed'),step(2,true,'running')]}]});
const routes=(level,actions)=>({
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'alice-phone',scopes:['read'],actions:actions,account:{name:'Alice',role:'operator',state:'active'},accounts_in_use:true,admin:false,device:'the phone'},
 '/api/v1/requests':{requests:[view(level)]},'/api/v1/attention':{items:[]},'/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{task_id:'T-1',attempt_id:'a-1',position:null,run_id:'run-1'}},
});
const fetched=[];
(async()=>{
  const level=process.argv[2];const actions=JSON.parse(process.argv[3]);
  const table=routes(level,actions);
  const source=fs.readFileSync(process.argv[1],'utf8');
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return response(200,{outcome:'SUCCEEDED',result:{}});}
    fetched.push(url);
    const key=Object.keys(table).find(k=>url===k||url.startsWith(k));
    return key?response(200,table[key]):response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,win('/dashboard'),fetchImpl,setTimeout,clearTimeout);
  await sleep(150);
  const stops=buttons(ids.requests).filter(b=>b.textContent==='Stop this run');
  const out={count:stops.length};
  if(stops.length){
    stops[stops.length-1].click();await sleep(150);
    out.intro=ids['sheet-intro'].textContent;
    out.read=fetched.filter(u=>u.startsWith('/api/v1/intents/precondition'));
    ids['sheet-confirm'].click();await sleep(150);
    out.sent=posts.filter(p=>p.intent_type==='assessments.stop');
  }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


def run(case: unittest.TestCase, level: str, actions: list[str]) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "dashboard.js"), level, json.dumps(actions)], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class StopButtonTests(unittest.TestCase):
    def test_the_button_is_on_each_stoppable_step_only_and_not_on_a_step_that_cannot_be_stopped(self) -> None:
        seen = run(self, "edit", ["assessments.stop"])
        self.assertEqual(2, seen["count"], "steps 1 and 3 can be stopped; step 2 cannot")

    def test_without_the_right_in_the_session_or_at_the_edit_level_there_is_no_button(self) -> None:
        self.assertEqual(0, run(self, "edit", ["task.cancel"])["count"])
        self.assertEqual(0, run(self, "read", ["assessments.stop"])["count"])

    def test_the_sheet_reads_the_state_with_the_position_says_what_follows_and_sends_the_stop_with_the_position(self) -> None:
        seen = run(self, "edit", ["assessments.stop"])
        self.assertEqual(1, len(seen["read"]))
        self.assertIn("type=assessments.stop", seen["read"][0])
        self.assertIn("target=T-1", seen["read"][0])
        self.assertIn("position=3", seen["read"][0], "the last button belongs to the third step, which a person counts from one")
        self.assertIn("shows as stopped at the controller's next check", seen["intro"])
        self.assertIn("held until a person retries the step or sets it aside", seen["intro"])
        self.assertEqual(1, len(seen["sent"]))
        self.assertEqual("T-1", seen["sent"][0]["target"])
        self.assertEqual({"position": 3}, seen["sent"][0]["params"])
        self.assertEqual("f" * 64, seen["sent"][0]["precondition_digest"])


if __name__ == "__main__":
    unittest.main()
