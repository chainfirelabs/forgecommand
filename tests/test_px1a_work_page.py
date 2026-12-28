"""PX-1a: the Work page offers Try again and Set aside on a security assessment step that ended without a result, and Pause or Resume on the chosen repository (operators only)."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from forgecommand.intents import DASHBOARD_ACTIONS
from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const can=level=>({read:true,edit:level!=='read',review:level==='review'||level==='approve',approve:level==='approve'});
const step=(position,stoppable,state)=>({position:position,connection:'scanner',profile:'quick',target:'staging',state:state,words:'running at the assessment service',counts:null,stoppable:stoppable});
const view=level=>({request_id:'rq-aaaaaaaaaaaaaaaa',created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,
  questions:null,answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  text:'Add the feature',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,
  access:{level:level,mine:true,shared:false,can:can(level)},
  tasks:[{task_id:'T-1',title:'Do it',state:'VERIFIED',state_label:'Being checked',age_seconds:5,can_cancel:false,waiting:null,
    assessments:[step(0,false,'error'),step(1,false,'passed'),step(2,false,'error')]}]});
const routes=(level,actions)=>({
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'alice-phone',scopes:['read'],actions:actions,account:{name:'Alice',role:'operator',state:'active'},accounts_in_use:true,admin:false,device:'the phone'},
 '/api/v1/requests':{requests:[view(level)]},'/api/v1/attention':{items:[]},'/api/v1/repositories':{data:[{repository_id:'example/project',paused:process.argv[4]==='1'?1:0}]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{task_id:'T-1',repository_id:'example/project',paused:0,attempt_id:'a-1',position:null}},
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
  const labels=['Try again','Set aside'];
  const out={};
  for(const label of labels){out[label]=buttons(ids.requests).filter(b=>b.textContent===label).length;}
  const pick=process.argv[5];
  if(pick&&pick!=='repo'){
    const found=buttons(ids.requests).filter(b=>b.textContent===pick);
    found[found.length-1].click();await sleep(150);
    out.intro=ids['sheet-intro'].textContent;out.reasonShown=ids['sheet-reason-wrap'].hidden===false;
    out.read=fetched.filter(u=>u.startsWith('/api/v1/intents/precondition'));
    ids['sheet-confirm'].click();await sleep(150);
    out.sentWithoutReason=posts.length;
    if(pick==='Set aside'){ids['sheet-reason'].value='The scanner host was down for maintenance.';ids['sheet-confirm'].click();await sleep(150);}
    out.sent=posts.slice();
  }
  if(pick==='repo'){
    await sleep(100);ids['work-repository'].value='example/project';(ids['work-repository'].listeners.change||[]).forEach(f=>f({}));await sleep(150);
    const box=ids['work-repository-pause'];out.hidden=box.hidden;out.buttons=buttons(box).map(b=>b.textContent);
    if(out.buttons.length){buttons(box)[0].click();await sleep(150);ids['sheet-confirm'].click();await sleep(150);out.sent=posts.slice();out.read=fetched.filter(u=>u.startsWith('/api/v1/intents/precondition'));}
  }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


def run(case: unittest.TestCase, level: str, actions: list[str], paused: str = "0", pick: str = "") -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "dashboard.js"), level, json.dumps(actions), paused, pick], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class Px1aTests(unittest.TestCase):
    def test_the_four_intents_are_offered_by_the_dashboard(self) -> None:
        for name in ("repository.pause", "repository.resume", "assessments.retry", "assessments.waive"):
            self.assertIn(name, DASHBOARD_ACTIONS)

    def test_try_again_and_set_aside_are_on_each_step_that_ended_without_a_result_only(self) -> None:
        seen = run(self, "approve", ["assessments.retry", "assessments.waive"])
        self.assertEqual({"Try again": 2, "Set aside": 2}, {k: seen[k] for k in ("Try again", "Set aside")})

    def test_the_levels_and_the_session_gate_each_button(self) -> None:
        seen = run(self, "edit", ["assessments.retry", "assessments.waive"])
        self.assertEqual((2, 0), (seen["Try again"], seen["Set aside"]), "retry needs edit; setting aside needs approve")
        seen = run(self, "read", ["assessments.retry", "assessments.waive"])
        self.assertEqual((0, 0), (seen["Try again"], seen["Set aside"]))
        seen = run(self, "approve", ["task.cancel"])
        self.assertEqual((0, 0), (seen["Try again"], seen["Set aside"]))

    def test_try_again_reads_with_the_position_and_sends_it_with_the_digest(self) -> None:
        seen = run(self, "edit", ["assessments.retry"], pick="Try again")
        self.assertIn("type=assessments.retry", seen["read"][0])
        self.assertIn("position=3", seen["read"][0])
        self.assertEqual(1, len(seen["sent"]))
        self.assertEqual({"position": 3}, seen["sent"][0]["params"])
        self.assertEqual("f" * 64, seen["sent"][0]["precondition_digest"])

    def test_set_aside_needs_a_reason_and_sends_it(self) -> None:
        seen = run(self, "approve", ["assessments.waive"], pick="Set aside")
        self.assertEqual(0, seen["sentWithoutReason"], "no reason, nothing sent (the controller checks the 10 to 300 characters)")
        self.assertIn("type=assessments.waive", seen["read"][0])
        self.assertEqual(1, len(seen["sent"]))
        self.assertEqual({"position": 3, "reason": "The scanner host was down for maintenance."}, seen["sent"][0]["params"])
        self.assertEqual("assessments.waive", seen["sent"][0]["intent_type"])

    def test_pause_is_offered_when_running_and_resume_when_paused_and_only_with_the_right(self) -> None:
        seen = run(self, "edit", ["work.submit", "repository.pause", "repository.resume"], "0", "repo")
        self.assertEqual(["Pause this repository"], seen["buttons"])
        self.assertEqual("repository.pause", seen["sent"][0]["intent_type"])
        self.assertEqual("example/project", seen["sent"][0]["target"])
        self.assertIn("type=repository.pause", seen["read"][0])
        seen = run(self, "edit", ["work.submit", "repository.pause", "repository.resume"], "1", "repo")
        self.assertEqual(["Resume this repository"], seen["buttons"])
        self.assertEqual("repository.resume", seen["sent"][0]["intent_type"])
        seen = run(self, "edit", ["work.submit"], "0", "repo")
        self.assertEqual([], seen["buttons"], "an account that is not an operator is not offered the control")


if __name__ == "__main__":
    unittest.main()
