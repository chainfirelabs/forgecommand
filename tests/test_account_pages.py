"""Stage 17a.1 (D-033): the dashboard, review and Status pages under accounts, checked under node with a fake DOM.

The server enforces every rule; these tests check that the pages say who asked ("Asked by Alex from the phone"), mark shared work, hide the
buttons a reader's level does not allow, and show work they may not read only as "a task in a project not shared with you".
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.test_status_pages import SHELL_DOM

MARKER = "a task in a project not shared with you"


def run_node(case: unittest.TestCase, scenario: str, **replacements: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    body = scenario
    for key, value in replacements.items():
        body = body.replace(key, value)
    done = subprocess.run([node, "-e", body, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


DASHBOARD = FAKE_DOM + r"""
const ACTIONS=['work.submit','work.confirm','work.discard','request.cancel','request.switch_kind','request.clear','request.restore','request.clear_finished','task.cancel','task.retry','task.approve'];
const can=level=>({read:true,edit:level!=='read',review:level==='review'||level==='approve',approve:level==='approve'});
const base={created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,kind:'WORK',kind_label:'Planning as work'};
const plan=id=>({plan_id:id,plan_digest:'d'.repeat(64),request:'x',risk:'MEDIUM',expires_at:'2026-10-08T10:30:00+00:00',view:{repositories:['local/notes'],task_count:1,tasks:[{title:'Update docs',depends_on:[],writes:['docs/**'],checks:[]}],dispatch:'Starts the first task.'}});
const ready=(id,text,asker,from,level,shared)=>Object.assign({},base,{request_id:id,text:text,state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',can_cancel:true,can_switch:true,switch_to:'QUESTION',
  plan_id:'wp-'+id.slice(3),plan:plan('wp-'+id.slice(3)),asked_by:'p-'+asker,asked_by_name:asker,asked_from:from,access:{level:level,mine:!shared,shared:shared,can:can(level)}});
const working=(id,text,asker,from,level,shared)=>Object.assign({},base,{request_id:id,text:text,state:'WORKING',state_label:'Working',asked_by_name:asker,asked_from:from,asked_by:'p-'+asker,
  access:{level:level,mine:!shared,shared:shared,can:can(level)},tasks:[{task_id:'T-'+id.slice(3,8),title:'Do it',state:'RUNNING',state_label:'Being worked on',age_seconds:5,can_cancel:true,waiting:null}]});
const views=[
  ready('rq-aaaaaaaaaaaaaaaa','Mine to confirm','Alice','the phone','approve',false),
  ready('rq-bbbbbbbbbbbbbbbb','Read only plan','Bob','the laptop','read',true),
  ready('rq-cccccccccccccccc','Edit level plan','Bob','the laptop','edit',true),
  working('rq-dddddddddddddddd','Read only work','Bob','the laptop','read',true),
  working('rq-eeeeeeeeeeeeeeee','Edit level work','Bob','the laptop','edit',true),
  Object.assign({},base,{request_id:'rq-ffffffffffffffff',text:'Old server card',state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',can_cancel:true,plan_id:'wp-ffffffffffffffff',plan:plan('wp-ffffffffffffffff'),asked_by:'reader-phone'}),
];
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':SESSION_BODY,
 '/api/v1/requests':{requests:views},
 '/api/v1/attention':{items:[]},
 '/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
};
function run2(file,pathname,routes){   // like run(), but a route may answer with a whole response (a refusal) instead of a body
  const source=fs.readFileSync(file,'utf8');
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return response(200,{outcome:'SUCCEEDED',result:{}});}
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{});
    const value=typeof routes[key]==='function'?routes[key](url):routes[key];
    return value&&value.headers&&value.status?value:response(200,value);};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,win(pathname),fetchImpl,setTimeout,clearTimeout);
}
(async()=>{
  run2(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const cards=all(ids.requests,n=>n.className.includes('request-card'));
  const card=text_=>cards.find(c=>c.textContent.includes(text_));
  const out={count:cards.length,status:doc.getElementById('action-status').textContent,session:doc.getElementById('mode-note').textContent};
  ['Mine to confirm','Read only plan','Edit level plan','Read only work','Edit level work','Old server card'].forEach(name=>{const c=card(name);out[name]={labels:c?buttons(c).map(b=>b.textContent):null,text:c?c.textContent:''};});
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

SESSION_ACTING = "{principal_id:'alice-phone',scopes:['read'],actions:ACTIONS,account:{name:'Alice',role:'operator',state:'active'},accounts_in_use:true,admin:false,device:'the phone'}"
SESSION_DISABLED = "response(403,{error:'account_disabled',message:'The account Alice is disabled, so this device is refused. Nothing was changed.'})"

REVIEW = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const data={request:{request_id:RID,text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'MEDIUM',repository_id:'local/notes',new_project:null,
    asked_by_name:'Bob',asked_from:'the laptop',access:{level:'read',mine:false,shared:true,can:{read:true,edit:false,review:false,approve:false}}},
  result:null,tasks:[{task_id:'T-2',title:'Fix it',state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',can_cancel:false,waiting:null,summary:null,choices:[],publication:null}],next_steps:[]};
const routes={'/api/v1/session':{principal_id:'alice-phone',scopes:['read'],actions:['task.approve','task.reject','task.cancel']},['/api/v1/requests/'+RID+'/review']:data};
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  console.log(JSON.stringify({summary:ids.summary.textContent,labels:buttons(ids.tasks).map(b=>b.textContent)}));
  process.exit(0);
})();
"""


class DashboardUnderAccountsTests(unittest.TestCase):
    def scenario(self, session: str) -> dict:
        return run_node(self, DASHBOARD, SESSION_BODY=session)

    def test_a_card_says_who_asked_from_which_device_and_marks_shared_work(self) -> None:
        seen = self.scenario(SESSION_ACTING)
        self.assertEqual(6, seen["count"])
        mine = seen["Mine to confirm"]["text"]
        self.assertIn("Asked by Alice from the phone", mine)
        self.assertNotIn("Shared with you", mine)
        shared = seen["Read only plan"]["text"]
        self.assertIn("Asked by Bob from the laptop", shared)
        self.assertIn("Shared with you · you can see it", shared)
        self.assertIn("Shared with you · you can edit it", seen["Edit level plan"]["text"])
        self.assertIn("Asked from reader-phone", seen["Old server card"]["text"])   # a card from a server that does not know accounts reads as before

    def test_buttons_follow_the_level_and_the_server_is_never_asked_for_what_the_level_forbids(self) -> None:
        seen = self.scenario(SESSION_ACTING)
        self.assertEqual({"Confirm the plan", "Discard the plan", "Answer as a question instead", "Cancel"}, set(seen["Mine to confirm"]["labels"]))
        self.assertEqual([], seen["Read only plan"]["labels"])                     # read level: nothing to do
        self.assertEqual({"Discard the plan", "Answer as a question instead", "Cancel"}, set(seen["Edit level plan"]["labels"]))   # edit: not confirm
        self.assertNotIn("Cancel the task", seen["Read only work"]["labels"])
        self.assertNotIn("Cancel the task", " ".join(seen["Read only work"]["labels"]))
        self.assertIn("Cancel the task", seen["Edit level work"]["labels"])
        self.assertEqual({"Confirm the plan", "Discard the plan", "Cancel"}, set(seen["Old server card"]["labels"]) - {"Answer as a question instead"})

    def test_a_disabled_account_is_told_so_in_words(self) -> None:
        seen = self.scenario(SESSION_DISABLED)
        self.assertIn("The account Alice is disabled", seen["status"])
        self.assertIn("View only", seen["session"])


class ReviewUnderAccountsTests(unittest.TestCase):
    def test_the_review_page_says_who_asked_and_what_the_reader_may_do_and_offers_no_decision_it_does_not_allow(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", REVIEW, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        seen = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertIn("Asked byBob from the laptop", seen["summary"])
        self.assertIn("Shared with youYou can see it", seen["summary"])
        self.assertEqual([], [label for label in seen["labels"] if label in {"Approve", "Reject", "Cancel the task"}])


STATUS = SHELL_DOM + r"""
doc.documentElement=new Node_('html');
const ANON=title=>Object.assign({anonymous:true,title:'a task in a project not shared with you'},title||{});
const HEAD={fleet_id:'workstation-001',event_id:'e1',event_type:'ACTIVATED',manifest_digest:'a'.repeat(64),deployment_profile_id:'workstation',occurred_at:'2026-10-08T08:00:00+00:00',recorded_at:'2026-10-08T08:00:01+00:00',endpoints:[],required_suites:[]};
const CAPACITY={data:{running:[ANON({role:'implementation',capability_id:'cap-a',started_at:'2026-10-08T09:00:00+00:00',elapsed_seconds:125,state:'RUNNING'}),
    {worker_id:'w2',task_id:'T-MINE',display_name:'My own work',repository_id:'acme/second',attempt_number:1,role:'verification',capability_id:'cap-a',started_at:'2026-10-08T09:00:00+00:00',elapsed_seconds:30,state:'RUNNING'}],running_has_more:false,
  slots:{in_use:2,model_slots:4,worker_limit:2},recent_attempts:[ANON({completed_at:'2026-10-08T08:30:00+00:00'})]},meta:{}};
const SNAPSHOT={data:{work_counts:{QUEUED:2},active_tasks:[ANON({state:'READY',updated_at:'u'}),{task_id:'T-MINE',repository_id:'acme/second',state:'RUNNING',current_attempt:1,attempt_limit:3}],
  local_integration:[ANON({created_at:'c'})],publications:[ANON()]},meta:{collected_at:'t',audit_high_watermark:1}};
const TIMELINE={data:{events:[{audit_id:9,occurred_at:'2026-10-08T10:00:00+00:00',kind:'dispatch',kind_label:'Work and dispatch',sentence:'A worker started (a task in a project not shared with you).'}],has_more:false,kind:null,
  kinds:[{kind:'dispatch',label:'Work and dispatch'},{kind:'failure',label:'Failures and refusals'}]},meta:{}};
const WARN=OKHEALTH({level:'amber',headline:'1 area needs attention: Sign-ins.'});
WARN.data.rows.push({area:'sign_ins',label:'Sign-ins',state:'DEGRADED',state_word:'Needs attention soon',level:'amber',sentence:'Sign-in attempts from 198.51.100.9 keep failing (6 failed attempts in the last 10 minutes from 198.51.100.9).',
  action:'If these are your own devices, check each token.',command:null,facts:{addresses:[{address:'198.51.100.9',failures:6,waiting_seconds:30}]}});
(async()=>{
  const out={};
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':WARN,'/api/v1/capacity':CAPACITY,'/api/v1/timeline':TIMELINE,'/api/v1/fleet':{data:{activation_head:HEAD,activation_heads:[HEAD],qualifications:[]},meta:{}},
    '/api/v1/fleet-requalify':response(404,{}),'/api/v1/dashboard':SNAPSHOT});
  await sleep(150);
  win.ForgeCards.get('active').set(true);await sleep(80);
  out.running=ids.running.textContent;out.recent=ids.recent.textContent;out.active=ids.active.textContent;out.integration=ids.integration.textContent;out.publications=ids.publications.textContent;
  out.events=ids.events.textContent;out.health=ids['health-rows'].textContent;out.state=ids.state.textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class StatusUnderAccountsTests(unittest.TestCase):
    def test_work_the_reader_may_not_read_is_shown_only_as_a_shape_and_the_readers_own_work_is_shown_whole(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        body = STATUS.replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))).replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
        done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        seen = json.loads(done.stdout.strip().splitlines()[-1])
        for surface in ("running", "recent", "active", "integration", "publications"):
            self.assertIn(MARKER, seen[surface], surface)
            self.assertNotIn("undefined", seen[surface], surface)
        self.assertIn("My own work (attempt 1)", seen["running"])                  # the reader's own worker is named
        self.assertIn("implementation", seen["running"])                      # the capacity is still shown for the anonymous worker
        self.assertIn(f"A worker started ({MARKER}).", seen["events"])
        self.assertIn("Sign-ins", seen["health"])
        self.assertIn("198.51.100.9", seen["health"])
        self.assertIn("Addresses that keep failing", seen["health"])
        self.assertIn("6 failed attempts", seen["health"])


if __name__ == "__main__":
    unittest.main()
