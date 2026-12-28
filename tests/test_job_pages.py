"""Stage 17b.1 (D-027, D-028, D-038): the pages for jobs, run under node against a tiny fake DOM.

* The Status page's Jobs panel: each job's list with the state of every entry, which one is in use and when a qualification ends; shown only to a device that may change the lists;
  a change is previewed, sent bound to the preview's digest and to the settings version shown, and blocked changes cannot be confirmed.
* The Admin page's Models section: connections with the jobs that use them and never a program path; no field for one; every change goes through a preview.
* The review page: the approval recommender's advice under its label, as text, beside the same Approve and Reject buttons.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.script_rules import page_script
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node as run_admin
from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.test_status_pages import SHELL_DOM


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


JOBS = r"""
const entry=(position,id,label,over)=>Object.assign({position:position,connection_id:id,label:label,kind:'codex-cli',cloud:true,state:'QUALIFIED',words:'qualified for the planner job',usable:true,expires_at:'2026-11-08T10:00:00+00:00',days_left:20,expiring:false,in_use:false},over||{});
const job=(name,title,does,entries,over)=>Object.assign({job:name,title:title,does:does,assigned:entries.length>0,entries:entries,in_use:entries.findIndex(e=>e.in_use),usable:entries.some(e=>e.in_use),work_waiting:false,
  list_words:entries.length?entries.map(e=>e.label+' ('+e.connection_id+')').join(' → ')+', then a person':'nobody assigned (a person)'},over||{});
const JOBLISTS=(over)=>({schema_version:'1.0',jobs:Object.assign({settings_version:7,readable:true,cloud_state:'on',max_entries:5,
  connections:[{id:'tool-one',kind:'codex-cli',label:'Tool one',model:'example-model'},{id:'tool-two',kind:'codex-cli',label:'Tool two',model:'second-model'},{id:'local-one',kind:'local-model',label:'Local one',endpoint_id:'endpoint-1'}],
  running:[],last:[{connection_id:'tool-two',job:'planner',words:'Not qualified: plan-a-small-change: the reply was not a valid plan'}],
  jobs:[job('planner','Planner','plan requests',[entry(0,'tool-one','Tool one',{in_use:true}),entry(1,'tool-two','Tool two',{state:'NOT_QUALIFIED',usable:false,expires_at:null,days_left:null,words:'it has not been qualified for the planner job (forgecommand jobs qualify tool-two planner)'})]),
        job('reviewer','Reviewer','review changed work',[]),job('approval_recommender','Approval advice','advise on approvals',[]),job('answerer','Answerer','answer questions and sort requests',[],{work_waiting:true})]},over||{})});
const OPERATOR=['jobs.assign','jobs.qualify'];
function jboot(actions,jobs){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  const routes={'/api/v1/session':SESSION(actions),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},'/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
    '/api/v1/admin/preview':(url)=>{previews.push(decodeURIComponent(url));return response(200,PREVIEWBODY());}};
  if(jobs!==null)routes['/api/v1/job-lists']=jobs;
  routes['/api/v1/fleet']={data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}};
  return boot(['SHELL','STATUS'],'/status',routes);
}
const previews=[];
let PREVIEWBODY=()=>({schema_version:'1.0',intent_type:'jobs.assign',target:'planner',precondition_digest:'a'.repeat(64),preview:{title:'Set the planner list',changes:['Planner: the list changes.','  Now:   Tool one (tool-one), then a person','  After: Tool one (tool-one) → Local one (local-one), then a person'],warnings:[],blocked:null,ends_your_session:false,confirm_label:'Change the list'}});
const E=id=>doc.getElementById(id);
const labels=node=>buttons(node).map(b=>b.textContent);
const selects=()=>all(ids['jobs-sheet-fields'],n=>n.tag==='select');
"""

PANEL = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  jboot(OPERATOR,JOBLISTS());await sleep(400);
  out.hidden=E('jobs-panel').hidden;out.text=E('jobs').textContent;out.buttons=labels(E('jobs'));
  // change the planner list: choose two entries, see what would change, confirm
  labelled(E('jobs'),'Change the list').click();await sleep(30);
  out.sheetTitle=E('jobs-sheet-title').textContent;out.selectCount=selects().length;out.optionLabels=selects()[0].kids.map(k=>k.textContent);out.confirmBefore=E('jobs-confirm').disabled;
  selects()[0].value='tool-one';selects()[1].value='local-one';
  E('jobs-review').click();await sleep(60);
  out.previewUrl=previews[0]||'';out.body=E('jobs-sheet-body').textContent;out.confirmAfter=E('jobs-confirm').disabled;out.confirmLabel=E('jobs-confirm').textContent;
  E('jobs-confirm').click();await sleep(80);
  out.post=posts[0]||null;out.closed=E('jobs-sheet').hidden;out.message=E('jobs-message').textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

WORKER_ROLES = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  jboot(OPERATOR,JOBLISTS());await sleep(400);
  const note=all(E('jobs'),n=>n.dataset&&n.dataset.workerRoles==='true');
  out.notes=note.length;out.text=note.length?note[0].textContent:'';
  const link=note.length?all(note[0],n=>n.tag==='a')[0]:null;
  out.href=link?link.attrs.href:null;out.linkText=link?link.textContent:null;
  let clicked=true;try{if(link)link.click();}catch(error){clicked=false;}
  out.clicked=clicked;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

BLOCKED = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  jboot(OPERATOR,JOBLISTS());await sleep(400);
  PREVIEWBODY=()=>({schema_version:'1.0',precondition_digest:'a'.repeat(64),preview:{title:'Set the planner list',changes:['Nothing would change.'],warnings:[],blocked:'tool-two: it has not been qualified. To use it, qualify it with: forgecommand jobs qualify tool-two planner',confirm_label:'Change the list'}});
  labelled(E('jobs'),'Change the list').click();await sleep(30);
  selects()[0].value='tool-two';E('jobs-review').click();await sleep(60);
  out.body=E('jobs-sheet-body').textContent;out.confirmDisabled=E('jobs-confirm').disabled;
  E('jobs-confirm').click();await sleep(40);out.posts=posts.length;
  // Cancel sends nothing and closes
  E('jobs-cancel').click();await sleep(20);out.cancelPosts=posts.length;out.closed=E('jobs-sheet').hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

QUALIFY = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  jboot(OPERATOR,JOBLISTS());await sleep(400);
  labelled(E('jobs'),'Qualify tool-two').click();await sleep(40);
  out.title=E('jobs-sheet-title').textContent;out.body=E('jobs-sheet-body').textContent;out.reviewHidden=E('jobs-review').hidden;
  await sleep(60);E('jobs-confirm').click();await sleep(80);
  out.post=posts[0]||null;out.message=E('jobs-message').textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

NOT_ALLOWED = SHELL_DOM + JOBS + r"""
(async()=>{
  const out={};
  jboot([],JOBLISTS());await sleep(400);
  out.reader={asked:fetches.some(f=>f.url.includes('job-lists'))};
  jboot(OPERATOR,{schema_version:'1.0',jobs:null});await sleep(400);
  out.noPanel={hidden:E('jobs-panel').hidden};
  jboot(OPERATOR,null);await sleep(400);
  out.oldServer={hidden:E('jobs-panel').hidden,state:E('state').textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def run_status(test: unittest.TestCase, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        test.skipTest("node is not installed")
    body = scenario.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
    done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60)
    test.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class JobsPanelTests(unittest.TestCase):
    def test_the_panel_shows_each_job_its_entries_and_which_one_is_in_use(self) -> None:
        seen = run_status(self, PANEL)
        self.assertFalse(seen["hidden"])
        for words in ("Planner: plan requests", "1. Tool one (tool-one): in use.", "2. Tool two (tool-two): not used now.", "forgecommand jobs qualify tool-two planner",
                      "Its qualification ends 2026-11-08", "nobody assigned", "Work is waiting for this job.", "Not qualified: plan-a-small-change"):
            self.assertIn(words, seen["text"])
        self.assertEqual(4, seen["buttons"].count("Change the list"))
        self.assertEqual(["Qualify tool-two"], [label for label in seen["buttons"] if label.startswith("Qualify")])      # only an entry that cannot be used now, and only for a tool

    def test_the_card_says_the_other_roles_are_worker_roles_and_links_to_the_active_fleet_card(self) -> None:
        seen = run_status(self, WORKER_ROLES)
        self.assertEqual(1, seen["notes"])
        self.assertIn("This card holds only the four jobs", seen["text"])
        self.assertIn("worker roles, done by the model servers of the Active Fleet", seen["text"])
        self.assertEqual("#card-fleet", seen["href"])
        self.assertEqual("Open the Active Fleet card", seen["linkText"])
        self.assertTrue(seen["clicked"])

    def test_a_change_is_previewed_and_sent_bound_to_the_digest_and_the_settings_version_looked_at(self) -> None:
        seen = run_status(self, PANEL)
        self.assertEqual("Set the planner list", seen["sheetTitle"])
        self.assertEqual(5, seen["selectCount"])                                           # at most five entries
        self.assertEqual(["(none)", "Tool one (tool-one)", "Tool two (tool-two)", "Local one (local-one)"], seen["optionLabels"])
        self.assertTrue(seen["confirmBefore"])                                            # nothing can be confirmed before the controller says what would change
        self.assertIn("type=jobs.assign&target=planner", seen["previewUrl"])
        self.assertIn('"entries":["tool-one","local-one"]', seen["previewUrl"])
        self.assertIn('"based_on":7', seen["previewUrl"])
        self.assertIn("After: Tool one (tool-one) → Local one (local-one)", seen["body"])
        self.assertEqual((False, "Change the list"), (seen["confirmAfter"], seen["confirmLabel"]))
        post = seen["post"]
        self.assertEqual(("jobs.assign", "planner", "a" * 64), (post["intent_type"], post["target"], post["precondition_digest"]))
        self.assertEqual({"entries": ["tool-one", "local-one"], "based_on": 7}, post["params"])
        self.assertTrue(seen["closed"])
        self.assertIn("planner list is changed", seen["message"])

    def test_a_blocked_change_says_why_and_cannot_be_confirmed(self) -> None:
        seen = run_status(self, BLOCKED)
        self.assertIn("forgecommand jobs qualify tool-two planner", seen["body"])
        self.assertTrue(seen["confirmDisabled"])
        self.assertEqual(0, seen["posts"])
        self.assertEqual((0, True), (seen["cancelPosts"], seen["closed"]))

    def test_qualifying_a_tool_is_confirmed_once_and_runs_in_the_background(self) -> None:
        seen = run_status(self, QUALIFY)
        self.assertEqual("Qualify tool-two for the planner job", seen["title"])
        post = seen["post"]
        self.assertEqual(("jobs.qualify", "tool-two", {"job": "planner"}), (post["intent_type"], post["target"], post["params"]))
        self.assertIn("The result appears here", seen["message"])

    def test_a_device_that_may_not_change_the_lists_sees_no_panel_and_asks_for_nothing(self) -> None:
        seen = run_status(self, NOT_ALLOWED)
        self.assertEqual({"asked": False}, seen["reader"])                                  # a device that may not act never asks for the lists
        self.assertTrue(seen["noPanel"]["hidden"])                                         # the controller says no panel for this person
        self.assertTrue(seen["oldServer"]["hidden"])                                       # an older controller without the route: the page still loads

    def test_the_script_names_only_the_two_job_intents_and_shows_model_text_as_text(self) -> None:
        js = (TEMPLATES / "status.js").read_text()
        self.assertEqual(["jobs.assign", "jobs.qualify"], sorted(set(re.findall(r"intent:'(jobs\.[a-z_]+)'", js))))
        self.assertNotIn("method:'POST'", js)
        self.assertNotIn("executable", js)
        for forbidden in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie"):
            self.assertNotIn(forbidden, page_script(js), forbidden)


MODELS = r"""
const MODELS=(over)=>Object.assign({version:5,readable:true,problem:null,max_connections:20,changed_at:null,changed_by:null,
  connections:[{id:'tool-one',kind:'codex-cli',label:'Tool one',model:'example-model',effort:'high',description:'Tool one (tool-one): an agent command-line tool (codex-cli), model example-model, effort high, program found on the controller\'s PATH; a cloud route',cloud_route:true,used_by:['Reviewer'],job_use:{in_use:['Reviewer'],fallback:[],first_not_usable:[]},program_set:true},
    {id:'local-one',kind:'local-model',label:'Local one',endpoint_id:'endpoint-1',description:'Local one (local-one): a local model, Fleet endpoint endpoint-1',cloud_route:false,used_by:[],program_set:false}],
  kinds:[{kind:'local-model',words:'A local model',cloud_route:false,efforts:[]},{kind:'codex-cli',words:'An agent command-line tool (codex-cli): a cloud route',cloud_route:true,efforts:['low','high']}],
  endpoints:[{endpoint_id:'endpoint-1',model_identity:'example/model-a',roles:['planner']}],executable_words:'The program a connection runs is set at the workstation command line (forgecommand models add or change, with --executable).'},over||{});
const withModels=(over)=>Object.assign({},OVERVIEW,{mode:'token',cloud:null,models:MODELS(over)});
const PREVIEWED=(title,changes,blocked)=>PREVIEW(title,changes,{blocked:blocked||null,confirm_label:'Confirm'});
"""


class ModelsSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_admin(self, ADMIN_NODE + MODELS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_connections_are_listed_with_their_jobs_and_never_a_program_path(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withModels()});
          await sleep(120);
          out.text=said_('models');out.buttons=labels_('models');out.top={local:E('models-add-local').hidden,tool:E('models-add-tool').hidden};
          function labels_(id){return buttons(ids[id]).map(b=>b.textContent);}
        """)
        text = seen["text"]
        self.assertIn("Tool one (tool-one)", text)
        self.assertIn("In use for: Reviewer.", text)
        self.assertIn("No job uses it yet.", text)
        self.assertIn("Its program was set at the workstation command line.", text)
        self.assertIn("A fresh install has no connections at all.", text)
        self.assertIn("workstation command line", text)
        self.assertNotIn("/opt", text)
        self.assertEqual(["Change", "Remove", "Change", "Remove"], seen["buttons"])
        self.assertEqual({"local": False, "tool": False}, seen["top"])

    def test_adding_a_tool_is_previewed_and_sent_with_the_version_looked_at_and_no_program_field(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withModels(),
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEWED('Add the model connection tool-two',['Model connections: 2 connections → 3 connections']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{version:6}});}});
          await sleep(120);
          E('models-add-tool').click();await sleep(40);
          out.fieldLabels=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent);
          const inputs=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select');
          inputs.forEach(n=>{if(n.id==='admin-field-id')n.value='tool-two';if(n.id==='admin-field-model')n.value='second-model';if(n.id==='admin-field-kind')n.value='codex-cli';});
          E('admin-review').click();await sleep(80);
          out.confirmDisabled=E('admin-confirm').disabled;
          E('admin-confirm').click();await sleep(100);
        """)
        self.assertFalse(any("program" in label.lower() and "workstation" not in label.lower() for label in seen["fieldLabels"]))
        self.assertIn("type=admin.models.add&target=tool-two", seen["previewUrl"])
        self.assertIn('"based_on":5', seen["previewUrl"])
        self.assertNotIn("executable", seen["previewUrl"])
        self.assertFalse(seen["confirmDisabled"])
        sent = seen["sent"]
        self.assertEqual(("admin.models.add", "tool-two"), (sent["intent_type"], sent["target"]))
        self.assertEqual({"based_on": 5, "kind": "codex-cli", "model": "second-model"}, sent["params"])

    def test_removing_a_connection_is_previewed_and_a_blocked_one_cannot_be_confirmed(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withModels(),
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEWED('Remove the model connection tool-one',['Model connections: 2 connections → 1 connection'],'The connection tool-one is used by the reviewer list, so it cannot be removed.');}});
          await sleep(120);
          buttons(ids.models).filter(b=>b.textContent==='Remove')[0].click();await sleep(80);
          out.body=said_('admin-sheet-body');out.confirmDisabled=E('admin-confirm').disabled;out.title=said_('admin-sheet-title');
        """)
        self.assertEqual("Remove the connection tool-one", seen["title"])
        self.assertIn("type=admin.models.remove&target=tool-one", seen["previewUrl"])
        self.assertIn("used by the reviewer list", seen["body"])
        self.assertTrue(seen["confirmDisabled"])

    def test_an_older_controller_without_the_section_still_loads_the_page(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{cloud:null})});
          await sleep(120);
          out.text=said_('models');out.top=E('models-add-local').hidden;
        """)
        self.assertIn("not available", seen["text"])
        self.assertTrue(seen["top"])

    def test_the_script_has_no_program_field_and_names_the_three_model_intents(self) -> None:
        js = (TEMPLATES / "admin.js").read_text()
        self.assertEqual(["admin.models.add", "admin.models.change", "admin.models.remove"], sorted(set(re.findall(r"intent:'(admin\.models\.[a-z]+)'", js))))
        self.assertNotRegex(js, r"key:'executable'|executable:")


REVIEW = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const summary=(advice)=>({task_id:'T-2',goal:'Fix the bug',risk:'MEDIUM',attempt:1,attempts_allowed:3,branch:'task/T-2',files:[],files_total:0,files_truncated:false,checks:[],checks_total:0,review:null,
  advice:advice,worker_claim:null,notes:[],diff_available:false,candidate_sha:null,base_sha:null,verified:true});
const data=(advice)=>({request:{request_id:RID,text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'MEDIUM',repository_id:'local/notes',new_project:null,asked_by_name:'Alex',asked_from:'the phone',
    access:{level:'approve',mine:true,shared:false,can:{read:true,edit:true,review:true,approve:true}}},result:null,
  tasks:[{task_id:'T-2',title:'Fix it',state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',can_cancel:true,waiting:null,summary:summary(advice),
    choices:[{key:'a',label:'Approve',intent:'task.approve',effect:'Approves.',human_only:true},{key:'r',label:'Reject',intent:'task.reject',effect:'Rejects.'}],publication:null}],next_steps:[]});
async function show(advice){
  Object.keys(ids).forEach(k=>delete ids[k]);
  run(process.argv[1],'/review/'+RID,{'/api/v1/session':{principal_id:'alex-phone',scopes:['read'],actions:['task.approve','task.reject','task.cancel']},['/api/v1/requests/'+RID+'/review']:data(advice)});
  await sleep(150);
  return {text:ids.tasks.textContent,labels:buttons(ids.tasks).map(b=>b.textContent)};
}
(async()=>{
  const out={};
  out.advice=await show({status:'ADVICE',label:'Advice: a person decides',recommendation:'reject',recommendation_words:'Reject',reasons:['It subtracts <b>instead</b> of adding.'],risks_checked:['the changed files'],route:'tool-one',cloud_route:true,list_position:0,at:'2026-10-11T10:00:00+00:00',high_risk:false});
  out.high=await show({status:'ADVICE',label:'High risk: a person must decide',recommendation:'approve',recommendation_words:'Approve',reasons:['Looks right.'],risks_checked:[],route:'local-one',cloud_route:false,list_position:1,at:'t',high_risk:true});
  out.none=await show({status:'NONE',label:'Advice: a person decides',words:'No recommendation: no approval recommender is assigned.',at:'t'});
  out.absent=await show(null);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class AdviceOnTheCardTests(unittest.TestCase):
    def test_the_advice_is_shown_as_text_under_its_label_and_never_removes_a_button(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", REVIEW, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        seen = json.loads(done.stdout.strip().splitlines()[-1])
        advice = seen["advice"]["text"]
        for words in ("Advice: a person decides", "Reject, suggested by tool-one (a cloud connection)", "It subtracts <b>instead</b> of adding.", "the changed files"):
            self.assertIn(words, advice)                      # the markup in a model's words is characters, not a tag
        self.assertIn("High risk: a person must decide", seen["high"]["text"])
        self.assertIn("(a local model)", seen["high"]["text"])
        self.assertIn("No recommendation: no approval recommender is assigned.", seen["none"]["text"])
        self.assertNotIn("suggested by", seen["absent"]["text"])
        for name in ("advice", "high", "none", "absent"):
            self.assertIn("Approve", seen[name]["labels"], name)
            self.assertIn("Reject", seen[name]["labels"], name)

    def test_the_review_script_builds_the_advice_without_markup(self) -> None:
        js = (TEMPLATES / "review.js").read_text()
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
            self.assertNotIn(forbidden, page_script(js), forbidden)


if __name__ == "__main__":
    unittest.main()


ACK = SHELL_DOM + JOBS + r"""
const ROW=(over)=>({area:'controller',label:'Controller',state:'NEEDS_OPERATOR_ACTION',state_word:'Needs you',level:'red',sentence:'2 failed worker runtime(s) have not been acknowledged.',action:'Check the failed worker runs.',
  command:"forgecommand acknowledge-failures --reason 'x'",facts:Object.assign({unacknowledged_failures:2},over||{})});
const ACKHEALTH=(over)=>{const body=OKHEALTH({level:'red',headline:'1 area needs you.'});body.data.rows[0]=ROW(over);return body;};
function aboot(actions,health){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  return boot(['SHELL','STATUS'],'/status',{'/api/v1/session':SESSION(actions),'/api/v1/health-summary':health,'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},'/api/v1/intents/precondition':{precondition_digest:'e'.repeat(64),facts:{unacknowledged:2}},
    '/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},'/api/v1/job-lists':{schema_version:'1.0',jobs:null}});
}
const reasonBox=()=>all(ids['jobs-sheet-fields'],n=>n.tag==='textarea')[0];
const ackButtons=()=>labels(E('health-rows')).filter(l=>l==='Acknowledge the failed worker runs');
(async()=>{
  const out={};
  aboot(['runtime.acknowledge_failure'],ACKHEALTH());await sleep(400);
  out.allowed=ackButtons().length;out.text=E('health-rows').textContent;
  labelled(E('health-rows'),'Acknowledge the failed worker runs').click();await sleep(80);
  out.reason=reasonBox().value;out.body=E('jobs-sheet-body').textContent;out.confirmDisabled=E('jobs-confirm').disabled;
  reasonBox().value='Looked at each result';E('jobs-confirm').click();await sleep(80);
  out.post=posts[0]||null;out.closed=E('jobs-sheet').hidden;out.message=E('health-message').textContent;
  aboot([],ACKHEALTH());await sleep(400);out.denied=ackButtons().length;out.deniedText=E('health-rows').textContent;
  aboot(['runtime.acknowledge_failure'],ACKHEALTH({unacknowledged_failures:undefined}));await sleep(400);out.noFact=ackButtons().length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class AcknowledgeFailedRunsCardTests(unittest.TestCase):
    def test_the_controller_card_offers_the_acknowledge_button_only_with_the_permission_and_the_fact(self) -> None:
        seen = run_status(self, ACK)
        self.assertEqual(1, seen["allowed"])
        self.assertEqual(0, seen["denied"])
        self.assertEqual(0, seen["noFact"])
        self.assertIn("forgecommand acknowledge-failures", seen["deniedText"])      # the workstation command stays as the fallback
        self.assertIn("Or, on the workstation: forgecommand acknowledge-failures", seen["text"])       # beside the button it is the alternative
        self.assertNotIn("Or, on the workstation", seen["deniedText"])                                 # without the button it is not an 'or'
        self.assertIn("For reference, the command on the workstation: forgecommand acknowledge-failures", seen["deniedText"])

    def test_the_sheet_sends_the_existing_intent_for_all_with_the_reason_and_says_what_happened(self) -> None:
        seen = run_status(self, ACK)
        self.assertEqual("Failure reviewed; the preserved result was handled", seen["reason"])
        self.assertIn("2 → 0", seen["body"])
        self.assertFalse(seen["confirmDisabled"])
        post = seen["post"]
        self.assertEqual(("runtime.acknowledge_failure", "all", {"reason": "Looked at each result"}), (post["intent_type"], post["target"], post["params"]))
        self.assertEqual("e" * 64, post["precondition_digest"])
        self.assertTrue(seen["closed"])
        self.assertIn("Nothing was deleted", seen["message"])
