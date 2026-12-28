"""Stage 17b.3b (D-041): the Work page and the review page for work across a group, run under node against the tiny fake DOM and a fake controller.

The controller decides everything (see test_group_work.py and test_group_views.py).  Here the pages are checked to offer the group only to someone who may use it, send the request
as work for the group with no repository, draw each repository's steps side by side with the set's state in words, and offer one pair of set decisions that send the digest they were
shown with.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def run_node(case: unittest.TestCase, scenario: str, script: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


DASHBOARD = FAKE_DOM + r"""
const RID='rq-0123456789abcdef',SET='set-0123456789abcdef',DIGEST='e'.repeat(64);
const MEMBERS=['acme/second','acme/third','example/forgecommand'];
const base={created_at:'2026-10-13T10:00:00+00:00',age_seconds:75,server_time:'2026-10-13T10:01:15+00:00',risk:'LOW',repository_id:null,new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',review:null,result:null,next_steps:[],needs_choice:null,kind_source:'operator',sort_reason:null};
const step=(id,repo,title,state,label)=>({task_id:id,repository_id:repo,title:title,state:state,state_label:label,age_seconds:30,can_cancel:false,waiting:null});
const groupView=(can)=>Object.assign({},base,{request_id:RID,text:'Rename the shared field in both services',state:'READY_FOR_REVIEW',state_label:'Ready for your review',kind:'WORK',kind_label:'Planning as work',
  group:{group_id:'example-group',members:MEMBERS},
  tasks:[step('T-A','acme/second','Update the second service','HUMAN_APPROVAL_REQUIRED','Ready for your review'),step('T-B','example/forgecommand','Update the first service','HUMAN_APPROVAL_REQUIRED','Ready for your review')],
  set:{set_id:SET,group_id:'example-group',state:'READY',state_label:'Ready: approve or reject the whole set',words:'All 2 step(s) in 2 repositories are ready.',round:1,set_digest:DIGEST,can:can,blocked:[],waiting:['T-A','T-B']},
  review:{available:true,url:'/review/'+RID},next_steps:['Open the review page, read what changed in every repository, then approve or reject the whole set: it is decided together.']});
const planView=Object.assign({},base,{request_id:'rq-bbbbbbbbbbbbbbbb',text:'Rename it',state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',kind:'WORK',kind_label:'Planning as work',can_cancel:true,plan_id:'wp-0123456789abcdef',
  group:{group_id:'example-group',members:MEMBERS},
  plan:{plan_id:'wp-0123456789abcdef',plan_digest:'d'.repeat(64),request:'Rename it',risk:'LOW',expires_at:'2026-10-13T10:30:00+00:00',
    view:{repositories:['acme/second','example/forgecommand'],task_count:2,checks:[],capabilities:[],dispatch:'Confirming starts 2 tasks.',group:{group_id:'example-group',members:[
      {repository_id:'acme/second',has_steps:true,task_count:1,tasks:[]},{repository_id:'acme/third',has_steps:false,task_count:0,tasks:[]},{repository_id:'example/forgecommand',has_steps:true,task_count:1,tasks:[]}]},
      tasks:[{title:'Update the second service',repository_id:'acme/second',depends_on:[],writes:['docs/**']},{title:'Update the first service',repository_id:'example/forgecommand',depends_on:[],writes:['docs/**']}]}}});
let can={approve:true,reject:true};
let groups=[{group_id:'example-group',label:'Example group',members:MEMBERS}];
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':()=>({principal_id:'phone',scopes:['read'],actions:['work.submit','work.confirm','work.discard','request.cancel','changeset.approve','changeset.reject'],groups:groups,
   cloud:{state:'on',route:true,local_planner:true,can_new:true,grantable:['example/forgecommand'],projects:[],new_projects_default:'local'}}),
 '/api/v1/requests':()=>({requests:[groupView(can),planView]}),
 '/api/v1/attention':{items:[]},
 '/api/v1/repositories':{data:[{repository_id:'example/forgecommand'}]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{set_id:SET,state:'READY',set_digest:DIGEST,round:1}},
};
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const out={};
  out.groupWrapHidden=ids['work-group-wrap'].hidden;out.groupOptions=all(ids['work-group'],n=>n.tag==='option').map(n=>n.textContent);
  const cards=all(ids.requests,n=>n.className.includes('request-card'));
  const card=cards.find(c=>c.textContent.includes('Rename the shared field'));
  out.columns=all(card,n=>n.className==='group-member').map(n=>all(n,h=>h.tag==='h4').map(h=>h.textContent)[0]);
  out.emptyColumn=all(card,n=>n.className==='group-member').filter(n=>n.textContent.includes('Nothing to change here.')).length;
  const columnOf=repo=>all(card,n=>n.className==='group-member').find(n=>n.textContent.startsWith(repo));
  out.secondHasStep=columnOf('acme/second').textContent.includes('Update the second service');out.firstHasStep=columnOf('example/forgecommand').textContent.includes('Update the first service');
  out.setText=card.textContent.includes('Ready: approve or reject the whole set')&&card.textContent.includes('decided together');
  out.labels=buttons(card).map(b=>b.textContent);
  const plan=cards.find(c=>c.textContent.includes('Rename it'));
  out.planText=plan.textContent;
  // choose the group on the form: the repository choice goes, the request is sent as work for the group
  ids['work-group'].value='example-group';(ids['work-group'].listeners.change||[]).forEach(f=>f());
  out.repositoryDisabled=ids['work-repository'].disabled;out.cloudHidden=ids['cloud-choice'].hidden;
  ids['msg-text'].value='Rename the shared field';(ids['composer'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(100);
  out.submit=posts.find(p=>p.intent_type==='work.submit')||null;out.sentWords=ids['action-status'].textContent;
  // approve the whole set
  labelled(card,'Approve the whole set').click();await sleep(80);
  out.approveTitle=ids['sheet-title'].textContent;out.directionsShownForApprove=!ids['sheet-directions-wrap'].hidden;
  ids['sheet-confirm'].click();await sleep(80);
  out.approve=posts.find(p=>p.intent_type==='changeset.approve')||null;
  // reject the whole set: directions are required
  labelled(card,'Reject the whole set').click();await sleep(80);
  out.directionsShownForReject=!ids['sheet-directions-wrap'].hidden;
  ids['sheet-confirm'].click();await sleep(60);out.refusedWithoutDirections=ids['sheet-error'].textContent;
  ids['sheet-directions'].value='Keep the old name as an alias.';ids['sheet-confirm'].click();await sleep(80);
  out.reject=posts.find(p=>p.intent_type==='changeset.reject')||null;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

REFRESH = DASHBOARD.split("(async()=>{")[0].replace("members:MEMBERS}];", "members:['acme/second']}];") + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const out={};
  out.options=all(ids['work-group'],n=>n.tag==='option').map(n=>n.textContent);
  ids['work-group'].value='example-group';(ids['work-group'].listeners.change||[]).forEach(f=>f());
  out.disabledWhileChosen=ids['work-repository'].disabled;
  groups=[];
  (ids.refresh.listeners.click||[]).forEach(f=>f());await sleep(200);
  out.disabledAfterTheGroupWentAway=ids['work-repository'].disabled;out.wrapHidden=ids['work-group-wrap'].hidden;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

CARD_NOTE = DASHBOARD.split("(async()=>{")[0].replace(" '/api/v1/attention':{items:[]},", """ '/api/v1/attention':{items:[{kind:'APPROVAL',subject:'T-B',title:'Task T-B is waiting for your decision: approve or reject the change',urgency:1,state:'NEEDS_OPERATOR_ACTION',
   facts:[{label:'Task',value:'T-B'}],evidence:[{label:'Builds on earlier steps',value:'This step builds on the change of earlier steps (Add the field), so its branch also holds their work.'}],
   choices:[{key:'a',label:'Approve',effect:'Approving records your approval.',intent:'task.approve',target:'T-B',params:{},human_only:true,needs_reason:true,default_reason:'ok',precondition_digest:'p'.repeat(64)}],
   summary:{task_id:'T-B',goal:'Step B',files:[],files_total:0,checks:[],review:null,diff:null}}]},""") + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const out={};
  out.card=ids['needs-you'].textContent;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

DASHBOARD_WITHOUT_RIGHTS = DASHBOARD.replace("let can={approve:true,reject:true};", "let can={approve:false,reject:false};").replace(
    "let groups=[{group_id:'example-group',label:'Example group',members:MEMBERS}];", "let groups=[];").replace(
    "  // choose the group on the form: the repository choice goes, the request is sent as work for the group", "  return finish(out);\n  // choose the group").replace(
    "(async()=>{\n  run(", "const finish=out=>{console.log(JSON.stringify(out));process.exit(0);};\n(async()=>{\n  run(")

REVIEW = FAKE_DOM + r"""
const RID='rq-0123456789abcdef',SET='set-0123456789abcdef',DIGEST='e'.repeat(64);
const summary=(repo)=>({goal:'Rename the field',repository_id:repo,branch:'agent/x/attempt-1',risk:'LOW',attempt:1,attempts_allowed:3,base_sha:'a'.repeat(40),candidate_sha:'b'.repeat(40),verified:true,
  files:[{path:'docs/x.md',added:2,removed:1}],files_total:1,files_truncated:false,lines_available:true,lines_added:2,lines_removed:1,checks:[{command:'python -m unittest',passed:true}],checks_total:1,
  review:{decision:'PASS',independence:'MODEL',reasons:['fine']},worker_claim:'done',rollout_mode:'SHADOW',notes:[],diff_available:false});
const task=(id,repo,title,extra)=>Object.assign({task_id:id,repository_id:repo,title:title,state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',can_cancel:true,waiting:null,summary:summary(repo),choices:[],publication:null,stopped:null},extra||{});
const choices=[{key:'A',label:'Approve the whole set',effect:'Approves every repository\'s change together.',intent:'changeset.approve',action:null,target:SET,params:{set_digest:DIGEST},command:'forgecommand changeset approve '+SET,human_only:true,needs_reason:false,default_reason:'',confirm:null,precondition_digest:'p'.repeat(64)},
  {key:'R',label:'Reject the whole set',effect:'Sends every step back.',intent:'changeset.reject',action:null,target:SET,params:{set_digest:DIGEST},command:'x',human_only:false,needs_reason:false,default_reason:'',confirm:null,precondition_digest:'q'.repeat(64),needs_directions:true}];
const data={request:{request_id:RID,text:'Rename the shared field in both services',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'LOW',repository_id:null,new_project:null,
    group:{group_id:'example-group',members:['acme/second','acme/third','example/forgecommand']}},
  result:{headline:'2 file(s) changed.',reviewer:[],claims:[]},
  tasks:[task('T-A','acme/second','Update the second service'),task('T-B','example/forgecommand','Update the first service',{built_on_words:'This step builds on the change of earlier steps (Add the field), so its branch also holds their work.'})],
  members:[{repository_id:'acme/second',task_ids:['T-A']},{repository_id:'acme/third',task_ids:[]},{repository_id:'example/forgecommand',task_ids:['T-B']}],
  set:{set_id:SET,group_id:'example-group',state:'READY',state_label:'Ready: approve or reject the whole set',words:'All 2 step(s) in 2 repositories are ready.',round:2,set_digest:DIGEST,rollout_mode:'SHADOW',
    members:[{repository_id:'acme/second',steps:[{task_id:'T-A',title:'Update the second service',state:'HUMAN_APPROVAL_REQUIRED'}]},{repository_id:'acme/third',steps:[]},
             {repository_id:'example/forgecommand',steps:[{task_id:'T-B',title:'Update the first service',state:'HUMAN_APPROVAL_REQUIRED'}]}],
    decisions:[{round:1,decision:'REJECTED',actor:'dana',occurred_at:'2026-10-13T10:00:00+00:00'}],blocked:[],choices:__CHOICES__,can:{approve:true,reject:true}},
  next_steps:[]};
const routes={
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:__ACTIONS__},
 ['/api/v1/requests/'+RID+'/review']:data,
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
};
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  const out={summary:ids.summary.textContent,state:ids.state.textContent,tasks:ids.tasks.textContent,labels:buttons(ids.tasks).map(b=>b.textContent)};
  out.columns=all(ids.tasks,n=>n.className==='group-member').map(n=>all(n,h=>h.tag==='h2').map(h=>h.textContent)[0]);
  const column=repo=>all(ids.tasks,n=>n.className==='group-member').find(n=>n.textContent.startsWith('Repository '+repo));
  out.secondColumn=column('acme/second').textContent;out.thirdColumn=column('acme/third').textContent;out.firstColumn=column('example/forgecommand').textContent;
  out.setHeading=all(ids.tasks,n=>n.tag==='h2').map(n=>n.textContent).filter(t=>t.startsWith('The whole set'))[0];
  if(labelled(ids.tasks,'Approve the whole set')){
    labelled(ids.tasks,'Approve the whole set').click();await sleep(80);
    out.sheetTitle=ids['sheet-title'].textContent;out.sheetBody=ids['sheet-body'].textContent;out.sheetDisabled=ids['sheet-confirm'].disabled;
    ids['sheet-confirm'].click();await sleep(80);
    out.approve=posts.find(p=>p.intent_type==='changeset.approve')||null;
    labelled(ids.tasks,'Reject the whole set').click();await sleep(80);
    out.directionsShown=!ids['sheet-directions-wrap'].hidden;ids['sheet-directions'].value='Use the alias.';ids['sheet-confirm'].click();await sleep(80);
    out.reject=posts.find(p=>p.intent_type==='changeset.reject')||null;
  }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


class DashboardGroupTests(unittest.TestCase):
    def test_the_form_offers_the_group_and_the_card_shows_each_repositorys_steps_and_one_pair_of_set_buttons(self) -> None:
        seen = run_node(self, DASHBOARD, "dashboard.js")
        self.assertFalse(seen["groupWrapHidden"])
        self.assertEqual(["Example group (3 repositories: acme/second, acme/third, example/forgecommand)"], seen["groupOptions"], "(the no-group choice is the page's own first option)")
        self.assertEqual(["acme/second", "acme/third", "example/forgecommand"], seen["columns"], "each repository's steps are drawn under its own name, side by side")
        self.assertEqual(1, seen["emptyColumn"], "the repository with nothing to change says so")
        self.assertTrue(seen["secondHasStep"] and seen["firstHasStep"])
        self.assertTrue(seen["setText"], "the set's state and words are on the card")
        for label in ("Approve the whole set", "Reject the whole set", "Review"):
            self.assertIn(label, seen["labels"])
        self.assertEqual(1, seen["labels"].count("Approve the whole set"), "one pair of set buttons, not one per repository")
        for phrase in ("acme/third: nothing to change here", "[acme/second] Update the second service", "Steps by repository", "Confirm the plan"):
            self.assertIn(phrase, seen["planText"], phrase)
        self.assertTrue(seen["repositoryDisabled"], "choosing a group replaces the repository choice")
        self.assertTrue(seen["cloudHidden"], "cloud for a group is not chosen on a request")
        submit = seen["submit"]
        self.assertEqual(("WORK", "example-group"), (submit["params"]["kind"], submit["params"]["group_id"]))
        self.assertNotIn("repository_id", submit["params"])
        self.assertNotIn("allow_cloud", submit["params"])
        self.assertEqual("Approve the whole set", seen["approveTitle"])
        self.assertFalse(seen["directionsShownForApprove"])
        self.assertEqual({"set_digest": "e" * 64}, seen["approve"]["params"])
        self.assertEqual("set-0123456789abcdef", seen["approve"]["target"])
        self.assertEqual("f" * 64, seen["approve"]["precondition_digest"])
        self.assertTrue(seen["directionsShownForReject"])
        self.assertIn("Please say in plain words", seen["refusedWithoutDirections"])
        self.assertEqual({"set_digest": "e" * 64, "directions": "Keep the old name as an alias."}, seen["reject"]["params"])

    def test_s15_a_group_that_goes_away_on_refresh_does_not_leave_the_repository_choice_disabled(self) -> None:
        seen = run_node(self, REFRESH, "dashboard.js")
        self.assertEqual(["Example group (1 repository: acme/second)"], seen["options"], "one member reads as '1 repository'")
        self.assertTrue(seen["disabledWhileChosen"])
        self.assertFalse(seen["disabledAfterTheGroupWentAway"])
        self.assertTrue(seen["wrapHidden"])

    def test_s13_the_what_needs_you_card_says_the_branch_also_holds_the_earlier_approved_steps(self) -> None:
        seen = run_node(self, CARD_NOTE, "dashboard.js")
        self.assertIn("Builds on earlier steps", seen["card"])
        self.assertIn("its branch also holds their work", seen["card"])

    def test_after_sending_a_group_request_the_words_say_what_happens_to_a_group(self) -> None:
        seen = run_node(self, DASHBOARD, "dashboard.js")
        self.assertIn("planning the steps for each repository in the group", seen["sentWords"])
        self.assertNotIn("question or work", seen["sentWords"])

    def test_a_reader_without_the_levels_sees_the_set_but_no_buttons_and_no_group_in_the_form(self) -> None:
        seen = run_node(self, DASHBOARD_WITHOUT_RIGHTS, "dashboard.js")
        self.assertTrue(seen["groupWrapHidden"])
        self.assertEqual([], seen["groupOptions"])
        self.assertTrue(seen["setText"])
        self.assertNotIn("Approve the whole set", seen["labels"])
        self.assertNotIn("Reject the whole set", seen["labels"])
        self.assertIn("Review", seen["labels"])


class ReviewGroupTests(unittest.TestCase):
    def scenario(self, choices: list, actions: list) -> dict:
        return run_node(self, REVIEW.replace("__CHOICES__", json.dumps(choices_for(choices))).replace("__ACTIONS__", json.dumps(actions)), "review.js")

    def test_the_review_page_shows_the_set_then_each_repository_side_by_side_with_one_pair_of_decisions(self) -> None:
        seen = self.scenario(["approve", "reject"], ["changeset.approve", "changeset.reject", "task.cancel"])
        self.assertIn("Groupexample-group (acme/second, acme/third, example/forgecommand)", seen["summary"], "the summary names the group and its repositories instead of one repository")
        self.assertEqual("The whole set: Ready: approve or reject the whole set", seen["setHeading"])
        self.assertEqual(["Repository acme/second", "Repository acme/third", "Repository example/forgecommand"], seen["columns"])
        self.assertIn("Update the second service", seen["secondColumn"])
        self.assertIn("Nothing to change in this repository.", seen["thirdColumn"])
        self.assertIn("Update the first service", seen["firstColumn"])
        self.assertIn("so its branch also holds their work", seen["firstColumn"], "the card says the branch holds the earlier approved steps")
        self.assertIn("Round 1: rejected by dana", seen["tasks"])
        self.assertEqual(1, seen["labels"].count("Approve the whole set"))
        self.assertEqual(0, seen["labels"].count("Approve"), "no per-step Approve button for a step of a set")
        self.assertEqual("Approve the whole set", seen["sheetTitle"])
        self.assertIn("acme/third: nothing to change", seen["sheetBody"])
        self.assertEqual(("changeset.approve", "set-0123456789abcdef", "p" * 64), (seen["approve"]["intent_type"], seen["approve"]["target"], seen["approve"]["precondition_digest"]))
        self.assertEqual({"set_digest": "e" * 64}, seen["approve"]["params"])
        self.assertTrue(seen["directionsShown"])
        self.assertEqual({"set_digest": "e" * 64, "directions": "Use the alias."}, seen["reject"]["params"])

    def test_a_token_that_can_only_read_sees_the_set_and_is_told_why_there_is_no_button(self) -> None:
        seen = self.scenario(["approve", "reject"], ["task.cancel"])
        self.assertNotIn("Approve the whole set", seen["labels"])
        self.assertIn("Your sign-in can read but not decide", seen["tasks"])

    def test_a_reader_who_may_not_decide_the_set_is_told_what_access_it_needs(self) -> None:
        seen = self.scenario([], ["changeset.approve", "changeset.reject"])
        self.assertNotIn("Approve the whole set", seen["labels"])
        self.assertIn("approve access on every repository in the group", seen["tasks"])


BLOCKED_REVIEW = REVIEW.replace("state:'READY',state_label:'Ready: approve or reject the whole set'", "state:'BLOCKED',state_label:'Blocked: a step needs you before the set can be decided'").replace(
    "choices:__CHOICES__,can:{approve:true,reject:true}}", "choices:[],can:{approve:false,reject:false}}")


class ReviewSetHeadingTests(unittest.TestCase):
    def test_task_headings_inside_a_set_sit_below_the_repository_headings(self) -> None:
        scenario = REVIEW.replace("__CHOICES__", json.dumps(choices_for(["approve", "reject"]))).replace("__ACTIONS__", json.dumps(["changeset.approve", "changeset.reject"])).replace(
            "  out.setHeading=", "  out.taskHeadings=all(ids.tasks,n=>n.tag==='h3').map(n=>n.textContent);out.repoHeadings=all(ids.tasks,n=>n.tag==='h2'&&n.textContent.startsWith('Repository ')).length;\n  out.setHeading=")
        seen = run_node(self, scenario, "review.js")
        self.assertEqual(3, seen["repoHeadings"])
        self.assertEqual(["Update the second service", "Update the first service"], seen["taskHeadings"])      # (FC-33.2: the name first; FC-31.6f1 (D-126): the raw id is under Technical details)

    def test_a_blocked_set_that_the_reader_cannot_reject_says_a_step_has_stopped(self) -> None:
        scenario = BLOCKED_REVIEW.replace("__ACTIONS__", json.dumps(["changeset.approve", "changeset.reject"]))
        seen = run_node(self, scenario, "review.js")
        self.assertIn("A step has stopped, so the set cannot be approved", seen["tasks"])
        self.assertNotIn("There is nothing to decide yet", seen["tasks"])


def choices_for(names: list) -> list:
    all_choices = {
        "approve": {"key": "A", "label": "Approve the whole set", "effect": "Approves every repository's change together.", "intent": "changeset.approve", "action": None,
                    "target": "set-0123456789abcdef", "params": {"set_digest": "e" * 64}, "command": "forgecommand changeset approve set-0123456789abcdef", "human_only": True,
                    "needs_reason": False, "default_reason": "", "confirm": None, "precondition_digest": "p" * 64},
        "reject": {"key": "R", "label": "Reject the whole set", "effect": "Sends every step back.", "intent": "changeset.reject", "action": None, "target": "set-0123456789abcdef",
                   "params": {"set_digest": "e" * 64}, "command": "x", "human_only": False, "needs_reason": False, "default_reason": "", "confirm": None, "precondition_digest": "q" * 64,
                   "needs_directions": True},
    }
    return [all_choices[name] for name in names]


if __name__ == "__main__":
    unittest.main()
