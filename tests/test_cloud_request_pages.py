"""F-065 (D-027 addendum): the Work page's cloud choice, the per-project cloud control and the request cards' actions, under node with the fake DOM.

The controller refuses what a person may not do (see test_cloud_requests); here the page is checked to show the choice only when it applies (cloud on, a cloud route, a
person who may grant), to default to cloud planning and review with a plain way to keep the project local, to send what the person chose, to offer exactly the card actions
the card has (Clear when finished, Cancel when running, "Allow cloud access and plan again" for those who may grant, words to ask otherwise) and to open every
consequential action behind a confirmation that is bound to the state it showed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from forgecommand.cloud_access import ASSESSMENT_KEEPS_GOING
from tests import fast_fixtures
from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def run_node(case: unittest.TestCase, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", FAKE_DOM + SETUP + scenario, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


SETUP = r"""
const ACTIONS=['work.submit','work.confirm','work.discard','request.cancel','request.switch_kind','request.clear','request.restore','request.clear_finished','request.allow_cloud','request.revoke_cloud','request.answer_agent','cloud.grant','cloud.revoke','task.cancel'];
const CLOUD=(over)=>Object.assign({state:'on',route:true,local_planner:false,new_projects_default:'cloud',can_new:true,grantable:['acme/second'],projects:[{repository_id:'acme/second',granted:false,can_grant:true},{repository_id:'local/notes',granted:true,can_grant:true}]},over||{});
const SESSION=(cloud,actions)=>({principal_id:'alex-phone',scopes:['read'],actions:actions||ACTIONS,account:{name:'Alex',role:'admin',state:'active'},accounts_in_use:true,admin:true,device:'the phone',cloud:cloud});
const base={created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/mem-script',new_project:'mem-script',reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,kind:'WORK',kind_label:'Planning as work',local_only:false,cloud_fix:null,
  access:{level:'approve',mine:true,shared:false,can:{read:true,edit:true,review:true,approve:true}}};
const failedCard=(over)=>Object.assign({},base,{request_id:'rq-aaaaaaaaaaaaaaaa',text:'Build a simple python script that shows how much memory an application is taking up',state:'FAILED',state_label:'Could not finish',
  reason:'No plan was made: cloud not used: this repository is not granted cloud access; No local fallback model is configured for planning, so this was not planned.',finished:true,can_clear:true,
  local_only:true,local_only_words:'planning and review use the local route, or a person (this repository is not granted cloud access)',
  cloud_fix:{offer:'allow',new_project:true,project:'mem-script',words:'Allow cloud access and plan again: lets this project use cloud planning and review, then plans this request again.'},
  next_steps:['Allow cloud access and plan again: lets this project use cloud planning and review, then plans this request again.','Select Clear to remove this request from Your requests. Nothing is deleted, and Show cleared brings it back.']},over||{});
function route(session,views,extra){
  return Object.assign({
    '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
    '/api/v1/session':session,'/api/v1/requests':{requests:views||[]},'/api/v1/attention':{items:[]},
    '/api/v1/repositories':{data:[{repository_id:'acme/second'},{repository_id:'local/notes'}]},
    '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'FAILED',finished:true,cleared:false,cloud_state:'on',granted:false,new_project:true}},
  },extra||{});
}
function start(routes){ids['cloud-choice']=Object.assign(new Node_('fieldset'),{id:'cloud-choice',hidden:true});ids['cloud-projects']=Object.assign(new Node_('section'),{id:'cloud-projects',hidden:true});run(process.argv[1],'/dashboard',routes);}
const submitForm=async(text_)=>{ids['msg-text'].value=text_||'Build a script';(ids['composer'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(100);};      // FC-31.5: the old form is the project's message box, docked on the start view
const changeRepository=async(value)=>{ids['work-repository'].value=value;(ids['work-repository'].listeners.change||[]).forEach(f=>f());await sleep(10);};
const lastSubmit=()=>posts.filter(p=>p.intent_type==='work.submit').slice(-1)[0]||null;
"""


class CloudChoiceOnTheFormTests(unittest.TestCase):
    def test_group_consent_resets_when_refresh_changes_membership_or_target(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const session=SESSION(CLOUD({requestable:['acme/second','acme/third'],grantable:['acme/second','acme/third']}));
  session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
  start(route(session));await sleep(150);
  ids['work-group'].value='example-group';(ids['work-group'].listeners.change||[]).forEach(f=>f());
  ids['cloud-choice-cloud'].checked=true;
  session.groups[0].members.push('acme/third');ids.refresh.click();await sleep(150);
  const afterRefresh={checked:ids['cloud-choice-cloud'].checked,local:ids['cloud-choice-local'].checked};
  ids['work-group'].value='';(ids['work-group'].listeners.change||[]).forEach(f=>f());ids['work-repository'].value='acme/second';(ids['work-repository'].listeners.change||[]).forEach(f=>f());
  const afterSwitch={checked:ids['cloud-choice-cloud'].checked,local:ids['cloud-choice-local'].checked};
  console.log(JSON.stringify({afterRefresh,afterSwitch}));process.exit(0);
})();""")
        self.assertEqual((False, True), (seen["afterRefresh"]["checked"], seen["afterRefresh"]["local"]))
        self.assertEqual((False, True), (seen["afterSwitch"]["checked"], seen["afterSwitch"]["local"]))

    def test_the_choice_is_selected_when_the_new_project_default_is_cloud_says_what_a_missing_local_planner_means_and_is_sent_with_the_request(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(CLOUD())));await sleep(150);
  const out={};
  out.shown=!ids['cloud-choice'].hidden;
  out.noteShown=!ids['cloud-choice-local-note'].hidden;
  await submitForm();out.untouchedPost=lastSubmit();
  await changeRepository('acme/second');out.shownPicked=!ids['cloud-choice'].hidden;
  doc.getElementById('cloud-choice-cloud').checked=true;doc.getElementById('cloud-choice-local').checked=false;
  (ids['cloud-choice-cloud'].listeners.change||[]).forEach(f=>f());out.noteShownCloud=!ids['cloud-choice-local-note'].hidden;
  await submitForm();out.cloudPost=lastSubmit();
  doc.getElementById('cloud-choice-cloud').checked=false;doc.getElementById('cloud-choice-local').checked=true;
  (ids['cloud-choice-local'].listeners.change||[]).forEach(f=>f());out.noteShownLocal=!ids['cloud-choice-local-note'].hidden;
  await submitForm();out.localPost=lastSubmit();
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertFalse(seen["shown"])          # issue 203: with nothing picked the controller picks the project and no cloud choice is offered, whatever the default is
        self.assertFalse(seen["noteShown"])
        self.assertNotIn("allow_cloud", seen["untouchedPost"]["params"])
        self.assertTrue(seen["shownPicked"])                                          # a named project that cloud can take gets the choice
        self.assertFalse(seen["noteShownCloud"])      # R25 (amends HO-WEB-11): the warning is hidden while cloud is chosen for a named project
        self.assertTrue(seen["noteShownLocal"])  # and shown once local is chosen (no local planner is configured)
        html = page_text("dashboard.html")      # the fake DOM has no static text, so the words are checked in the page itself
        self.assertIn("Without cloud access this cannot be planned: no local planner is configured.", html)
        self.assertIn("Use cloud planning and review for this project", html)
        self.assertIn("Keep this project local (local models only)", html)
        self.assertRegex(html, r'<input id="cloud-choice-cloud" name="cloud-choice" type="radio" value="cloud">')       # Stage 17a.5: selected by the setting, never by the markup
        self.assertNotRegex(html, r'name="cloud-choice"[^>]*\bchecked\b')
        self.assertTrue(seen["cloudPost"]["params"]["allow_cloud"])
        self.assertNotIn("allow_cloud", seen["localPost"]["params"])                 # "Keep this project local" sends no choice, so nothing is granted

    def test_with_the_default_local_or_no_default_cloud_is_not_pre_selected_and_a_request_stays_local(self) -> None:
        """Stage 17a.5 (D-027 addendum, made a setting): cloud is not pre-selected for a new project unless an administrator set cloud.new_projects_default to cloud."""
        for name, cloud in (("local", "CLOUD({new_projects_default:'local'})"), ("older controller", "CLOUD({new_projects_default:undefined})"), ("unexpected word", "CLOUD({new_projects_default:'yes'})")):
            with self.subTest(name):
                seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(%s)));await sleep(150);
  const out={hiddenUnnamed:ids['cloud-choice'].hidden};
  await changeRepository('acme/second');
  Object.assign(out,{shown:!ids['cloud-choice'].hidden,cloudChecked:ids['cloud-choice-cloud'].checked,localChecked:ids['cloud-choice-local'].checked});
  await submitForm();out.untouchedPost=lastSubmit();
  doc.getElementById('cloud-choice-cloud').checked=true;await submitForm();out.chosenPost=lastSubmit();
  console.log(JSON.stringify(out));process.exit(0);
})();""" % cloud)
                self.assertTrue(seen["hiddenUnnamed"])                                             # nothing picked: no choice, so the default has nothing to pre-select
                self.assertTrue(seen["shown"])                                                     # the choice is offered for a named project ...
                self.assertEqual((False, True), (seen["cloudChecked"], seen["localChecked"]))    # ... and "keep local" is selected: it is what the controller records
                self.assertNotIn("allow_cloud", seen["untouchedPost"]["params"])                  # submitting without choosing grants nothing
                self.assertTrue(seen["chosenPost"]["params"]["allow_cloud"])                       # choosing cloud is the person's recorded grant

    def test_the_choice_follows_the_repository_the_person_picks_and_who_may_grant_it(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(CLOUD({local_planner:true}))));await sleep(150);
  const out={};
  out.noteHiddenWithLocalPlanner=ids['cloud-choice-local-note'].hidden;
  await changeRepository('acme/second');out.grantable=!ids['cloud-choice'].hidden;
  ids['cloud-choice-cloud'].checked=true;       // consent is per target; choose it after selecting this repository
  await submitForm();out.grantablePost=lastSubmit();
  await changeRepository('local/notes');out.alreadyGranted=!ids['cloud-choice'].hidden;     // already has cloud access: nothing to choose
  await submitForm();out.grantedPost=lastSubmit();
  await changeRepository('');out.newProject=!ids['cloud-choice'].hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["noteHiddenWithLocalPlanner"])
        self.assertTrue(seen["grantable"])
        self.assertEqual("acme/second", seen["grantablePost"]["params"]["repository_id"])
        self.assertTrue(seen["grantablePost"]["params"]["allow_cloud"])
        self.assertFalse(seen["alreadyGranted"])
        self.assertNotIn("allow_cloud", seen["grantedPost"]["params"])
        self.assertFalse(seen["newProject"])      # issue 203: no project named, no choice

    def test_no_choice_when_cloud_is_off_locked_unreadable_local_only_or_the_person_may_not_grant(self) -> None:
        cases = {
            "off": "CLOUD({state:'off',can_new:false,grantable:[],projects:[]})", "locked": "CLOUD({state:'locked',can_new:false,grantable:[],projects:[]})",
            "unreadable": "CLOUD({state:'unreadable',route:false,can_new:false,grantable:[],projects:[]})", "local_route": "CLOUD({route:false})",
            "may_not_grant": "CLOUD({can_new:false,grantable:[],projects:[]})", "older_controller": "undefined",
        }
        for name, cloud in cases.items():
            with self.subTest(name):
                seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(%s)));await sleep(150);
  await submitForm();
  console.log(JSON.stringify({hidden:ids['cloud-choice'].hidden,post:lastSubmit(),projectsHidden:ids['cloud-projects'].hidden}));process.exit(0);
})();""" % cloud)
                self.assertTrue(seen["hidden"])
                self.assertNotIn("allow_cloud", seen["post"]["params"])

    def test_an_operator_manages_a_projects_cloud_access_on_the_work_page_with_a_confirmation(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const previews=[];
  const cloud=CLOUD({projects:[{repository_id:'acme/second',granted:false,active:true,can_grant:true},{repository_id:'local/notes',granted:true,active:true,can_grant:true},{repository_id:'old/tool',granted:true,active:false,can_grant:true}]});
  start(route(SESSION(cloud),[],{'/api/v1/admin/preview':u=>{previews.push(decodeURIComponent(u));return {preview:{title:'Let repositories use cloud connections',changes:['acme/second: local only → may use cloud connections'],blocked:null,confirm_label:'Grant cloud access'},precondition_digest:'c'.repeat(64)};}}));
  await sleep(150);
  const select=all(ids['cloud-project-list'],n=>n.tag==='select')[0];
  const state=()=>all(ids['cloud-project-list'],n=>n.className==='cloud-project-state')[0].textContent;
  const out={shown:!ids['cloud-projects'].hidden,options:all(select,n=>n.tag==='option').map(n=>n.textContent),selected:select.value,state:state(),buttons:buttons(ids['cloud-project-list']).map(b=>b.textContent)};
  labelled(ids['cloud-project-list'],'Turn cloud access on').click();await sleep(80);
  out.title=ids['sheet-title'].textContent;out.body=ids['sheet-body'].textContent;out.confirm=ids['sheet-confirm'].textContent;out.previews=previews;
  ids['sheet-confirm'].click();await sleep(80);
  out.post=posts.find(p=>p.intent_type==='cloud.grant')||null;
  const again=all(ids['cloud-project-list'],n=>n.tag==='select')[0];   /* the control is drawn again after a change */
  again.value='old/tool';(again.listeners.change||[]).forEach(f=>f());await sleep(10);
  out.oldState=state();out.oldButtons=buttons(ids['cloud-project-list']).map(b=>b.textContent);
  labelled(ids['cloud-project-list'],'Turn cloud access off').click();await sleep(80);
  out.revokePreview=previews[previews.length-1];
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["shown"])
        self.assertEqual(["acme/second: off", "local/notes: on", "old/tool: on (no recent work)"], seen["options"])
        self.assertEqual("acme/second", seen["selected"])
        self.assertEqual("acme/second: Cloud access off", seen["state"])
        self.assertEqual(["Turn cloud access on"], seen["buttons"], "one button for the chosen project, not one per project")
        self.assertEqual("Let repositories use cloud connections", seen["title"])
        self.assertIn("may use cloud connections", seen["body"])
        self.assertEqual("Grant cloud access", seen["confirm"])
        self.assertIn("cloud.grant", seen["previews"][0])
        self.assertEqual(("cloud", {"repositories": ["acme/second"]}, "c" * 64), (seen["post"]["target"], seen["post"]["params"], seen["post"]["precondition_digest"]))
        self.assertIn("listed because its cloud access is still on", seen["oldState"])
        self.assertEqual(["Turn cloud access off"], seen["oldButtons"])
        self.assertIn("cloud.revoke", seen["revokePreview"])
        self.assertIn('"old/tool"', seen["revokePreview"])

    def test_an_operator_who_may_only_turn_cloud_off_sees_that_button_and_the_new_words(self) -> None:
        """FC-37.15a: turn-off is offered to anyone the server lists the project for; turn-on only with ``can_grant`` and cloud on; also while connections are off or locked."""
        seen = run_node(self, r"""
(async()=>{
  const previews=[];
  const projects=[{repository_id:'acme/second',granted:true,active:true,stoppable:false,can_grant:false},{repository_id:'local/notes',granted:false,active:true,stoppable:true,can_grant:false},{repository_id:'old/tool',granted:false,active:true,stoppable:false,can_grant:true}];
  const cloud=CLOUD({projects:projects});
  start(route(SESSION(cloud),[],{'/api/v1/admin/preview':u=>{previews.push(decodeURIComponent(u));return {preview:{title:'Make repositories local-only again',changes:['x'],blocked:null,confirm_label:'Revoke cloud access'},precondition_digest:'c'.repeat(64)};}}));
  await sleep(150);
  const select=all(ids['cloud-project-list'],n=>n.tag==='select')[0];
  const state=()=>all(ids['cloud-project-list'],n=>n.className==='cloud-project-state')[0].textContent;
  const show=v=>{select.value=v;(select.listeners.change||[]).forEach(f=>f());};
  const out={options:all(select,n=>n.tag==='option').map(n=>n.textContent),first:buttons(ids['cloud-project-list']).map(b=>b.textContent),lead:ids['cloud-projects-state'].textContent};
  show('local/notes');out.stoppableState=state();out.stoppable=buttons(ids['cloud-project-list']).map(b=>b.textContent);
  show('old/tool');out.mayGrant=buttons(ids['cloud-project-list']).map(b=>b.textContent);
  show('acme/second');labelled(ids['cloud-project-list'],'Turn cloud access off').click();await sleep(80);
  out.intro=ids['sheet-intro'].textContent;out.previews=previews;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual(["acme/second: on", "local/notes: off, requests can still use it", "old/tool: off"], seen["options"])
        self.assertEqual(["Turn cloud access off"], seen["first"], "an operator who may not turn it on is not offered turn-on")
        self.assertEqual("Cloud connections are on.", seen["lead"])
        self.assertIn("can still use it until you turn it off", seen["stoppableState"])
        self.assertEqual(["Turn cloud access off"], seen["stoppable"])
        self.assertEqual(["Turn cloud access on"], seen["mayGrant"])
        self.assertIn("cloud.revoke", seen["previews"][0])
        for words in ("Nothing is canceled", "including other people", "does not revive them", "its own new permission"):
            self.assertIn(words, seen["intro"])
        self.assertNotIn("Running work is not touched", seen["intro"])
        gone = run_node(self, r"""
(async()=>{
  const out={};
  for(const state of ['off','locked']){
    const cloud=CLOUD({state:state,grantable:[],projects:[{repository_id:'acme/second',granted:true,active:false,stoppable:false,can_grant:false},{repository_id:'local/notes',granted:false,active:false,stoppable:false,can_grant:true}]});
    start(route(SESSION(cloud)));await sleep(150);
    out[state]={shown:!ids['cloud-projects'].hidden,lead:ids['cloud-projects-state'].textContent,buttons:buttons(ids['cloud-project-list']).map(b=>b.textContent)};
  }
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        for state in ("off", "locked"):
            self.assertTrue(gone[state]["shown"])
            self.assertEqual(["Turn cloud access off"], gone[state]["buttons"], "no turn-on while connections are off or locked")
            self.assertIn("you can still turn it off", gone[state]["lead"])
        self.assertIn("air-gapped lock", gone["locked"]["lead"])
        self.assertIn("are off", gone["off"]["lead"])
        self.assertIn("Nothing was canceled", page_text("dashboard.js").split("'cloud.revoke':")[1].split("',")[0])

    def test_every_place_a_project_goes_local_only_says_a_running_assessment_keeps_going(self) -> None:
        said = ASSESSMENT_KEEPS_GOING.replace("'", "\\'")
        self.assertEqual(2, page_text("dashboard.js").count(said), "the Work sheet's intro and its done line")
        self.assertEqual(4, page_text("admin.js").count(said), "a repository's done line, the group intro and done line, and the bulk intro")


class RepairedPageBehaviourTests(unittest.TestCase):
    """FC-29 / FC-CLOUD-DEFAULT: the new-project default never pre-ticks an existing repository or group that has no cloud access (A-6, amended: one that has it is pre-ticked, see test_cloud_default_pages), and a request card can stop cloud use for itself (A-5)."""

    def test_the_new_project_default_never_pre_ticks_an_ungranted_repository_or_a_group(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const session=SESSION(CLOUD({requestable:['acme/second'],grantable:['acme/second']}));
  session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
  const out={};
  start(route(session));await sleep(150);
  out.newProject=!ids['cloud-choice'].hidden;                                  /* no repository, no group: no project named, so no cloud choice is offered */
  await changeRepository('acme/second');
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=false;     /* the box is shown again from scratch */
  ids['cloud-choice'].hidden=true;await changeRepository('');await changeRepository('acme/second');
  out.repository={shown:!ids['cloud-choice'].hidden,cloud:ids['cloud-choice-cloud'].checked,local:ids['cloud-choice-local'].checked};
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertFalse(seen["newProject"])
        self.assertTrue(seen["repository"]["shown"])
        self.assertFalse(seen["repository"]["cloud"])                                # an existing repository is never pre-ticked
        seen = run_node(self, r"""
(async()=>{
  const session=SESSION(CLOUD({requestable:['acme/second'],grantable:['acme/second']}));
  session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
  const out={};
  const routes=route(session);
  /* open the page already on a group: the choice appears for the first time on the group */
  start(routes);await sleep(150);
  ids['cloud-choice'].hidden=true;ids['cloud-choice-cloud'].checked=false;
  ids['work-group'].value='example-group';(ids['work-group'].listeners.change||[]).forEach(f=>f());
  out.group={shown:!ids['cloud-choice'].hidden,cloud:ids['cloud-choice-cloud'].checked};
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["group"]["shown"])
        self.assertFalse(seen["group"]["cloud"])                                     # a group is never pre-ticked either

    def test_a_card_whose_request_may_use_cloud_offers_to_stop_it_and_sends_the_intent(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const card_=failedCard({state:'PLANNING',state_label:'Planning',finished:false,can_clear:false,cloud_fix:null,local_only:false,cloud_revocable:true,reason:null});
  const routes=route(SESSION(CLOUD()),[card_],{'/api/v1/intents/precondition':{precondition_digest:'e'.repeat(64),facts:{request_id:card_.request_id,receipt:{event_id:3,choice:'ALLOW'}}}});
  start(routes);await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={labels:buttons(card).map(b=>b.textContent)};
  labelled(card,'Stop cloud use').click();await sleep(80);
  out.title=ids['sheet-title'].textContent;out.intro=ids['sheet-intro'].textContent;out.disabled=ids['sheet-confirm'].disabled;
  ids['sheet-confirm'].click();await sleep(80);
  out.post=posts.find(p=>p.intent_type==='request.revoke_cloud')||null;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertIn("Stop cloud use", seen["labels"])
        self.assertEqual("Stop cloud use for this request", seen["title"])
        self.assertIn("only Allow cloud access and plan again does that", seen["intro"])
        self.assertFalse(seen["disabled"])
        self.assertEqual(("request.revoke_cloud", "e" * 64), (seen["post"]["intent_type"], seen["post"]["precondition_digest"]))

    def test_a_live_agent_question_is_labelled_as_the_agents_unverified_words_and_its_answer_box_takes_8000_characters(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const card_=failedCard({state:'WORKING',state_label:'Working',finished:false,can_clear:false,can_cancel:true,cloud_fix:null,local_only:false,reason:null,
    agent_questions:[{question_id:'question-'+'a'.repeat(40),task_id:'task-1',question:'Which color should I use?'}]});
  start(route(SESSION(CLOUD()),[card_]));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={text:card.textContent};
  labelled(card,'Answer the agent').click();await sleep(80);
  out.title=ids['sheet-title'].textContent;out.intro=ids['sheet-intro'].textContent;out.body=ids['sheet-body'].textContent;out.maxLength=ids['sheet-reason'].maxLength;
  labelled(card,'Cancel').click();await sleep(80);
  out.afterOtherSheet=ids['sheet-reason'].maxLength;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertIn("the agent's own words, not verified", seen["text"])
        self.assertEqual("Answer the live agent", seen["title"])
        self.assertIn("Never paste passwords, keys or tokens", seen["intro"])
        self.assertIn("the agent's own words, not verified", seen["body"])
        self.assertEqual(8000, seen["maxLength"])                      # the answer box matches the controller's 8,000-character limit ...
        self.assertEqual(500, seen["afterOtherSheet"])                 # ... and a sheet that names no length keeps the shared 500

    def test_an_answer_that_was_saved_but_not_delivered_is_shown_as_not_delivered(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const card_=failedCard({state:'WORKING',state_label:'Working',finished:false,can_clear:false,cloud_fix:null,local_only:false,reason:null,
    agent_answers_undelivered:[{question_id:'question-'+'b'.repeat(40),task_id:'task-1',question:'Which color?',state:'EXPIRED',words:'Your answer was saved but not delivered: the agent had stopped waiting before it arrived.'}]});
  start(route(SESSION(CLOUD()),[card_]));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  console.log(JSON.stringify({text:card.textContent}));process.exit(0);
})();""")
        self.assertIn("Not delivered · Your answer was saved but not delivered", seen["text"])

    def test_the_stop_action_is_not_offered_without_a_standing_permission_or_the_action(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const none=failedCard({state:'PLANNING',finished:false,can_clear:false,cloud_fix:null,cloud_revocable:false});
  start(route(SESSION(CLOUD()),[none]));await sleep(150);
  const out={noReceipt:buttons(all(ids.requests,n=>n.className.includes('request-card'))[0]).map(b=>b.textContent)};
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertNotIn("Stop cloud use", seen["noReceipt"])


class RequestCardActionTests(unittest.TestCase):
    def test_the_operators_card_offers_allow_cloud_and_clear_and_no_cancel_and_the_text_names_only_those(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(CLOUD()),[failedCard()]));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={labels:buttons(card).map(b=>b.textContent),text:card.textContent};
  labelled(card,'Allow cloud access and plan again').click();await sleep(80);
  out.title=ids['sheet-title'].textContent;out.intro=ids['sheet-intro'].textContent;out.body=ids['sheet-body'].textContent;out.disabled=ids['sheet-confirm'].disabled;
  ids['sheet-confirm'].click();await sleep(80);
  out.allowPost=posts.find(p=>p.intent_type==='request.allow_cloud')||null;
  labelled(card,'Clear').click();await sleep(80);ids['sheet-confirm'].click();await sleep(80);
  out.clearPost=posts.find(p=>p.intent_type==='request.clear')||null;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual(["Allow cloud access and plan again", "Clear"], seen["labels"])
        self.assertNotIn("Cancel", seen["labels"])
        self.assertIn("Select Clear to remove this request", seen["text"])
        self.assertNotIn("cancel the task", seen["text"])
        self.assertEqual("Allow cloud access and plan again", seen["title"])
        self.assertIn("Nothing starts until you confirm the new plan", seen["intro"])
        self.assertIn("mem-script", seen["body"])
        self.assertFalse(seen["disabled"])
        self.assertEqual(("rq-aaaaaaaaaaaaaaaa", "f" * 64), (seen["allowPost"]["target"], seen["allowPost"]["precondition_digest"]))
        self.assertEqual("rq-aaaaaaaaaaaaaaaa", seen["clearPost"]["target"])

    def test_someone_who_may_not_grant_sees_the_words_to_ask_and_no_allow_button(self) -> None:
        ask = "Ask an administrator to allow cloud access for this project. You cannot grant it yourself (that needs an administrator, the workstation, or the approve level on the project)."
        seen = run_node(self, r"""
(async()=>{
  const view=failedCard({cloud_fix:{offer:'ask',new_project:false,project:'acme/second',words:%s},next_steps:[%s,'Select Clear to remove this request from Your requests. Nothing is deleted, and Show cleared brings it back.']});
  start(route(SESSION(CLOUD({can_new:false,grantable:[],projects:[]})),[view]));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  console.log(JSON.stringify({labels:buttons(card).map(b=>b.textContent),text:card.textContent}));process.exit(0);
})();""" % (json.dumps(ask), json.dumps(ask)))
        self.assertEqual(["Clear"], seen["labels"])
        self.assertIn(ask, seen["text"])

    def test_every_finished_state_has_clear_and_a_running_request_has_cancel(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const finished=(id,text,state,label)=>Object.assign({},base,{request_id:id,text:text,state:state,state_label:label,finished:true,can_clear:true,cloud_fix:null});
  const views=[finished('rq-1111111111111111','Cancelled one','CANCELLED','Cancelled'),finished('rq-2222222222222222','Expired one','EXPIRED','Expired'),
    finished('rq-3333333333333333','Answered one','ANSWERED','Answered'),finished('rq-4444444444444444','Failed one','FAILED','Could not finish'),
    Object.assign({},base,{request_id:'rq-5555555555555555',text:'Running one',state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',can_cancel:true,plan_id:'wp-5555555555555555',
      plan:{plan_id:'wp-5555555555555555',plan_digest:'d'.repeat(64),request:'x',risk:'MEDIUM',expires_at:'2026-10-08T10:30:00+00:00',view:{repositories:['local/notes'],task_count:1,tasks:[],dispatch:'x'}}})];
  start(route(SESSION(CLOUD()),views));await sleep(150);
  const out={};all(ids.requests,n=>n.className.includes('request-card')).forEach(c=>{out[all(c,n=>n.tag==='h3')[0].textContent]=buttons(c).map(b=>b.textContent);});
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        for name in ("Cancelled one", "Expired one", "Answered one", "Failed one"):
            self.assertIn("Clear", seen[name], name)
            self.assertNotIn("Cancel", seen[name], name)
        self.assertIn("Cancel", seen["Running one"])
        self.assertNotIn("Clear", seen["Running one"])

    def test_a_reader_without_edit_access_gets_no_card_buttons_for_these_actions(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const view=failedCard({access:{level:'read',mine:false,shared:true,can:{read:true,edit:false,review:false,approve:false}},cloud_fix:null,next_steps:[]});
  start(route(SESSION(CLOUD()),[view]));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  console.log(JSON.stringify({labels:buttons(card).map(b=>b.textContent)}));process.exit(0);
})();""")
        self.assertEqual([], seen["labels"])


if __name__ == "__main__":
    unittest.main()


class FolderCardTests(unittest.TestCase):
    """FC-37.13c3: a held folder request's card runs the folder check first and opens the sheet carrying its digest; a failed check opens no sheet; another request's sheet is as it was."""
    FOLDER = r"""
const folderFix={offer:'allow',new_project:false,project:'folder-0123456789ab',folder_check:true,folder:'/home/ana/work',words:'Run the check first.'};
const folderCheck={check:{path:'/home/ana/work',git:false,first:true,count:3,bytes:2048,digest:'c'.repeat(64),largest:[{name:'big.txt',size:1500}],left_out:[{name:'.env',reason:'its name often holds a secret'}],left_out_more:1,secret_named:[],secret_named_more:0,links_named:[],links_named_more:0,words:'Three files would be copied.'}};
const open_=async(routes)=>{start(route(SESSION(CLOUD()),[failedCard({cloud_fix:folderFix})],routes));await sleep(150);const card=all(ids.requests,n=>n.className.includes('request-card'))[0];labelled(card,'Allow cloud access and plan again').click();await sleep(120);};
"""

    def test_the_sheet_carries_the_digest_of_the_check_and_the_facts_the_person_reads(self) -> None:
        seen = run_node(self, self.FOLDER + r"""
(async()=>{
  const reads=[];await open_({'/api/v1/folders/check':(url)=>{reads.push(url);return folderCheck;}});
  const out={reads,title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,body:ids['sheet-body'].textContent,disabled:ids['sheet-confirm'].disabled};
  ids['sheet-confirm'].click();await sleep(80);out.post=posts.find(p=>p.intent_type==='request.allow_cloud')||null;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual(["/api/v1/folders/check?path=%2Fhome%2Fana%2Fwork"], seen["reads"])
        self.assertEqual("Allow cloud access and plan again", seen["title"])
        self.assertIn("this request only", seen["intro"])
        self.assertIn("not a standing choice", seen["intro"])
        self.assertIn("in this check", seen["intro"])      # FC-37.13f3c: no "below" or "above", the check is named where it is
        self.assertNotIn("below", seen["intro"])
        self.assertIn("in this check", seen["body"])
        self.assertNotIn("checked above", seen["body"])
        self.assertIn("Where it stands now", seen["body"])
        self.assertNotIn("needs analysis choice", seen["body"])
        for part in ("/home/ana/work", "2.0 KB", "big.txt (1.5 KB)", ".env: its name often holds a secret", "and 1 more files not shown", "Three files would be copied."):
            self.assertIn(part, seen["body"])
        self.assertFalse(seen["disabled"])
        self.assertEqual(("rq-aaaaaaaaaaaaaaaa", {"folder_digest": "c" * 64}), (seen["post"]["target"], seen["post"]["params"]))

    def test_a_request_waiting_for_the_analysis_choice_is_told_in_plain_words(self) -> None:      # FC-37.13f3c
        seen = run_node(self, self.FOLDER + r"""
(async()=>{
  await open_({'/api/v1/folders/check':()=>folderCheck,'/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'NEEDS_ANALYSIS_CHOICE',cloud_state:'on'}}});
  console.log(JSON.stringify({body:ids['sheet-body'].textContent}));process.exit(0);
})();""")
        self.assertIn("waiting for your choice about image and document analysis", seen["body"])
        self.assertNotIn("needs analysis choice", seen["body"])

    def test_a_failed_check_shows_its_words_and_opens_no_sheet(self) -> None:
        seen = run_node(self, self.FOLDER + r"""
(async()=>{
  const routes={'/api/v1/folders/check':()=>({__status:422,body:{error:{message:'The folder changed and cannot be read. Nothing was touched.'}}})};
  start(route(SESSION(CLOUD()),[failedCard({cloud_fix:folderFix})],routes));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];labelled(card,'Allow cloud access and plan again').click();await sleep(120);
  console.log(JSON.stringify({title:ids['sheet-title']?ids['sheet-title'].textContent:'',status:ids['action-status'].textContent,posts:posts.filter(p=>p.intent_type==='request.allow_cloud').length}));process.exit(0);
})();""")
        self.assertEqual("", seen["title"])      # the sheet was never given its title, so it was never opened
        self.assertIn("The folder changed and cannot be read", seen["status"])
        self.assertEqual(0, seen["posts"])

    def test_an_ordinary_requests_sheet_reads_nothing_of_a_folder_and_sends_no_parameters(self) -> None:
        seen = run_node(self, self.FOLDER + r"""
(async()=>{
  const reads=[];start(route(SESSION(CLOUD()),[failedCard()],{'/api/v1/folders/check':(url)=>{reads.push(url);return folderCheck;}}));await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];labelled(card,'Allow cloud access and plan again').click();await sleep(80);
  ids['sheet-confirm'].click();await sleep(80);
  console.log(JSON.stringify({reads,intro:ids['sheet-intro'].textContent,post:posts.find(p=>p.intent_type==='request.allow_cloud')}));process.exit(0);
})();""")
        self.assertEqual([], seen["reads"])
        self.assertIn("lets the new project use cloud planning and review", seen["intro"])
        self.assertEqual({}, seen["post"]["params"])
