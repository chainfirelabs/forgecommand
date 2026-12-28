"""FC-31.2 (D-090), slice B: the project controls, the decision cards, the message links and the cancel and reject wording, as the Work page shows them.

The real ``dashboard.js`` runs under node against the fake page and the fake controller of ``tests/work_page_world.py`` (a few more routes are added here).  Nothing here reaches a network.

* **B1** A pending decision is a card; an answered, settled or expired question shows its outcome and no controls; a viewer sees the card read-only, with the reason.  (FC-31.7b: the pending card is a
  radio group with a direct Send answer; its tests are in ``tests/test_decision_card_radio_page.py``.)
* **B2** Pause, Resume, End and Continue are shown for the state they fit and disabled, with the reason, for a role or sign-in that may not use them; the pill reads Active, Paused or Ended; End lists
  what could not be stopped.
* **B5** Every message has an id, "Copy link" gives its path, and opening that path loads the thread around the message, highlights it and announces it, without an address fragment.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.script_rules import fetch_targets, page_script, post_destinations
from tests.test_shell_theme import SHELL_DOM, SIDEBAR_SESSION, run_node
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# a few more routes for the fake controller: the decisions list, the page around a message, a clipboard
EXTRA = r"""
const D={decisions:[],status:200,reads:[],around:[]};
const dec=(n,over)=>Object.assign({decision_id:'dc-'+String(n).padStart(16,'0'),work_project_id:PROJECT,source:'plan_confirmation',source_ref:'wp-0123456789abcdef',blocks:[],
  prompt:'The plan for this request is ready. Confirm it to start the work, or discard it.',recommended:{label:'Confirm the plan',action:'work.confirm'},alternative:{label:'Discard the plan',action:'work.discard'},
  allows_text:true,state:'PENDING',created_at:'t',state_at:'t',message_id:'m-'+String(n).padStart(16,'0')},over||{});
/* a READY plan by default; a test sets D.plan to [status, body] (or a function of the plan id) to change what the plan read answers */
D.plan=null;D.planReads=[];
const readyPlan=(id,over,view)=>({plan:Object.assign({plan_id:id,status:'READY',expires_at:'2999-01-01T00:00:00+00:00',risk:'MEDIUM',repository_id:'repo-1',view:Object.assign({goal:'Tidy the guide',repositories:['repo-1'],risk:'MEDIUM',task_count:2,
  tasks:[{node_id:'n1',title:'Write the page',depends_on:[],writes:['docs/page.md'],checks:[]},{node_id:'n2',title:'Check the links',depends_on:['n1'],writes:[],checks:[]}],
  checks:['make test'],capabilities:['coder (context 8192, 1 slot(s))'],write_scope:['docs/page.md'],starts_first:['Write the page'],
  dispatch:'Confirming records the plan; the controller starts its tasks when capacity allows.',expires_in_minutes:60},view||{})},over||{})});
const baseFetch=fetchImpl;
fetchImpl=async function(url,options){
  const isPost=options&&options.method==='POST';
  if(!isPost&&url.startsWith('/api/v1/work-plans/')){
    D.planReads.push(url);const id=decodeURIComponent(url.slice('/api/v1/work-plans/'.length));
    const given=typeof D.plan==='function'?D.plan(id):D.plan;
    return given?response(given[0],given[1]):response(200,readyPlan(id));
  }
  if(!isPost&&url.startsWith('/api/v1/decisions')){D.reads.push(url);return response(D.status,D.status===200?{schema_version:'1.0',has_more:false,decisions:D.decisions}:{message:'no'});}
  if(!isPost&&url.startsWith('/api/v1/work-projects/'+PROJECT+'/messages?around=')){
    const q=new URL(url,'http://x').searchParams;const id=q.get('around');const size=Math.min(200,Number(q.get('limit')||50));D.around.push(url);
    const index=world.messages.findIndex(m=>m.message_id===id);
    if(index<0)return response(404,{message:'That message is not in this project.'});
    const before=Math.floor(size/2);let from=Math.max(0,index-before);let to=Math.min(world.messages.length,from+size);from=Math.max(0,to-size);
    const items=world.messages.slice(from,to);
    return response(200,{schema_version:'1.0',work_project_id:PROJECT,around:id,first_seq:items[0].seq,last_seq:items[items.length-1].seq,latest_seq:world.messages[world.messages.length-1].seq,
      has_more:from>0||to<world.messages.length,has_more_before:from>0,has_more_after:to<world.messages.length,messages:items});
  }
  return baseFetch(url,options);
};
const copied=[];
const baseWin=win;
win=function(pathname){const w=baseWin(pathname);w.location.origin='https://controller.example.test';w.navigator={clipboard:{writeText:async text=>{copied.push(text);}}};return w;};
const visible=id=>!ids[id].hidden;
const lastPost=()=>world.intents[world.intents.length-1]||null;
"""

ROLES = r"""
function as(role,state,over){world.project=Object.assign(world.project,{role,state:state||'ACTIVE',paused:false,pause:null,closed_at:null},over||{});}
"""


def scenario(case: unittest.TestCase, body: str, *, actions: list[str] | None = None) -> dict:
    return run_scenario(case, EXTRA + ROLES + body, actions=actions)


# ---------------------------------------------------------------------------------------------------- B2: the controls
class ControlTests(unittest.TestCase):
    def test_each_control_is_shown_for_the_state_it_fits_and_the_pill_reads_active_paused_or_ended(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};const look=()=>({pill:ids['project-state'].textContent,cls:ids['project-state'].className,shown:['ctl-pause','ctl-resume','ctl-end','ctl-continue'].filter(visible),
   enabled:['ctl-pause','ctl-resume','ctl-end','ctl-continue'].filter(id=>visible(id)&&!ids[id].disabled),box:visible('project-controls'),note:ids['project-controls-note'].textContent,pauseNote:ids['project-pause-note'].textContent,pauseNoteShown:visible('project-pause-note')});
 as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.active=look();
 as('owner','ACTIVE',{paused:true,pause:{reason:'Waiting for the review',since:'2026-10-27T09:00:00+00:00'}});fire(ids.refresh,'click');await sleep(150);out.paused=look();
 as('owner','ENDED',{closed_at:'2026-10-27T10:00:00+00:00'});fire(ids.refresh,'click');await sleep(150);out.ended=look();
 as('owner','COMPLETED');fire(ids.refresh,'click');await sleep(150);out.completed=look();
 as('owner','ARCHIVED');fire(ids.refresh,'click');await sleep(150);out.archived=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Active", "pill ok", ["ctl-pause", "ctl-resume", "ctl-end"], ["ctl-pause", "ctl-end"], True, ""), (seen["active"]["pill"], seen["active"]["cls"], seen["active"]["shown"], seen["active"]["enabled"], seen["active"]["box"], seen["active"]["note"]))
        self.assertFalse(seen["active"]["pauseNoteShown"])
        paused = seen["paused"]
        self.assertEqual(("Paused", "pill warn paused", ["ctl-resume", "ctl-end"]), (paused["pill"], paused["cls"], paused["shown"]))      # (a word and a mark, never color alone)
        self.assertTrue(paused["pauseNoteShown"])
        self.assertIn("This project is paused since ", paused["pauseNote"])
        self.assertIn("Nothing new in it starts; steps that were already running finish, and nothing was canceled.", paused["pauseNote"])
        self.assertIn("Reason given: Waiting for the review", paused["pauseNote"])
        self.assertEqual(("Ended", ["ctl-continue"]), (seen["ended"]["pill"], seen["ended"]["shown"]))      # Continue only when ended
        self.assertEqual(("Completed", ["ctl-end"]), (seen["completed"]["pill"], seen["completed"]["shown"]))
        self.assertEqual(([], True), (seen["archived"]["shown"], seen["archived"]["box"]))      # (nothing of the four to do to an archived project; FC-32.1a: Unarchive and Share are in the box)

    def test_a_viewer_a_collaborator_and_a_sign_in_that_cannot_act_get_disabled_controls_with_the_reason(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};const look=()=>({disabled:['ctl-pause','ctl-resume','ctl-end','ctl-continue'].filter(id=>visible(id)&&ids[id].disabled),enabled:['ctl-pause','ctl-resume','ctl-end','ctl-continue'].filter(id=>visible(id)&&!ids[id].disabled),note:ids['project-controls-note'].textContent});
 as('viewer');start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.viewer=look();
 as('collaborator');fire(ids.refresh,'click');await sleep(150);out.collaborator=look();
 as('collaborator','ACTIVE',{paused:true});fire(ids.refresh,'click');await sleep(150);out.collaboratorPaused=look();
 as('administrator');fire(ids.refresh,'click');await sleep(150);out.administrator=look();
 as('owner');world.session.actions=['task.cancel'];fire(ids.refresh,'click');await sleep(150);out.noSend=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["ctl-pause", "ctl-resume", "ctl-end"], seen["viewer"]["disabled"])
        self.assertIn("Viewers can read this project but not change it. Ask the owner for the collaborator role.", seen["viewer"]["note"])
        self.assertEqual((["ctl-resume", "ctl-end"], ["ctl-pause"]), (seen["collaborator"]["disabled"], seen["collaborator"]["enabled"]))
        self.assertIn("Only the owner of this project can do this. Ask the owner.", seen["collaborator"]["note"])
        self.assertEqual((["ctl-end"], ["ctl-resume"]), (seen["collaboratorPaused"]["disabled"], seen["collaboratorPaused"]["enabled"]))      # a collaborator may resume
        self.assertEqual((["ctl-resume"], ["ctl-pause", "ctl-end"]), (seen["administrator"]["disabled"], seen["administrator"]["enabled"]))
        self.assertEqual(["ctl-pause", "ctl-resume", "ctl-end"], seen["noSend"]["disabled"])
        self.assertIn("This sign-in can read this project but not change it.", seen["noSend"]["note"])

    def test_pause_asks_for_an_optional_reason_and_sends_work_project_pause_with_the_digest(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 world.facts={state:'ACTIVE',hold_event:0};
 ids['ctl-pause'].click();await sleep(60);
 out.sheet={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,reason:visible('sheet-reason-wrap'),label:ids['sheet-reason-label'].textContent,confirm:ids['sheet-confirm'].textContent,disabled:ids['sheet-confirm'].disabled,facts:ids['sheet-body'].textContent};
 ids['sheet-confirm'].click();await sleep(80);
 out.sent=posts();out.closed=ids['action-sheet'].hidden;out.status=ids['project-status'].textContent;
 as('owner','ACTIVE');ids['ctl-pause'].click();await sleep(60);ids['sheet-reason'].value='Waiting for the review';ids['sheet-confirm'].click();await sleep(80);out.second=posts().slice(1);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("Pause this project", seen["sheet"]["title"])
        self.assertIn("A step that is running finishes its current step. Nothing is canceled and nothing is lost.", seen["sheet"]["intro"])
        self.assertTrue(seen["sheet"]["reason"])
        self.assertIn("optional", seen["sheet"]["label"])
        self.assertEqual(("Pause the project", False), (seen["sheet"]["confirm"], seen["sheet"]["disabled"]))
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.pause", PROJECT, {}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))      # no reason: none sent
        self.assertTrue(seen["closed"])
        self.assertTrue(seen["status"].startswith("Paused. Nothing new in this project starts; steps that are running finish, and nothing was canceled."))
        self.assertEqual([{"intent": "work_project.pause", "target": PROJECT, "params": {"reason": "Waiting for the review"}}], [{key: item[key] for key in ("intent", "target", "params")} for item in seen["second"]])

    def test_resume_and_continue_are_plain_confirmations(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('collaborator','ACTIVE',{paused:true});start(process.argv[1],'/work/__PROJECT__');await sleep(150);world.facts={state:'ACTIVE',hold_event:3};
 ids['ctl-resume'].click();await sleep(60);out.resume={title:ids['sheet-title'].textContent,reason:visible('sheet-reason-wrap'),confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(80);out.resumed=posts();out.status=ids['project-status'].textContent;
 as('owner','ENDED',{closed_at:'2026-10-27T10:00:00+00:00'});fire(ids.refresh,'click');await sleep(150);world.facts={state:'ENDED',hold_event:0};
 ids['ctl-continue'].click();await sleep(60);out.cont={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(80);out.continued=posts().slice(1);out.status2=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Resume this project", False, "Resume the project"), (seen["resume"]["title"], seen["resume"]["reason"], seen["resume"]["confirm"]))
        self.assertEqual([("work_project.resume", PROJECT, {})], [(item["intent"], item["target"], item["params"]) for item in seen["resumed"]])
        self.assertIn("A step you held yourself stays held until you release it.", seen["status"])
        self.assertEqual(("Continue this project", "Continue the project"), (seen["cont"]["title"], seen["cont"]["confirm"]))
        self.assertIn("Work that was canceled does not restart by itself", seen["cont"]["intro"])
        self.assertEqual([("work_project.continue", PROJECT, {})], [(item["intent"], item["target"], item["params"]) for item in seen["continued"]])
        self.assertTrue(seen["status2"].startswith("Continued. The project is active again."))

    def test_end_says_what_stops_requires_a_reason_and_sends_work_project_end(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner','ACTIVE',{requests:[{request_id:'rq-aaaaaaaaaaaaaaaa',state:'CONFIRMED'},{request_id:'rq-bbbbbbbbbbbbbbbb',state:'APPROVED'}],queued_instructions:2});
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);world.facts={state:'ACTIVE',hold_event:0};
 ids['ctl-end'].click();await sleep(60);
 out.sheet={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,facts:ids['sheet-body'].textContent,label:ids['sheet-reason-label'].textContent,confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(40);out.noReason={error:ids['sheet-error'].textContent,sent:posts().length};
 ids['sheet-reason'].value='The scope changed';ids['sheet-confirm'].click();await sleep(80);
 out.sent=posts();out.closed=ids['action-sheet'].hidden;out.status=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        sheet = seen["sheet"]
        self.assertEqual(("End this project", "End the project"), (sheet["title"], sheet["confirm"]))
        for fragment in ("every step and request that has not finished is canceled", "nothing is deleted", "the queued messages are withdrawn", "This is a cancellation, not a failure."):
            self.assertIn(fragment, sheet["intro"])
        self.assertIn("Requests not finished1", sheet["facts"])
        self.assertIn("Queued messages that will be withdrawn2", sheet["facts"])
        self.assertIn("required", sheet["label"])
        self.assertEqual(("Please say why you are ending this project. A reason is required.", 0), (seen["noReason"]["error"], seen["noReason"]["sent"]))
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.end", PROJECT, {"reason": "The scope changed"}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertTrue(seen["closed"])
        self.assertTrue(seen["status"].startswith("Ended. Unfinished work was canceled, queued messages were withdrawn"))

    def test_when_some_items_could_not_be_stopped_the_sheet_stays_open_lists_them_and_a_new_try_has_a_new_key(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(150);world.facts={state:'ACTIVE',hold_event:0};
 world.intentBody={result:{work_project_id:PROJECT,stopped:1,could_not_stop:1,ended:false,complete:false,message:'1 of 2 items were stopped and 1 could not be stopped, so the work project was not ended. Each item is listed with its reason.',
   outcomes:[{kind:'task',id:'T-1',outcome:'STOPPED',state:'CANCELED'},{kind:'task',id:'T-2',outcome:'NOT_STOPPED',reason:'cancellation requested but worker stop could not be confirmed'}]}};
 ids['ctl-end'].click();await sleep(60);ids['sheet-reason'].value='The scope changed';ids['sheet-confirm'].click();await sleep(100);
 out.open=!ids['action-sheet'].hidden;out.body=ids['sheet-body'].textContent;out.error=ids['sheet-error'].textContent;out.errorShown=!ids['sheet-error'].hidden;out.confirm={label:ids['sheet-confirm'].textContent,disabled:ids['sheet-confirm'].disabled};
 out.status=ids['project-status'].textContent;out.reason=ids['sheet-reason'].value;
 world.intentBody=null;ids['sheet-confirm'].click();await sleep(100);out.posts=posts();out.closed=ids['action-sheet'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertTrue(seen["open"])
        self.assertIn("Could not be stopped", seen["body"])
        self.assertIn("A step: cancellation requested but worker stop could not be confirmed", seen["body"])
        self.assertIn("Technical details", seen["body"])      # (the ids stay behind Technical details)
        self.assertIn("Step T-2", seen["body"])
        self.assertIn("so the work project was not ended", seen["error"])
        self.assertTrue(seen["errorShown"])
        self.assertEqual(("End again", False), (seen["confirm"]["label"], seen["confirm"]["disabled"]))
        self.assertIn("Some items could not be stopped, so the project was not ended.", seen["status"])
        self.assertEqual("The scope changed", seen["reason"])
        first, second = seen["posts"]
        self.assertEqual(("work_project.end", "work_project.end", {"reason": "The scope changed"}), (first["intent"], second["intent"], second["params"]))
        self.assertNotEqual(first["key"], second["key"])      # the same key would only replay the first answer
        self.assertTrue(seen["closed"])

    def test_a_stale_project_state_is_said_in_plain_words_and_nothing_is_sent(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 world.facts={state:'ENDED',hold_event:0};ids['ctl-pause'].click();await sleep(80);
 out.error=ids['sheet-error'].textContent;out.confirmDisabled=ids['sheet-confirm'].disabled;out.sent=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("This project is no longer active, so nothing was changed.", seen["error"])
        self.assertEqual((True, 0), (seen["confirmDisabled"], seen["sent"]))


# ---------------------------------------------------------------------------------------------------- B1: the decision cards
CARDS = r"""
function seed(extra){setMessages(6);world.messages[4]=mkMessage(5,{kind:'decision',author:'controller',body:'The plan for this request is ready. Confirm it to start the work, or discard it.\nRecommended: Confirm the plan\nAlternative: Discard the plan',refs:{decision:'dc-0000000000000005'}});
  world.project.pending_decisions=1;D.decisions=[dec(5)];if(extra)extra();}
const card=()=>thread().children[4].children.find(c=>c.className==='decision-card');
const cardButtons=()=>all(card(),x=>x.tag==='button').map(b=>b.textContent);
"""


class DecisionCardTests(unittest.TestCase):
    def test_a_settled_decision_shows_its_outcome_and_a_question_with_no_text_option_has_no_other_button(self) -> None:
        seen = scenario(self, CARDS + r"""
(async()=>{
 const out={};as('collaborator');seed(()=>{D.decisions=[dec(5,{state:'SUPERSEDED'})];world.project.pending_decisions=0;});start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.superseded={buttons:cardButtons(),text:card().children[0].textContent};
 D.decisions=[dec(5,{state:'EXPIRED'})];fire(ids.refresh,'click');await sleep(200);out.expired=card().children[0].textContent;
 D.decisions=[dec(5,{allows_text:false,recommended:null,alternative:null})];world.project.pending_decisions=1;fire(ids.refresh,'click');await sleep(200);out.bare=cardButtons();out.bareText=card().children.map(c=>c.textContent);
 D.status=500;fire(ids.refresh,'click');await sleep(200);out.keptWhenUnreadable=card().children[0].children[1].textContent;      /* (a later failed read keeps what was last known; the sheet checks the state again before anything is sent) */
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(([], "Closed another way, so it needs no answer."), (seen["superseded"]["buttons"], seen["superseded"]["text"]))
        self.assertEqual("Expired before anyone answered it.", seen["expired"])
        self.assertEqual([], seen["bare"])
        self.assertIn("This question has no answer to choose here.", " ".join(seen["bareText"]))
        self.assertEqual("Waiting for an answer", seen["keptWhenUnreadable"])

    def test_when_the_decisions_cannot_be_read_at_all_the_card_says_so_and_the_page_goes_on(self) -> None:
        seen = scenario(self, CARDS + r"""
(async()=>{
 const out={};as('collaborator');seed();D.status=500;start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.card=card().children.map(c=>c.textContent);out.buttons=cardButtons();out.thread=thread().children.length;out.state=ids.state.textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["The state of this question could not be read."], seen["card"])
        self.assertEqual(([], 6), (seen["buttons"], seen["thread"]))

    def test_a_viewer_or_a_sign_in_that_cannot_act_sees_the_card_read_only_with_the_reason(self) -> None:
        seen = scenario(self, CARDS + r"""
(async()=>{
 const out={};as('viewer');seed();start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.viewer={buttons:cardButtons(),why:card().children.map(c=>c.textContent)};
 as('owner');world.session.actions=['task.cancel'];fire(ids.refresh,'click');await sleep(200);out.noSend={buttons:cardButtons(),why:card().children.map(c=>c.textContent)};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([], seen["viewer"]["buttons"])
        self.assertIn("You are a viewer in this project, so you can read this question but not answer it. Ask the owner for the collaborator role.", seen["viewer"]["why"])
        self.assertEqual([], seen["noSend"]["buttons"])
        self.assertIn("This sign-in can read this question but not answer it.", " ".join(seen["noSend"]["why"]))


# ---------------------------------------------------------------------------------------------------- B5: links
class LinkTests(unittest.TestCase):
    def test_every_message_has_its_id_and_copy_link_gives_its_path(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(4);start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 const items=thread().children;out.ids=items.map(n=>n.id);out.copyLabels=items.map(n=>all(n,x=>x.tag==='button'&&x.textContent==='Copy link').length);
 out.lastIsTime=items.map(n=>n.children[0].children.slice(-1)[0].tag);
 labelled(items[2],'Copy link').click();await sleep(30);out.copied=copied.slice();out.status=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["m-0000000000000001", "m-0000000000000002", "m-0000000000000003", "m-0000000000000004"], seen["ids"])
        self.assertEqual([1, 1, 1, 1], seen["copyLabels"])
        self.assertEqual(["time"] * 4, seen["lastIsTime"])
        self.assertEqual([f"https://controller.example.test/work/{PROJECT}/m-0000000000000003"], seen["copied"])
        self.assertEqual("The link to this message was copied.", seen["status"])

    def test_without_a_clipboard_the_link_is_shown_to_copy_by_hand(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(2);
 win=function(pathname){const w=baseWin(pathname);w.location.origin='https://controller.example.test';return w;};
 start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 labelled(thread().children[1],'Copy link').click();await sleep(30);out.status=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(f"Copy this link to the message: https://controller.example.test/work/{PROJECT}/m-0000000000000002", seen["status"])

    def test_a_message_path_opens_the_thread_around_it_highlights_focuses_and_announces_it(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(300);
 start(process.argv[1],'/work/__PROJECT__/m-0000000000000100');await sleep(250);
 const items=thread().children;const target=items.find(n=>n.id==='m-0000000000000100');
 out.around=D.around;out.fetches=budget.fetches.map(f=>f.url.replace('/api/v1/work-projects/__PROJECT__',''));out.count=items.length;out.first=items[0].dataset.seq;out.last=items[items.length-1].dataset.seq;
 out.target={found:!!target,cls:target&&target.className,focused:target&&target.focused,scrolled:target&&target.scrolledIntoView};out.highlighted=items.filter(n=>n.className.indexOf('msg-target')>=0).length;
 out.announce=ids['thread-announce'].textContent;out.jump=ids['thread-jump'].hidden;out.earlier=ids['thread-earlier'].hidden;out.state=ids.state.textContent;out.title=ids['page-title'].textContent;
 out.noNewer=budget.fetches.filter(f=>f.url.includes('after=')).length;
 ids['thread-latest'].click();await sleep(150);out.back={highlighted:thread().children.filter(n=>n.className.indexOf('msg-target')>=0).length,last:thread().children[thread().children.length-1].dataset.seq,jump:ids['thread-jump'].hidden,
   aroundAgain:D.around.length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(1, len(seen["around"]))
        self.assertIn("around=m-0000000000000100&limit=50", seen["around"][0])
        self.assertEqual((True, 1, 1), (seen["target"]["found"], seen["target"]["focused"], seen["target"]["scrolled"]))
        self.assertIn("msg-target", seen["target"]["cls"])
        self.assertEqual(1, seen["highlighted"])
        self.assertEqual(50, seen["count"])
        self.assertLessEqual(int(seen["first"]), 100)
        self.assertGreaterEqual(int(seen["last"]), 100)
        self.assertTrue(seen["announce"].startswith("Showing the message you linked to, from A person, "))
        self.assertFalse(seen["jump"])      # "Back to the newest messages" is offered, because the page does not end at the newest message
        self.assertEqual(0, seen["noNewer"])      # (the page did not jump on to the newest messages by itself)
        self.assertEqual((0, "300", True, 1), (seen["back"]["highlighted"], seen["back"]["last"], seen["back"]["jump"], seen["back"]["aroundAgain"]))      # the link is opened once

    def test_a_message_the_controller_does_not_know_falls_back_to_the_newest_page_and_says_so(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(60);
 start(process.argv[1],'/work/__PROJECT__/m-00000000deadbeef');await sleep(250);
 out.status=ids['project-status'].textContent;out.last=thread().children[thread().children.length-1].dataset.seq;out.highlighted=thread().children.filter(n=>n.className.indexOf('msg-target')>=0).length;out.state=ids.state.textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("That message was not found in this project, so the newest messages are shown.", seen["status"])
        self.assertEqual(("60", 0), (seen["last"], seen["highlighted"]))

    def test_other_deeper_paths_are_the_not_found_view_and_ask_for_nothing(self) -> None:
        for path in (f"/work/{PROJECT}/extra", f"/work/{PROJECT}/m-0123456789abcde", f"/work/{PROJECT}/M-0123456789abcdef", "/work/pj-0123456789abcde/m-0123456789abcdef", f"/work/{PROJECT}/m-0123456789abcdef/more"):
            with self.subTest(path):
                seen = scenario(self, r"""
(async()=>{
 start(process.argv[1],'__PATH__');await sleep(150);
 console.log(JSON.stringify({missing:!ids['project-missing'].hidden,view:ids['project-view'].hidden,reads:world.reads.filter(u=>u.includes('/work-projects')),state:ids.state.textContent}));process.exit(0);})();
""".replace("__PATH__", path))
                self.assertEqual((True, True, []), (seen["missing"], seen["view"], seen["reads"]))

    def test_the_header_link_and_the_decision_link_go_to_the_newest_pending_decisions_message(self) -> None:
        seen = scenario(self, CARDS + r"""
(async()=>{
 const out={};as('collaborator');seed(()=>{setMessages(300);world.messages[4]=mkMessage(5,{kind:'decision',author:'controller',body:'Q1',refs:{decision:'dc-0000000000000005'}});
   world.messages[149]=mkMessage(150,{kind:'decision',author:'controller',body:'Q2',refs:{decision:'dc-0000000000000150'}});world.project.pending_decisions=2;D.decisions=[dec(150),dec(5)];});
 start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 const link=ids['project-decisions'];out.link={shown:!link.hidden,href:link.getAttribute('href'),text:link.textContent};
 const event=fire(link,'click');await sleep(150);out.prevented=event.prevented===true;out.around=D.around;
 out.target=thread().children.filter(n=>n.className.indexOf('msg-target')>=0).map(n=>n.id);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, f"/work/{PROJECT}/m-0000000000000150", "2 decisions are waiting for you. Go to the newest"), (seen["link"]["shown"], seen["link"]["href"], seen["link"]["text"]))
        self.assertTrue(seen["prevented"])
        self.assertEqual(["m-0000000000000150"], seen["target"])
        self.assertIn("around=m-0000000000000150", seen["around"][-1])


# ---------------------------------------------------------------------------------------------------- the dock never hides anything that can be acted on
class RequestCancelSheetTests(unittest.TestCase):
    def test_cancel_this_request_needs_a_reason_and_sends_it(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(2);
 world.requests=[{request_id:'rq-aaaaaaaaaaaaaaaa',state:'PLAN_READY',kind:'WORK',text:'Tidy the docs',can_cancel:true,can_switch:false,created_at:'2026-10-27T09:00:00+00:00',updated_at:'2026-10-27T09:00:00+00:00',tasks:[],access:{can:{edit:true}}}];
 start(process.argv[1],'/work');await sleep(250);
 const open=all(ids.requests,x=>x.tag==='button'&&x.textContent==='Cancel')[0];open.click();await sleep(60);world.facts={state:'PLAN_READY'};
 out.sheet={title:ids['sheet-title'].textContent,label:ids['sheet-reason-label'].textContent,shown:!ids['sheet-reason-wrap'].hidden,confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(40);out.noReason={error:ids['sheet-error'].textContent,sent:posts().length};
 ids['sheet-reason'].value='Asked in the wrong project';ids['sheet-confirm'].click();await sleep(80);out.sent=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Cancel this request", True, "Cancel the request"), (seen["sheet"]["title"], seen["sheet"]["shown"], seen["sheet"]["confirm"]))
        self.assertIn("Why are you canceling it?", seen["sheet"]["label"])
        self.assertEqual(("Please say why you are canceling this request.", 0), (seen["noReason"]["error"], seen["noReason"]["sent"]))
        (sent,) = seen["sent"]
        self.assertEqual(("request.cancel", "rq-aaaaaaaaaaaaaaaa", {"reason": "Asked in the wrong project"}), (sent["intent"], sent["target"], sent["params"]))


class DockTests(unittest.TestCase):
    def test_the_dock_height_follows_the_dock_through_the_style_object_and_never_an_inline_attribute(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(3);const observers=[];const before=win;
 win=function(pathname){const w=before(pathname);w.ResizeObserver=class{constructor(callback){this.callback=callback;observers.push(this);}observe(node){this.node=node;}};return w;};
 ids['project-view'].style={props:{},setProperty(key,value){this.props[key]=value;}};
 let height=240.2;ids['compose-area'].getBoundingClientRect=()=>({height});
 start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.first=ids['project-view'].style.props['--dock-height'];out.observing=observers.length===1&&observers[0].node===ids['compose-area'];
 height=311;observers[0].callback([{target:ids['compose-area']}]);out.grown=ids['project-view'].style.props['--dock-height'];
 height=96;observers[0].callback([]);out.shrunk=ids['project-view'].style.props['--dock-height'];
 out.inline=ids['project-view'].attrs.style===undefined&&ids['compose-area'].attrs.style===undefined;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("241px", True, "311px", "96px", True), (seen["first"], seen["observing"], seen["grown"], seen["shrunk"], seen["inline"]))

    def test_without_an_observer_the_height_is_measured_again_when_the_window_changes(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');setMessages(2);const listeners=[];const before=win;
 win=function(pathname){const w=before(pathname);w.addEventListener=(type,callback)=>listeners.push([type,callback]);return w;};
 ids['project-view'].style={props:{},setProperty(key,value){this.props[key]=value;}};
 let height=200;ids['compose-area'].getBoundingClientRect=()=>({height});
 start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.first=ids['project-view'].style.props['--dock-height'];height=150;listeners.filter(item=>item[0]==='resize').forEach(item=>item[1]());out.after=ids['project-view'].style.props['--dock-height'];
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("200px", "150px"), (seen["first"], seen["after"]))

    def test_c8_on_a_phone_a_pending_choice_unsticks_the_dock_like_the_answer_strip(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        rule = re.search(r"@media \(max-width:39\.99rem\)\{[^\n]*#project-view:has\(#project-choices:not\(\[hidden\]\)\)[^\n]*\}\n", css)
        self.assertIsNotNone(rule)
        body = rule.group(0)
        self.assertIn("#project-view:has(#project-choices:not([hidden])){padding-block-end:0}", body)
        self.assertIn("#project-view:has(#project-choices:not([hidden])) *{--dock-height:0px}", body)
        self.assertIn("#project-view:has(#project-choices:not([hidden])) .compose-area{position:static}", body)
        self.assertGreater(css.index(rule.group(0)), css.index(".compose-area{position:sticky;"))

    def test_c8_on_a_phone_a_waiting_question_unsticks_the_dock_and_drops_its_room(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".compose-area{position:sticky;", css)      # desktop, and a phone with no question, keep the sticky dock
        rule = re.search(r"@media \(max-width:39\.99rem\)\{(#project-view:has\(#answer-strip:not\(\[hidden\]\)\)[^\n]*)\}\n", css)
        self.assertIsNotNone(rule)
        body = rule.group(1)
        self.assertIn("#project-view:has(#answer-strip:not([hidden])){padding-block-end:0}", body)
        self.assertIn("#project-view:has(#answer-strip:not([hidden])) *{--dock-height:0px}", body)
        self.assertIn("#project-view:has(#answer-strip:not([hidden])) .compose-area{position:static}", body)
        self.assertGreater(css.index(rule.group(0)), css.index(".compose-area{position:sticky;"))      # later, so it wins at equal weight

    def test_the_stylesheet_leaves_room_for_the_dock_and_scrolls_things_to_above_it(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        section = css[css.index("The sticky dock (the Queued box and the message box)"):]
        self.assertIn("#project-view{padding-block-end:var(--dock-height,0px)}", section)
        self.assertIn(".thread{scroll-padding-block-end:var(--dock-height,0px)}", section)
        margin = re.search(r"([^}\n]*)\{scroll-margin-block-end:calc\(var\(--dock-height,0px\) \+ \.75rem\)\}", section)
        self.assertIsNotNone(margin)
        for selector in (".project-controls button", ".decision-card .buttons button", ".msg-copy", ".msg", ".decision-card", ".project-meta #project-decisions"):
            self.assertIn(selector, margin.group(1))
        small = css[css.index("@media (max-width:39.99rem){\n  .thread{min-block-size"):]      # HO-WEB-10/UI-15: the thread takes the remaining height
        small = small[:small.index("\n}\n")]
        self.assertIn(".composer textarea:focus{block-size:6rem}", small)      # two rows until it is used
        self.assertIn(".composer textarea{min-block-size:3.5rem;block-size:3.5rem}", small)
        self.assertIn(".composer-bar{flex-wrap:wrap", small)      # RC-COMPOSER: on a phone the controls wrap as whole controls, never by squeezing a label
        self.assertIn(".queued-list{max-block-size:5.5rem}", small)
        html = page_text("dashboard.html")
        self.assertIn('<div id="compose-area" class="compose-area">', html)
        self.assertNotRegex(html, r'id="(?:compose-area|project-view)"[^>]*\sstyle=')
        self.assertNotRegex(self.js_dashboard(), r"setAttribute\('style'")

    @staticmethod
    def js_dashboard() -> str:
        return (TEMPLATES / "dashboard.js").read_text()


# ---------------------------------------------------------------------------------------------------- the script keeps its rules
class ScriptRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "dashboard.js").read_text()

    def test_the_script_adds_no_fetch_no_post_no_fragment_and_no_markup(self) -> None:
        for forbidden in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.cookie", "location.hash", "history.pushState", "history.replaceState", "setInterval"):
            self.assertNotIn(forbidden, page_script(self.js), forbidden)
        self.assertEqual(["DRAFT_KEY"] * 4, [use for use in re.findall(r"localStorage\.\w+\(([^,)]*)", self.js) if use != "'forgecommand.token'"])      # ECO-D-617: read, write, clear, and the clear on a refused session; page_script leaves no other use      # only the unsent request text is kept in the browser (issue 195)
        self.assertEqual(["/api/v1/documents", "/api/v1/intents", "/api/v1/step-up", "var:path"], fetch_targets(self.js))      # (apiGet, intent door, documents upload, PX-1i-2 step-up)
        self.assertEqual({"/api/v1/intents", "/api/v1/documents", "/api/v1/step-up"}, post_destinations(self.js))
        section = self.js[self.js.index("FC-31.1 (D-088): the Work page, two views"):]
        self.assertNotRegex(section, r"fetch\(")

    def test_the_cancel_sheets_ask_why_on_every_page_and_reject_asks_for_a_direction(self) -> None:
        review = (TEMPLATES / "review.js").read_text()
        agent_map = (TEMPLATES / "agent-map.js").read_text()
        self.assertIn("Why are you canceling it? (shown in the Status log with your name, and kept in the audit record)", self.js)
        self.assertIn("Please say why you are canceling this task.", self.js)
        request_sheet = self.js[self.js.index("function cancelRequest("):]
        request_sheet = request_sheet[:request_sheet.index("\nfunction allowCloud")]
        for needed in ("intent:'request.cancel'", "needsReason:true", "inputLabel:CANCEL_WHY_LABEL", "inputRequired:CANCEL_WHY_REQUIRED_REQUEST"):      # the request sheet asks why, with the same label
            self.assertIn(needed, request_sheet)
        self.assertIn("const CANCEL_WHY_REQUIRED_REQUEST='Please say why you are canceling this request.';", self.js)
        self.assertIn("Why are you canceling it? (shown in the Status log with your name, and kept in the audit record)", review)
        self.assertIn("Please say why you are canceling this task.", review)
        self.assertIn("Why are you stopping it? (required; shown in the Status log and kept in the audit record)", agent_map)
        for script in (self.js, review):
            self.assertIn("Your direction for the next attempt (kept in the audit record). The step goes back with it; nothing is canceled.", script)
            self.assertIn("Please say what the next attempt should do differently. A direction is required, and nothing is sent without it.", script)
        self.assertIn('id="sheet-reason-label"', page_text("review.html"))

    def test_the_stylesheet_uses_tokens_for_the_new_marks(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        section = css[css.index("FC-31.2 (D-090)"):]
        section = section[:section.index("\n/*", 10)] if "\n/*" in section[10:] else section
        self.assertNotRegex(section, r"#[0-9a-fA-F]{3,8}(?![\w-])")
        self.assertIn(".pill.paused::before", css)
        self.assertIn(".msg-target", css)


# ---------------------------------------------------------------------------------------------------- the sidebar
SIDEBAR = SHELL_DOM + SIDEBAR_SESSION + r"""
(async()=>{
  const out={};
  const describe=()=>anchors().map(row=>({href:row.getAttribute('href')||null,words:row.children.filter(x=>x.className==='visually-hidden').map(textOf),state:all(row,x=>x.className.indexOf('proj-state ')===0).map(x=>x.className),badge:all(row,x=>x.className==='badge').map(textOf)}));
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:false,work_projects:[PROJECT(1,{paused:true}),PROJECT(2,{pending_decisions:1}),PROJECT(3,{state:'ENDED',paused:true}),PROJECT(4,{paused:true,pending_decisions:2})]},
    '/api/v1/decisions':{decisions:[{work_project_id:'pj-0000000000000004',message_id:'m-00000000000000aa',state:'PENDING'},{work_project_id:'pj-0000000000000002',message_id:'m-00000000000000bb',state:'PENDING'},{work_project_id:'pj-0000000000000004',message_id:'m-00000000000000cc',state:'PENDING'}]}});
  await sleep(150);out.list=describe();out.asked=fetches.filter(f=>f.url.startsWith('/api/v1/decisions')).map(f=>f.url);
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:false,work_projects:[PROJECT(2,{pending_decisions:1})]},'/api/v1/decisions':response(500,{})});await sleep(150);out.failed=describe();
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:false,work_projects:[PROJECT(1,{paused:true})]}});await sleep(150);out.noWaiting=fetches.filter(f=>f.url.startsWith('/api/v1/decisions')).length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class SidebarTests(unittest.TestCase):
    def test_a_paused_project_says_paused_with_a_mark_and_a_badge_leads_to_the_newest_pending_decision(self) -> None:
        seen = run_node(self, SIDEBAR)
        paused, waiting, ended, both = seen["list"]
        self.assertEqual((["proj-state proj-state-warn"], ["Paused: "], [], "/work/pj-0000000000000001"), (paused["state"], paused["words"], paused["badge"], paused["href"]))
        self.assertEqual((["Waiting for you: "], ["1 decision waiting"], "/work/pj-0000000000000002/m-00000000000000bb"), (waiting["words"], waiting["badge"], waiting["href"]))
        self.assertEqual((["proj-state proj-state-neutral"], ["Ended: "], "/work/pj-0000000000000003"), (ended["state"], ended["words"], ended["href"]))      # (an ended project is not "paused")
        self.assertEqual((["Waiting for you: "], "/work/pj-0000000000000004/m-00000000000000aa"), (both["words"], both["href"]))      # (a decision waiting is said first; the newest one is the first in the list)
        self.assertEqual(["/api/v1/decisions?state=PENDING&limit=100"], seen["asked"])
        self.assertEqual("/work/pj-0000000000000002", seen["failed"][0]["href"])      # (a failed read leaves the row leading to its project)
        self.assertEqual(0, seen["noWaiting"])      # nothing is asked when no project is waiting


if __name__ == "__main__":
    unittest.main()
