"""FC-31.8c: decision actions on the cards of the Review list (/review): the real ``review.js`` under node against the fake page.

Parity first: every action is driven on the list card and on the request's own page (``/review/rq-...``) with the same answers, and the sheet, the intent the controller
receives and every outcome word must be the same.  Then what only the list does: which cards get buttons, the reads, and a card that left the waiting state."""
from __future__ import annotations

import json
import unittest

from tests.test_admin_pages import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const RID2='rq-aaaaaaaaaaaaaaaa';
const SUMMARY=id=>({goal:'Fix '+id,repository_id:'local/notes',branch:'forgecommand/'+id+'/1',risk:'MEDIUM',attempt:1,attempts_allowed:3,base_sha:'a'.repeat(40),candidate_sha:'b'.repeat(40),verified:true,
  files:[{path:'docs/guide.md',added:3,removed:1}],files_total:1,files_truncated:false,lines_available:true,lines_added:3,lines_removed:1,checks:[{command:'python -m unittest',passed:true}],checks_total:1,
  review:{decision:'PASS',independence:'MODEL',reasons:['looks fine']},worker_claim:'I fixed it',rollout_mode:'SHADOW',notes:[],diff_available:false});
const CHOICES=id=>[
  {key:'a',label:'Approve',effect:'Approving lets the controller integrate this change.',intent:'task.approve',target:id,human_only:true,needs_reason:true,default_reason:'Approved after reviewing the summary',precondition_digest:'p'.repeat(64),params:{}},
  {key:'w',label:'Approve with direction',effect:'Approve, then steer the rest.',intent:'task.approve',target:id,human_only:true,needs_directions:true,with_direction:true,precondition_digest:'w'.repeat(64),params:{reason:'Approved with a direction'}},
  {key:'r',label:'Reject with direction',effect:'Rejecting sends it back.',intent:'task.reject',target:id,human_only:false,needs_reason:true,default_reason:'Rejected',precondition_digest:'q'.repeat(64),params:{}}];
const task=(id,over)=>Object.assign({task_id:id,title:'Fix '+id,state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',can_cancel:true,waiting:null,summary:SUMMARY(id),choices:CHOICES(id)},over||{});
const settled=(id,state)=>({task_id:id,title:'Done '+id,state:state,state_label:state,can_cancel:false,waiting:null,summary:null,choices:[]});
const review=(rid,tasks,over)=>Object.assign({request:{request_id:rid,text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'MEDIUM',repository_id:'local/notes',new_project:null},
  result:{headline:'1 file(s) changed',reviewer:[],claims:[]},tasks:tasks,next_steps:[]},over||{});
const view=(rid,over)=>Object.assign({request_id:rid,text:'Fix the bug',state:'READY_FOR_REVIEW',risk:'MEDIUM',repository_id:'local/notes',new_project:null,tasks:[{task_id:'T-1'}],review:{available:true,url:'/review/'+rid},
  result:{headline:'1 file(s) changed',reviewer:[]}},over||{});
const ALL=['task.approve','task.reject','task.cancel'];
let keys=0;
/* o: {actions, views:(n)=>[view], reviews:{rid:data|(rid)=>response}, post:(env,n)=>response|throws} */
async function boot(path,o){
  for(const key of Object.keys(ids))delete ids[key];posts.length=0;const gets=[];let listReads=0,inflight=0,peak=0,reviewReads=0,refreshed=0;
  const w={sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},location:{pathname:path},
    crypto:{getRandomValues:a=>{keys+=1;for(let i=0;i<a.length;i++)a[i]=(keys*13+i*7)%256;return a;}},
    ForgeShell:{markFailed(){},markUpdated(){},refreshNow(){refreshed+=1;}}};
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){const env=JSON.parse(options.body);posts.push(env);return o.post(env,posts.length);}
    gets.push(url);
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:o.actions});
    if(url.indexOf('/api/v1/intents/precondition')===0)return response(200,{precondition_digest:'f'.repeat(64),facts:{}});
    if(url.indexOf('/api/v1/requests?waiting=review')===0){listReads+=1;return response(200,{requests:o.views(listReads),more:false});}
    const m=/^\/api\/v1\/requests\/(rq-[0-9a-f]{16})\/review/.exec(url);
    if(m){reviewReads+=1;inflight+=1;peak=Math.max(peak,inflight);await sleep(8);inflight-=1;const given=o.reviews[m[1]];const v=typeof given==='function'?given(m[1]):given;return v&&v.__status?response(v.__status,v.body||{}):response(v?200:404,v||{});}
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(120);
  return {gets,stats:()=>({listReads,peak,reviewReads,refreshed})};
}
const cardList=()=>all(ids['review-cards'],n=>n.tag==='article');
const cardOf=rid=>cardList().find(c=>c.textContent.includes(rid));
const names=n=>all(n,x=>x.tag==='button').map(b=>b.textContent);
const norm=env=>{const e=JSON.parse(JSON.stringify(env));delete e.issued_at;delete e.expires_at;return e;};
const sheet=()=>({hidden:doc.getElementById('action-sheet').hidden,title:doc.getElementById('sheet-title').textContent,intro:doc.getElementById('sheet-intro').textContent,facts:doc.getElementById('sheet-body').textContent,confirm:doc.getElementById('sheet-confirm').textContent,
  reasonShown:!doc.getElementById('sheet-reason-wrap').hidden,reasonLabel:doc.getElementById('sheet-reason-label').textContent,reason:doc.getElementById('sheet-reason').value,dirShown:!doc.getElementById('sheet-directions-wrap').hidden,disabled:doc.getElementById('sheet-confirm').disabled});
const after=()=>({status:doc.getElementById('action-status').textContent,err:doc.getElementById('sheet-error').hidden?'':doc.getElementById('sheet-error').textContent,sheetHidden:doc.getElementById('action-sheet').hidden,token:doc.getElementById('token-panel').hidden,disabled:doc.getElementById('sheet-confirm').disabled});
/* the same action on the list card (kind 'list') or on the request's own page (kind 'page'): label is what the button says there */
async function act(kind,label,steps,o){
  const tasks=o.tasks||[task('T-1')];
  const page=await boot(kind==='list'?'/review':'/review/'+RID,Object.assign({actions:ALL,views:()=>[view(RID)],reviews:{[RID]:review(RID,tasks)}},o));
  const scope=kind==='list'?cardOf(RID):ids.tasks;
  const button=all(scope,n=>n.tag==='button').find(b=>b.textContent===(label==='Cancel'?'Cancel the task':label));
  if(!button)return {missing:true,labels:names(scope)};
  button.click();await sleep(40);
  const out={opened:sheet(),steps:[]};const seen=[];
  const keyed=env=>{const e=norm(env);let i=seen.indexOf(e.idempotency_key);if(i<0){seen.push(e.idempotency_key);i=seen.length-1;}out.rawKey=env.idempotency_key;e.idempotency_key='K'+i;return e;};
  for(const step of steps){
    if(step.reason!==undefined)ids['sheet-reason'].value=step.reason;
    if(step.directions!==undefined)ids['sheet-directions'].value=step.directions;
    ids['sheet-confirm'].click();await sleep(50);
    out.steps.push({posts:posts.map(keyed),after:after()});
  }
  out.stats=page.stats();return out;
}
"""


class ReviewListActionTests(unittest.TestCase):
    def run_page(self, body: str) -> dict:
        return run_node(self, SCENARIO + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "review.js")

    # ---- parity with the request's own page ----

    def assert_same(self, out: dict, kind: str = "") -> None:
        lst, page = out["list"], out["page"]
        self.assertFalse(lst.get("missing"), lst)
        self.assertFalse(page.get("missing"), page)
        self.assertEqual(page["opened"], lst["opened"], "the sheet is the same sheet" + kind)
        self.assertEqual(len(page["steps"]), len(lst["steps"]))
        for mine, theirs in zip(lst["steps"], page["steps"]):
            self.assertEqual(theirs["posts"], mine["posts"], "the controller receives the same intent" + kind)
            self.assertEqual(theirs["after"], mine["after"], "the same words and state" + kind)

    def both(self, label: str, steps: str, extra: str = "{}") -> dict:
        return self.run_page(f"""
          const extra={extra};const steps={steps};
          out.list=await act('list',{json.dumps(label)},steps,extra);out.page=await act('page',{json.dumps(label)},steps,extra);""")

    def test_approve_opens_the_same_sheet_and_sends_the_same_intent_with_the_digest_and_one_key(self) -> None:
        out = self.both("Approve", "[{}]", "{post:()=>response(200,{outcome:'SUCCEEDED',result:{}})}")
        self.assert_same(out)
        sheet = out["list"]["opened"]
        self.assertEqual(("Approve: Fix T-1", True, "Approved after reviewing the summary", False), (sheet["title"], sheet["reasonShown"], sheet["reason"], sheet["dirShown"]))
        sent = out["list"]["steps"][0]["posts"][0]
        self.assertEqual(("task.approve", "T-1", "p" * 64, {"reason": "Approved after reviewing the summary"}), (sent["intent_type"], sent["target"], sent["precondition_digest"], sent["params"]))
        self.assertTrue(out["list"]["rawKey"].startswith("ui-"))
        self.assertIn("Approved. Your decision is recorded.", out["list"]["steps"][0]["after"]["status"])
        self.assertTrue(out["list"]["steps"][0]["after"]["sheetHidden"])

    def test_approve_with_direction_needs_a_direction_and_sends_it(self) -> None:
        out = self.both("Approve with direction", "[{},{directions:'Also update the docs'}]", "{post:()=>response(200,{outcome:'SUCCEEDED',result:{message:'Your direction is recorded.'}})}")
        self.assert_same(out)
        first, second = out["list"]["steps"]
        self.assertEqual([], first["posts"])      # no direction, nothing sent
        self.assertIn("A direction is required for this choice, and nothing is approved without it.", first["after"]["err"])
        self.assertTrue(out["list"]["opened"]["dirShown"])
        sent = second["posts"][0]
        self.assertEqual(("task.approve", {"reason": "Approved with a direction", "directions": "Also update the docs"}, "w" * 64), (sent["intent_type"], sent["params"], sent["precondition_digest"]))
        self.assertTrue(second["after"]["sheetHidden"])

    def test_reject_with_direction_needs_the_direction_in_the_reason_field(self) -> None:
        out = self.both("Reject with direction", "[{},{reason:'Use the older API'}]", "{post:()=>response(200,{outcome:'SUCCEEDED',result:{}})}")
        self.assert_same(out)
        first, second = out["list"]["steps"]
        self.assertEqual("Your direction for the next attempt (kept in the audit record). The step goes back with it; nothing is canceled.", out["list"]["opened"]["reasonLabel"])
        self.assertEqual([], first["posts"])
        self.assertEqual("Please say what the next attempt should do differently. A direction is required, and nothing is sent without it.", first["after"]["err"])
        sent = second["posts"][0]
        self.assertEqual(("task.reject", "T-1", {"reason": "Use the older API"}, "q" * 64), (sent["intent_type"], sent["target"], sent["params"], sent["precondition_digest"]))
        self.assertIn("Rejected. The task goes back for rework", second["after"]["status"])

    def test_cancel_needs_a_reason_and_reads_the_current_state_for_its_digest(self) -> None:
        out = self.both("Cancel", "[{},{reason:'Asked in the wrong project'}]", "{post:()=>response(200,{outcome:'SUCCEEDED',result:{}})}")
        self.assert_same(out)
        first, second = out["list"]["steps"]
        self.assertEqual([], first["posts"])
        self.assertEqual("Please say why you are canceling this task.", first["after"]["err"])
        sent = second["posts"][0]
        self.assertEqual(("task.cancel", "T-1", {"reason": "Asked in the wrong project"}, "f" * 64), (sent["intent_type"], sent["target"], sent["params"], sent["precondition_digest"]))
        self.assertIn("Cancel requested.", second["after"]["status"])

    # ---- every outcome, same words as the request's own page ----

    def test_outcomes_are_said_in_the_same_words_on_the_list_and_on_the_request_page(self) -> None:
        cases = {
            "idempotent replay": ("response(200,{outcome:'SUCCEEDED',idempotent_replay:true,result:{}})", "The controller already had this exact request on record"),
            "412": ("response(412,{message:'The state changed.'})", "This changed while you were looking."),
            "401": ("response(401,{})", ""),
            "403": ("response(403,{message:'This token cannot approve.'})", ""),
            "422": ("response(422,{error:{message:'The step is not waiting for review any more.'}})", ""),
            "500": ("response(500,{})", ""),
        }
        for name, (answer, said) in cases.items():
            with self.subTest(outcome=name):
                out = self.both("Approve", "[{}]", "{post:()=>" + answer + "}")
                self.assert_same(out, " (" + name + ")")
                got = out["list"]["steps"][0]["after"]
                if said:
                    self.assertIn(said, got["status"])
        out = self.both("Approve", "[{}]", "{post:()=>response(401,{})}")
        self.assertFalse(out["list"]["steps"][0]["after"]["token"])      # the sign-in panel is shown, the sheet is closed
        self.assertTrue(out["list"]["steps"][0]["after"]["sheetHidden"])
        out = self.both("Approve", "[{}]", "{post:()=>response(403,{message:'This token cannot approve.'})}")
        got = out["list"]["steps"][0]["after"]
        self.assertEqual(("This token cannot approve.", False, False), (got["err"], got["sheetHidden"], got["disabled"]))      # said in the open sheet; it can be tried again
        out = self.both("Approve", "[{}]", "{post:()=>response(422,{error:{message:'The step is not waiting for review any more.'}})}")
        self.assertEqual("The controller refused: The step is not waiting for review any more.", out["list"]["steps"][0]["after"]["err"])
        out = self.both("Approve", "[{}]", "{post:()=>response(500,{})}")
        self.assertEqual("The request was not accepted (status 500). Nothing was done.", out["list"]["steps"][0]["after"]["err"])

    def test_an_unknown_outcome_keeps_the_sheet_and_the_retry_sends_the_identical_idempotency_key(self) -> None:
        out = self.both("Approve", "[{},{}]", "{post:(env,n)=>{if(n===1)throw new Error('connection dropped');return response(200,{outcome:'SUCCEEDED',result:{}});}}")
        self.assert_same(out)
        first, second = out["list"]["steps"]
        self.assertIn("it is not known whether this was done", first["after"]["err"])
        self.assertEqual((False, False), (first["after"]["sheetHidden"], first["after"]["disabled"]))
        self.assertEqual(2, len(second["posts"]))
        self.assertEqual(second["posts"][0]["idempotency_key"], second["posts"][1]["idempotency_key"])
        self.assertTrue(second["after"]["sheetHidden"])

    # ---- the list: which cards get which buttons ----

    def test_one_reviewable_step_gets_four_buttons_named_after_the_step_beside_a_canceled_sibling_or_an_approved_one(self) -> None:
        out = self.run_page(r"""
          for(const [name,sibling] of [['canceled',settled('T-2','CANCELED')],['approved',settled('T-2','ACCEPTED')]]){
            await boot('/review',{actions:ALL,views:()=>[view(RID,{tasks:[{task_id:'T-1'},{task_id:'T-2'}]})],reviews:{[RID]:review(RID,[task('T-1'),sibling])}});
            const c=cardOf(RID);const bs=all(c,n=>n.tag==='button');
            out[name]={labels:bs.map(b=>b.textContent),classes:bs.map(b=>b.className),aria:bs.map(b=>b.attrs['aria-label']),links:all(c,n=>n.tag==='a').map(n=>n.textContent),status:doc.getElementById('action-status').hidden,sheet:doc.getElementById('action-sheet').hidden};
          }""")
        for name in ("canceled", "approved"):
            got = out[name]
            self.assertEqual(["Approve", "Approve with direction", "Reject with direction", "Cancel the task"], got["labels"], name)
            self.assertEqual(["", "secondary", "secondary", "danger"], got["classes"], name)
            self.assertEqual(["Approve step: Fix T-1", "Approve with direction step: Fix T-1", "Reject with direction step: Fix T-1", "Cancel the task: Fix T-1"], got["aria"], name)
            self.assertEqual(["Open the full review"], got["links"], name)      # only the details link: no second link beside the buttons
            self.assertEqual((False, True), (got["status"], got["sheet"]), name)      # the status line is shown in list mode; the sheet is closed

    def test_the_buttons_follow_what_the_signed_in_person_may_do_and_a_reader_gets_the_cannot_decide_line(self) -> None:
        out = self.run_page(r"""
          const names_=async actions=>{await boot('/review',{actions,views:()=>[view(RID)],reviews:{[RID]:review(RID,[task('T-1',{can_cancel:false})])}});const c=cardOf(RID);
            return {buttons:names(c),links:all(c,n=>n.tag==='a').map(n=>[n.textContent,n.attrs.href]),text:cls_(c)};};
          const cls_=c=>all(c,n=>n.className==='quiet'&&n.tag==='p').map(n=>n.textContent);
          out.approveOnly=await names_(['task.approve']);out.reader=await names_([]);""")
        self.assertEqual(["Approve", "Approve with direction"], out["approveOnly"]["buttons"])
        self.assertEqual([], out["reader"]["buttons"])
        self.assertTrue(any("can read but not decide" in line for line in out["reader"]["text"]))
        self.assertIn(["Open the review", "/review/rq-0123456789abcdef"], out["reader"]["links"])

    def test_several_steps_with_choices_a_set_a_folder_step_a_stopped_step_or_nothing_to_decide_get_only_the_link(self) -> None:
        out = self.run_page(r"""
          const shapes={
            two:review(RID,[task('T-1'),task('T-2')]),
            set:review(RID,[task('T-1')],{set:{set_id:'ws-1',group_id:'g-1',state:'READY',choices:[]}}),
            folder:review(RID,[task('T-1',{folder:{path:'/x',choices:[],write:null}})]),
            stopped:review(RID,[task('T-1',{stopped:{cause_label:'x',actions:[]},choices:[{key:'r',label:'Retry',intent:'task.retry',target:'T-1',precondition_digest:'z'.repeat(64),params:{}}]})]),
            none:review(RID,[settled('T-1','ACCEPTED'),settled('T-2','CANCELED')]),
          };
          for(const [name,data] of Object.entries(shapes)){
            await boot('/review',{actions:ALL.concat(['task.retry']),views:()=>[view(RID)],reviews:{[RID]:data}});
            const c=cardOf(RID);out[name]={buttons:names(c),links:all(c,n=>n.tag==='a').map(n=>[n.textContent,n.attrs.href])};
          }""")
        for name, got in out.items():
            self.assertEqual([], got["buttons"], name)
            self.assertIn(["Open the review", "/review/rq-0123456789abcdef"], got["links"], name)

    def test_a_review_that_cannot_be_read_says_so_and_offers_the_link_and_a_retry(self) -> None:
        out = self.run_page(r"""
          await boot('/review',{actions:ALL,views:()=>[view(RID),view(RID2)],reviews:{[RID]:{__status:500,body:{}},[RID2]:null}});
          out.cards=cardList().map(c=>[names(c),all(c,n=>n.tag==='a').map(n=>n.textContent)]);""")
        self.assertEqual([[["Retry"], ["Open the review", "Open the full review"]]] * 2, out["cards"])

    def test_each_card_reads_its_own_review_and_at_most_four_are_in_flight(self) -> None:
        out = self.run_page(r"""
          const ids9=[];for(let i=0;i<9;i++)ids9.push('rq-'+String(i+1).padStart(16,'0'));
          const reviews={};ids9.forEach(id=>{reviews[id]=review(id,[task('T-'+id.slice(-2))]);});
          const page=await boot('/review',{actions:ALL,views:()=>ids9.map(id=>view(id)),reviews});await sleep(120);
          out.stats=page.stats();out.cards=cardList().length;out.withButtons=cardList().filter(c=>names(c).length===4).length;
          out.reads=page.gets.filter(u=>/\/review$/.test(u)).length;""")
        self.assertEqual((9, 9, 9, 9), (out["cards"], out["withButtons"], out["reads"], out["stats"]["reviewReads"]))
        self.assertLessEqual(out["stats"]["peak"], 4)
        self.assertGreater(out["stats"]["peak"], 1)

    def test_a_button_acts_on_its_own_card_and_not_on_another(self) -> None:
        out = self.run_page(r"""
          await boot('/review',{actions:ALL,views:()=>[view(RID),view(RID2)],reviews:{[RID]:review(RID,[task('T-1')]),[RID2]:review(RID2,[task('T-9')])},post:()=>response(200,{outcome:'SUCCEEDED',result:{}})});
          all(cardOf(RID2),n=>n.tag==='button').find(b=>b.textContent==='Approve').click();await sleep(40);out.title=ids['sheet-title'].textContent;
          ids['sheet-confirm'].click();await sleep(60);out.posts=posts.map(norm);""")
        self.assertEqual("Approve: Fix T-9", out["title"])
        self.assertEqual(["T-9"], [p["target"] for p in out["posts"]])

    # ---- the card leaves the list ----

    def test_after_a_success_the_list_is_read_again_the_card_leaves_and_the_page_says_so(self) -> None:
        out = self.run_page(r"""
          const page=await boot('/review',{actions:ALL,views:n=>n===1?[view(RID),view(RID2)]:[view(RID2)],reviews:{[RID]:review(RID,[task('T-1')]),[RID2]:review(RID2,[task('T-9')])},post:()=>response(200,{outcome:'SUCCEEDED',result:{}})});
          all(cardOf(RID),n=>n.tag==='button').find(b=>b.textContent==='Approve').click();await sleep(40);ids['sheet-confirm'].click();await sleep(150);
          out.stats=page.stats();out.cards=cardList().map(c=>c.textContent.includes(RID2));out.status=ids['action-status'].textContent;out.sheetHidden=ids['action-sheet'].hidden;""")
        self.assertEqual(2, out["stats"]["listReads"])
        self.assertGreaterEqual(out["stats"]["refreshed"], 2)      # the shell (sidebar badge) was told as well
        self.assertEqual([True], out["cards"])
        self.assertIn("Approved. Your decision is recorded.", out["status"])
        self.assertTrue(out["status"].endswith("That request is no longer waiting for your review, so it is not on this list any more."))
        self.assertTrue(out["sheetHidden"])

    def test_a_stale_action_412_reads_the_list_again_removes_the_card_and_says_so_in_plain_words(self) -> None:
        out = self.run_page(r"""
          const page=await boot('/review',{actions:ALL,views:n=>n===1?[view(RID)]:[],reviews:{[RID]:review(RID,[task('T-1')])},post:()=>response(412,{message:'stale'})});
          all(cardOf(RID),n=>n.tag==='button').find(b=>b.textContent==='Reject with direction').click();await sleep(40);ids['sheet-reason'].value='x';ids['sheet-confirm'].click();await sleep(150);
          out.stats=page.stats();out.cards=cardList().length;out.empty=ids['review-cards'].textContent;out.status=ids['action-status'].textContent;""")
        self.assertEqual(2, out["stats"]["listReads"])
        self.assertEqual(0, out["cards"])
        self.assertIn("Nothing is waiting for your review.", out["empty"])
        self.assertEqual("This changed while you were looking. The page was refreshed; look at it again before you decide. That request is no longer waiting for your review, so it is not on this list any more.", out["status"])

    def test_a_412_on_a_card_that_is_still_waiting_keeps_it_with_fresh_buttons_and_no_removal_words(self) -> None:
        out = self.run_page(r"""
          const page=await boot('/review',{actions:ALL,views:()=>[view(RID)],reviews:{[RID]:review(RID,[task('T-1')])},post:()=>response(412,{message:'stale'})});
          all(cardOf(RID),n=>n.tag==='button').find(b=>b.textContent==='Approve').click();await sleep(40);ids['sheet-confirm'].click();await sleep(150);
          out.stats=page.stats();out.buttons=names(cardOf(RID));out.status=ids['action-status'].textContent;""")
        self.assertEqual(2, out["stats"]["listReads"])
        self.assertEqual(4, len(out["buttons"]))
        self.assertEqual("This changed while you were looking. The page was refreshed; look at it again before you decide.", out["status"])

    def test_a_replay_and_a_422_read_the_list_again_and_a_401_does_not(self) -> None:
        out = self.run_page(r"""
          const run=async answer=>{const page=await boot('/review',{actions:ALL,views:()=>[view(RID)],reviews:{[RID]:review(RID,[task('T-1')])},post:()=>answer});
            all(cardOf(RID),n=>n.tag==='button').find(b=>b.textContent==='Approve').click();await sleep(40);ids['sheet-confirm'].click();await sleep(150);return page.stats().listReads;};
          out.replay=await run(response(200,{outcome:'SUCCEEDED',idempotent_replay:true}));out.r422=await run(response(422,{error:{message:'no'}}));out.r401=await run(response(401,{}));out.r403=await run(response(403,{message:'no'}));""")
        self.assertEqual((2, 2, 1, 1), (out["replay"], out["r422"], out["r401"], out["r403"]))


if __name__ == "__main__":
    unittest.main()
