"""Stage 17c (D-036): the Work page under node with the fake DOM: the long-request form, attaching documents, the cards, "Add direction".

The controller refuses what a person may not do (see test_document_requests and test_steering); here the page is checked to count to 100,000 characters, to upload each file as
soon as it is chosen and say in words what the controller found, to hold back a request while a file with possible secrets is neither removed nor sent anyway, to show long text
in part with "Show all", to list documents with a way to download them, to show each direction with the decision and the reason, and to send a direction bound to the state it
showed, with the interrupt choice only where something is running.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.test_request_pages import FAKE_DOM, TEMPLATES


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
const ACTIONS=['work.submit','work.confirm','work.discard','request.cancel','request.switch_kind','request.clear','request.restore','request.clear_finished','request.direction','task.cancel'];
const SESSION=(actions)=>({principal_id:'alex-phone',scopes:['read'],actions:actions||ACTIONS,account:{name:'Alex',role:'admin',state:'active'},accounts_in_use:true,admin:true,device:'the phone'});
const base={created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,kind:'WORK',kind_label:'Planning as work',local_only:false,cloud_fix:null,documents:[],directions:[],can_direct:false,can_interrupt:false,
  access:{level:'approve',mine:true,shared:false,can:{read:true,edit:true,review:true,approve:true}}};
const LONG='Step one of the plan. '.repeat(400);          // 8,800 characters
const working=(over)=>Object.assign({},base,{request_id:'rq-aaaaaaaaaaaaaaaa',text:'Tidy the docs',text_chars:13,text_truncated:false,state:'WORKING',state_label:'Being worked on',can_direct:true,can_interrupt:true,
  tasks:[{task_id:'T-1',title:'Update the docs',state:'RUNNING',state_label:'Being worked on',age_seconds:30,can_cancel:true,waiting:null}]},over||{});
const docs=[];                         // what the fake controller received at the upload route
let uploadAnswers={};                  // file name -> [status, body]
let uploadDelay=0;
let intentAnswer=null;                 // [status, body] the fake controller gives an intent, when a test wants a refusal
function response2(status,body,blob){return {status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body,blob:async()=>blob};}
function run2(file,pathname,routes){
  const source=fs.readFileSync(file,'utf8');
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'&&url==='/api/v1/documents'){
      const name=decodeURIComponent(options.headers['X-ForgeCommand-Document-Name']);
      docs.push({name:name,type:options.headers['Content-Type'],size:options.body.size,auth:options.headers.Authorization});
      if(uploadDelay)await sleep(uploadDelay);
      const answer=uploadAnswers[name]||[200,{document_id:'doc-'+String(docs.length).padStart(16,'0'),name:name,media_type:'text/plain',size:options.body.size,digest:'d'.repeat(64),scan:{status:'clean',summary:'No secrets were found by the controller\'s checks.',findings:[],needs_confirmation:false}}];
      return response2(answer[0],answer[1]);
    }
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return intentAnswer?response2(intentAnswer[0],intentAnswer[1]):response2(200,{outcome:'SUCCEEDED',result:{message:'The direction is recorded.'}});}
    if(url.startsWith('/api/v1/documents/'))return response2(200,{},new Blob(['file body']));
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response2(404,{});
    const value=routes[key];return response2(200,typeof value==='function'?value(url):value);};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,win(pathname),fetchImpl,setTimeout,clearTimeout);
}
function route(session,views,extra){
  return Object.assign({
    '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
    '/api/v1/session':session,'/api/v1/requests':{requests:views||[]},'/api/v1/attention':{items:[]},'/api/v1/repositories':{data:[{repository_id:'local/notes'}]},
    '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'WORKING',directions:0}},
  },extra||{});
}
const file=(name,size,type)=>({name:name,size:size,type:type||'text/plain'});
const choose=async(inputId,files)=>{ids[inputId].files=files;(ids[inputId].listeners.change||[]).forEach(f=>f());await sleep(60);};
const rows=(listId)=>all(ids[listId],n=>n.tag==='li');
const submitForm=async(text_)=>{ids['msg-text'].value=text_;(ids['composer'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(100);};      // FC-31.5: the old form is the project's message box, docked on the start view
const lastSubmit=()=>posts.filter(p=>p.intent_type==='work.submit').slice(-1)[0]||null;
"""


class TheFormTests(unittest.TestCase):
    def test_the_form_counts_to_100000_and_sends_a_long_request_whole(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("const NEW_LIMIT=100000;", js)                                      # FC-31.5: the start view's message box takes 100,000 characters (a project's takes 20,000); the script sets it
        self.assertIn("box.maxLength=NEW_LIMIT", js)
        seen = run_node(self, r"""
(async()=>{
  run2(process.argv[1],'/dashboard',route(SESSION()));await sleep(150);
  const out={};
  ids['msg-text'].value='x'.repeat(4321);(ids['msg-text'].listeners.input||[]).forEach(f=>f());out.count=ids['msg-count'].textContent;
  const text_='\u{1F600}'.repeat(100000);   // the widest text: 100,000 characters of 4 bytes each
  await submitForm(text_);
  const sent=lastSubmit();out.length=sent&&sent.params.request.length;out.kind=sent&&sent.params.kind;
  out.after=ids['msg-count'].textContent;out.said=ids['action-status'].textContent;
  await submitForm('y'.repeat(300000)+'\u{1F600}'.repeat(100000));    // far too large for one request: the page says so and sends nothing more
  out.posts=posts.filter(p=>p.intent_type==='work.submit').length;out.tooLong=ids['msg-error'].textContent;out.boxKept=ids['msg-text'].value.length;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual("4321 of 100,000 characters", seen["count"])
        self.assertEqual((200_000, "AUTO"), (seen["length"], seen["kind"]))              # JavaScript counts UTF-16 units: 100,000 emoji are 200,000
        self.assertEqual("0 of 100,000 characters", seen["after"])
        self.assertEqual(1, seen["posts"])
        self.assertIn("too long to send in one request", seen["tooLong"])                # (now said under the box, where the text stays)
        self.assertEqual(500_000, seen["boxKept"])                                        # the refused text is still in the box (300,000 + 200,000 UTF-16 units)


class AttachingTests(unittest.TestCase):
    def test_each_file_is_uploaded_when_chosen_and_the_controllers_words_are_shown(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  uploadAnswers={'env.txt':[200,{document_id:'doc-00000000000000e1',name:'env.txt',media_type:'text/plain',size:40,digest:'e'.repeat(64),scan:{status:'findings',summary:'1 possible secret found (line 2): github-token.',findings:[{line:2,rule:'github-token'}],needs_confirmation:true}}],
                 'pic.png':[200,{document_id:'doc-00000000000000e2',name:'pic.png',media_type:'image/png',size:30,digest:'f'.repeat(64),scan:{status:'not_scanned',summary:'Not scanned: pictures and PDF files cannot be checked for secrets, so check this one yourself before you send it.',findings:[],needs_confirmation:false}}],
                 'run.exe':[400,{error:'invalid_intent',message:'This file looks like a program or another binary file, so it was not accepted. Attach text and Markdown files.'}]};
  run2(process.argv[1],'/dashboard',route(SESSION()));await sleep(150);
  await choose('msg-file-input',[file('plan.md',2048,'text/markdown'),file('env.txt',40),file('pic.png',30,'image/png'),file('run.exe',100,'application/octet-stream')]);
  const out={uploads:docs.map(d=>[d.name,d.type,d.size,d.auth]),rows:rows('msg-files').map(n=>n.textContent)};
  await submitForm('Use the attached plan');out.blocked=ids['msg-error'].textContent;out.sentWhileBlocked=lastSubmit();
  const checkbox=all(ids['msg-files'],n=>n.tag==='input')[0];checkbox.checked=true;(checkbox.listeners.change||[]).forEach(f=>f());
  await submitForm('Use the attached plan');out.asked=ids['sheet-title'].textContent;out.sentBeforeAsked=lastSubmit();      /* (FC-37.10: the refused file is asked about first) */
  ids['sheet-confirm'].click();await sleep(250);out.sent=lastSubmit();out.listAfter=rows('msg-files').length;out.said=ids['action-status'].textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual([["plan.md", "text/markdown", 2048, "Bearer tok"], ["env.txt", "text/plain", 40, "Bearer tok"], ["pic.png", "image/png", 30, "Bearer tok"],
                          ["run.exe", "application/octet-stream", 100, "Bearer tok"]], seen["uploads"])
        joined = " | ".join(seen["rows"])
        self.assertIn("plan.md (2.0 KB)No secrets were found by the controller's checks.", joined)
        self.assertIn("1 possible secret found (line 2): github-token.", joined)
        self.assertIn("Send anyway (I have checked this file is safe to share)", joined)
        self.assertIn("Not scanned: pictures and PDF files cannot be checked for secrets", joined)
        self.assertIn("Not attached: This file looks like a program or another binary file", joined)      # (the message box's word for a refused file; it was "Not accepted")
        self.assertIn("The file env.txt may contain secrets. Remove it, or check \"Send anyway\"", seen["blocked"])
        self.assertIsNone(seen["sentWhileBlocked"])                                       # nothing was sent while the file was neither removed nor approved
        self.assertEqual("Send without this file?", seen["asked"])                        # FC-37.10: run.exe was refused, so the person is asked before anything is sent
        self.assertIsNone(seen["sentBeforeAsked"])
        params = seen["sent"]["params"]
        self.assertEqual(["doc-0000000000000001", "doc-00000000000000e1", "doc-00000000000000e2"], params["document_ids"])   # the refused file has no id and is not sent
        self.assertEqual(["doc-00000000000000e1"], params["send_anyway"])
        self.assertEqual(0, seen["listAfter"])                                            # the list is cleared once the request was sent

    def test_the_page_refuses_files_over_the_limits_before_uploading_them(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  run2(process.argv[1],'/dashboard',route(SESSION()));await sleep(150);
  await choose('msg-file-input',[file('huge.pdf',10*1024*1024+1,'application/pdf'),file('a.bin',9*1024*1024),file('b.bin',9*1024*1024),file('c.bin',9*1024*1024)]);
  console.log(JSON.stringify({uploads:docs.map(d=>d.name),rows:rows('msg-files').map(n=>n.textContent)}));process.exit(0);
})();""")
        self.assertEqual(["a.bin", "b.bin"], seen["uploads"])
        joined = " | ".join(seen["rows"])
        self.assertIn("larger than 10.0 MB", joined)                                      # (the message box says the size with one decimal)
        self.assertIn("at most 25.0 MB in total", joined)

    def test_a_removed_file_is_not_sent(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  run2(process.argv[1],'/dashboard',route(SESSION()));await sleep(150);
  await choose('msg-file-input',[file('a.txt',10),file('b.txt',10)]);
  const before=rows('msg-files').length;
  labelled(rows('msg-files')[0],'Remove').click();await sleep(20);
  const after=rows('msg-files').length;
  await submitForm('Use the attached file');
  console.log(JSON.stringify({before:before,after:after,ids:lastSubmit()&&lastSubmit().params.document_ids}));process.exit(0);
})();""")
        self.assertEqual((2, 1), (seen["before"], seen["after"]))
        self.assertEqual(["doc-0000000000000002"], seen["ids"])

    def test_a_request_waits_for_uploads_that_are_still_running(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  uploadDelay=400;
  run2(process.argv[1],'/dashboard',route(SESSION()));await sleep(150);
  ids['msg-file-input'].files=[file('slow.txt',10)];(ids['msg-file-input'].listeners.change||[]).forEach(f=>f());await sleep(30);
  await submitForm('Use the attached file');
  const out={blocked:ids['msg-error'].textContent,sent:lastSubmit(),uploading:rows('msg-files').map(n=>n.textContent)};
  await sleep(500);
  await submitForm('Use the attached file');
  out.sentAfter=lastSubmit()&&lastSubmit().params.document_ids;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertIn("Wait for the files to finish uploading first.", seen["blocked"])
        self.assertIsNone(seen["sent"])
        self.assertIn("Uploading and checking", seen["uploading"][0])
        self.assertEqual(["doc-0000000000000001"], seen["sentAfter"])


class TheCardsTests(unittest.TestCase):
    def test_a_long_request_is_shown_in_part_and_read_in_full_on_demand(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const preview=LONG.slice(0,2000);
  const view=working({text:preview,text_chars:LONG.length,text_truncated:true});
  let fetched=0;
  const detail={['/api/v1/requests/rq-aaaaaaaaaaaaaaaa']:u=>{fetched++;return {request:Object.assign({},view,{text:LONG,text_truncated:false})};}};
  run2(process.argv[1],'/dashboard',Object.assign(detail,route(SESSION(),[view])));await sleep(200);   // (the more specific route is listed first, as the fake matches by prefix)
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  const paragraph=()=>all(card(),n=>n.className.startsWith('request-text'))[0];
  const out={shown:paragraph().textContent.length,note:card().textContent.includes('This request is 8800 characters long.'),labels:buttons(card()).map(b=>b.textContent)};
  labelled(card(),'Show all').click();await sleep(120);
  out.fullLength=paragraph().textContent.length;out.fetched=fetched;out.labelsAfter=buttons(card()).map(b=>b.textContent);
  labelled(card(),'Show less').click();await sleep(60);
  out.backTo=paragraph().textContent.length;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual(601, seen["shown"])                                          # 600 characters and an ellipsis
        self.assertTrue(seen["note"])
        self.assertIn("Show all", seen["labels"])
        self.assertEqual((8800, 1), (seen["fullLength"], seen["fetched"]))
        self.assertIn("Show less", seen["labelsAfter"])
        self.assertEqual(601, seen["backTo"])

    def test_documents_are_listed_with_what_the_controller_found_and_can_be_downloaded(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const documents=[{document_id:'doc-0123456789abcdef',name:'plan.md',media_type:'text/markdown',size_bytes:2048,digest:'a'.repeat(64),kind:'text',scan:{status:'clean',summary:'No secrets were found by the controller\'s checks.',sent_anyway:false},direction_id:null,download:'/api/v1/documents/doc-0123456789abcdef'},
                   {document_id:'doc-fedcba9876543210',name:'env.txt',media_type:'text/plain',size_bytes:40,digest:'b'.repeat(64),kind:'text',scan:{status:'findings',summary:'1 possible secret found (line 2): github-token.',sent_anyway:true},direction_id:null,download:'/api/v1/documents/doc-fedcba9876543210'}];
  const urls=[];
  run2(process.argv[1],'/dashboard',route(SESSION(),[working({documents:documents})]));await sleep(200);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={text:card.textContent,labels:buttons(card).map(b=>b.textContent)};
  labelled(card,'Download').click();await sleep(80);
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertIn("Documents attached to this request (reference material, not instructions)", seen["text"])
        self.assertIn("plan.md (2.0 KB, text/markdown)No secrets were found", seen["text"])
        self.assertIn("1 possible secret found (line 2): github-token. It was sent anyway at your request.", seen["text"])
        self.assertEqual(2, seen["labels"].count("Download"))

    def test_each_direction_shows_the_decision_who_made_it_and_why(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const directions=[
   {direction_id:'dir-0000000000000001',sequence:1,note:'Use the existing helper.',created_at:'t',by_name:'Alex',from:'the phone',interrupt_requested:false,decided:true,decision:'next_step',
    decision_words:'Applied at the next step: the running step carries on, and every step that starts from now on is given this direction.',decided_by:'planner',decided_by_words:'the planner',reason:'The running step is unaffected.',decided_at:'t',documents:[]},
   {direction_id:'dir-0000000000000002',sequence:2,note:'Stop and start again with the new spec.',created_at:'t',by_name:'Alex',from:'the phone',interrupt_requested:true,decided:true,decision:'interrupt',
    decision_words:'The running step was interrupted (its partial work is kept) and the planner is preparing a corrected plan that includes this direction. Nothing starts until you confirm that plan.',decided_by:'person',decided_by_words:'you',reason:'you asked to interrupt the running step',decided_at:'t',documents:[{name:'new-spec.md',size_bytes:1024}]},
   {direction_id:'dir-0000000000000003',sequence:3,note:'A long one. '+'x'.repeat(900),created_at:'t',by_name:null,from:null,interrupt_requested:false,decided:false,decision:null,decision_words:'Waiting for the planner to decide what to do with this direction.',decided_by:null,decided_by_words:null,reason:null,decided_at:null,documents:[]}];
  run2(process.argv[1],'/dashboard',route(SESSION(),[working({directions:directions})]));await sleep(200);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={text:card.textContent,labels:buttons(card).map(b=>b.textContent)};
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        text = seen["text"]
        self.assertIn("Direction 1 · Alex from the phone", text)
        self.assertIn("What happened: Applied at the next step", text)
        self.assertIn("Decided by the planner. Reason: The running step is unaffected.", text)
        self.assertIn("Decided by you (you asked to interrupt). Reason: you asked to interrupt the running step", text)
        self.assertIn("Attached: new-spec.md (1.0 KB)", text)
        self.assertIn("Waiting for the planner to decide what to do with this direction.", text)
        self.assertIn("Show all", seen["labels"])                                        # the long direction is shown in part

    def test_a_direction_the_list_only_previews_is_read_in_full_on_demand(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const whole='Detail. '.repeat(2500);
  const entry=(note,truncated)=>({direction_id:'dir-0000000000000001',sequence:1,note:note,note_chars:whole.length,note_truncated:truncated,created_at:'t',by_name:'Alex',from:'the phone',interrupt_requested:false,decided:false,decision:null,
    decision_words:'Waiting for the planner to decide what to do with this direction.',decided_by:null,decided_by_words:null,reason:null,decided_at:null,documents:[]});
  const view=working({directions:[entry(whole.slice(0,2000),true)]});let fetched=0;
  const detail={['/api/v1/requests/rq-aaaaaaaaaaaaaaaa']:u=>{fetched++;return {request:Object.assign({},view,{directions:[entry(whole,false)]})};}};
  run2(process.argv[1],'/dashboard',Object.assign(detail,route(SESSION(),[view])));await sleep(200);
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  const shown=()=>all(card(),n=>n.className==='direction')[0].children[1].textContent.length;
  const out={before:shown()};
  labelled(card(),'Show all').click();await sleep(120);out.after=shown();out.fetched=fetched;
  labelled(card(),'Show less').click();await sleep(40);out.back=shown();
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual((601, 20000, 1, 601), (seen["before"], seen["after"], seen["fetched"], seen["back"]))

    def test_add_direction_is_offered_only_where_the_server_would_accept_it(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const cases={working:[working(),ACTIONS],finished:[working({can_direct:false,finished:true}),ACTIONS],noScope:[working(),['work.submit','request.cancel']],
               readOnly:[working({access:{level:'read',mine:false,shared:true,can:{read:true,edit:false,review:false,approve:false}}}),ACTIONS]};
  const out={};
  for(const name of Object.keys(cases)){
    const [view,actions]=cases[name];
    for(const key of Object.keys(ids))delete ids[key];
    run2(process.argv[1],'/dashboard',route(SESSION(actions),[view]));await sleep(180);
    const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
    out[name]=buttons(card).map(b=>b.textContent).includes('Add direction');
  }
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual({"working": True, "finished": False, "noScope": False, "readOnly": False}, seen)


class AddDirectionTests(unittest.TestCase):
    def test_the_sheet_reads_the_state_asks_for_text_and_sends_a_direction_bound_to_it(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const urls=[];
  run2(process.argv[1],'/dashboard',route(SESSION(),[working()],{'/api/v1/intents/precondition':u=>{urls.push(decodeURIComponent(u));return {precondition_digest:'c'.repeat(64),facts:{state:'WORKING',directions:2}};}}));await sleep(200);
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  labelled(card(),'Add direction').click();await sleep(120);
  const out={hidden:ids['direction-sheet'].hidden,facts:ids['direction-facts'].textContent,sendDisabled:ids['direction-send'].disabled,interruptOffered:!ids['direction-now'].disabled,plannerChosen:ids['direction-planner'].checked,urls:urls.slice(-1)};
  ids['direction-send'].click();await sleep(60);out.noText=ids['direction-error'].textContent;out.noTextShown=!ids['direction-error'].hidden;
  ids['direction-text'].value='  Use the existing helper.  ';(ids['direction-text'].listeners.input||[]).forEach(f=>f());out.count=ids['direction-count'].textContent;
  ids['direction-send'].click();await sleep(120);
  const sent=posts.filter(p=>p.intent_type==='request.direction').slice(-1)[0];
  out.sent=sent;out.closed=ids['direction-sheet'].hidden;out.said=ids['action-status'].textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertFalse(seen["hidden"])
        self.assertIn("Directions so far2", seen["facts"])
        self.assertIn("Where it stands nowworking", seen["facts"])
        self.assertFalse(seen["sendDisabled"])
        self.assertTrue(seen["interruptOffered"])
        self.assertTrue(seen["plannerChosen"])                                            # "Let the planner decide" is the default
        self.assertEqual(["/api/v1/intents/precondition?type=request.direction&target=rq-aaaaaaaaaaaaaaaa"], seen["urls"])
        self.assertIn("Please write the direction in plain words", seen["noText"])
        self.assertEqual("28 of 20,000 characters", seen["count"])
        sent = seen["sent"]
        self.assertEqual(("request.direction", "rq-aaaaaaaaaaaaaaaa", "c" * 64), (sent["intent_type"], sent["target"], sent["precondition_digest"]))
        self.assertEqual({"direction": "Use the existing helper."}, sent["params"])      # no interrupt unless the person chose it
        self.assertTrue(seen["closed"])
        self.assertEqual("The direction is recorded.", seen["said"])

    def test_choosing_to_interrupt_and_attaching_a_document_are_sent(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  run2(process.argv[1],'/dashboard',route(SESSION(),[working()]));await sleep(200);
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  labelled(card(),'Add direction').click();await sleep(120);
  ids['direction-text'].value='Start again with the new spec.';ids['direction-now'].checked=true;ids['direction-planner'].checked=false;
  await choose('direction-files',[file('new-spec.md',500,'text/markdown')]);
  const row=rows('direction-documents').map(n=>n.textContent);
  ids['direction-send'].click();await sleep(150);
  const sent=posts.filter(p=>p.intent_type==='request.direction').slice(-1)[0];
  console.log(JSON.stringify({row:row,params:sent.params,uploads:docs.map(d=>d.name)}));process.exit(0);
})();""")
        self.assertTrue(seen["params"]["interrupt"])
        self.assertEqual(["doc-0000000000000001"], seen["params"]["document_ids"])
        self.assertEqual(["new-spec.md"], seen["uploads"])
        self.assertIn("new-spec.md (500 bytes)", seen["row"][0])

    def test_interrupting_is_not_offered_when_nothing_is_running(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  run2(process.argv[1],'/dashboard',route(SESSION(),[working({can_interrupt:false})]));await sleep(200);
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  labelled(card(),'Add direction').click();await sleep(120);
  console.log(JSON.stringify({interruptDisabled:ids['direction-now'].disabled}));process.exit(0);
})();""")
        self.assertTrue(seen["interruptDisabled"])

    def test_a_changed_state_closes_the_sheet_and_a_refusal_keeps_it_open_with_the_reason(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  intentAnswer=[412,{error:'precondition_failed',message:'rq changed'}];
  run2(process.argv[1],'/dashboard',route(SESSION(),[working()]));await sleep(200);
  const card=()=>all(ids.requests,n=>n.className.includes('request-card'))[0];
  labelled(card(),'Add direction').click();await sleep(120);
  ids['direction-text'].value='A direction';ids['direction-send'].click();await sleep(150);
  const out={staleClosed:ids['direction-sheet'].hidden,staleSaid:ids['action-status'].textContent};
  intentAnswer=[422,{outcome:'FAILED',error:{message:'This request has finished, so there is no running work to steer.'}}];
  labelled(card(),'Add direction').click();await sleep(120);
  ids['direction-text'].value='Another';ids['direction-send'].click();await sleep(150);
  out.refusedOpen=!ids['direction-sheet'].hidden;out.refusedShown=ids['direction-error'].textContent;out.sendEnabled=!ids['direction-send'].disabled;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["staleClosed"])
        self.assertIn("changed while you were looking", seen["staleSaid"])
        self.assertTrue(seen["refusedOpen"])
        self.assertIn("The controller refused: This request has finished", seen["refusedShown"])
        self.assertTrue(seen["sendEnabled"])

    def test_the_page_has_no_other_way_to_post_than_the_intent_and_document_paths(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual(["/api/v1/documents", "/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/[a-z]+)'", js))))
        for forbidden in ("innerHTML", "eval(", "document.write", "localStorage.setItem('forgecommand.token"):
            self.assertNotIn(forbidden, js)


if __name__ == "__main__":
    unittest.main()
