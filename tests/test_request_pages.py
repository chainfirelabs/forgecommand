"""Stage 16b (D-023): the request-centred dashboard and the review page, checked structurally and under node with a fake DOM.

The pages are static files with no tooling harness, so their safety is checked the way Stage 16's was: structure and policy
tests on the HTML and scripts, the pages served by a real throwaway server with the strict policy, and (where node is installed)
the real scripts run against a tiny hand-rolled DOM and fake API to prove the cards, the review page and the intents they send.
"""
from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path

from forgecommand.service import CONTENT_SECURITY_POLICY
from tests.script_rules import fetch_targets, page_script, post_destinations
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.composed_pages import page_text

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
REQUEST_ID = "rq-0123456789abcdef"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.headings: list[str] = []
        self._in_heading = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag in {"h1", "h2"}:
            self._in_heading = True                                  # a heading may hold a button and spans (the collapsible cards): keep reading its text

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag: str) -> None:
        if tag in {"h1", "h2"}:
            self._in_heading = False

    def handle_data(self, data: str) -> None:
        if self._in_heading and data.strip():
            self.headings.append(data.strip())


def parse(name: str) -> tuple[str, Collector]:
    html = page_text(name)
    collector = Collector()
    collector.feed(html)
    return html, collector


class PageSafetyTests(unittest.TestCase):
    PAGES = (("dashboard.html", "dashboard.js", "/assets/dashboard.js"), ("review.html", "review.js", "/assets/review.js"))

    def test_no_inline_script_style_or_handler_and_no_third_party_code_on_either_page(self) -> None:
        for page, script, source in self.PAGES:
            with self.subTest(page):
                html, collector = parse(page)
                js = (TEMPLATES / script).read_text()
                scripts = [attrs for tag, attrs in collector.tags if tag == "script"]
                self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", source], [attrs.get("src") for attrs in scripts])  # Stage 16d: the theme script, Stage 16c: the safety bar's script, then the page's
                self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
                self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
                self.assertNotIn("javascript:", html.lower())
                self.assertNotIn("<style", html.lower())
                for tag, attrs in collector.tags:
                    self.assertNotIn("style", attrs, tag)
                    self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)
                self.assertNotRegex(html, r"(?:src|href|url\()\s*[=(]?\s*[\"']?https?://(?!chainfirelabs\.com[\"'/])")  # Stage 16d: the footer links to the maker, nothing else leaves the server
                for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie",
                                  "importScripts", "WebSocket", "EventSource", "XMLHttpRequest"):
                    self.assertNotIn(forbidden, page_script(js), forbidden)
                self.assertNotRegex(js, r"[?&]token=")
                self.assertNotIn("location.hash", js)
                self.assertNotIn("history.pushState", js)

    def test_the_token_stays_in_the_tab_and_only_intents_are_posted(self) -> None:
        for _page, script, _source in self.PAGES:
            with self.subTest(script):
                js = (TEMPLATES / script).read_text()
                self.assertIn("sessionStorage", js)
                self.assertIn("credentials:'omit'", js)
                self.assertIn("Authorization", js)
                self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/intents)'", js))))
                # Stage 17c: the Work page also uploads attached documents (one more POST, to the documents path only); nothing else is ever posted.
                documents = script == "dashboard.js"
                step_up = script in ("review.js", "dashboard.js")      # (PX-1g-2: the Review page also posts the step-up, to its one path, for a publication approval; PX-1i-2: so does the Work page, for Finalize this result)
                self.assertEqual({"/api/v1/intents"} | ({"/api/v1/documents"} if documents else set()) | ({"/api/v1/step-up"} if step_up else set()), post_destinations(js))
                self.assertEqual(sorted(["var:path", "/api/v1/intents"] + (["/api/v1/documents"] if documents else []) + (["/api/v1/step-up"] if step_up else [])), fetch_targets(js))
                self.assertEqual(["/api/v1/step-up"] if step_up else [], sorted(set(re.findall(r"fetch\('(/api/v1/step-up)'", js))))
                self.assertEqual(["/api/v1/documents"] if documents else [], sorted(set(re.findall(r"fetch\('(/api/v1/documents)'", js))))
                self.assertEqual([], re.findall(r"method:'(?:PUT|PATCH|DELETE)'", js))

    def test_every_control_is_labelled_on_both_pages(self) -> None:
        for page, _script, _source in self.PAGES:
            with self.subTest(page):
                html, collector = parse(page)
                labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
                for tag, attrs in collector.tags:
                    if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                        self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label") or attrs.get("aria-labelledby"), attrs)
                    if tag == "button":
                        self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
                self.assertIn('lang="en"', html)
                self.assertIn('name="viewport"', html)
                self.assertIn("aria-live", html)
                self.assertIn('role="alertdialog"', html)
                self.assertRegex(html, r'<input id="token-input"[^>]*type="password"')

    def test_scripts_label_the_controls_they_create(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        # The choice form is built in script: its select and input must be labelled with htmlFor.
        self.assertIn("htmlFor", js)
        self.assertIn("aria-live", page_text("dashboard.html"))
        self.assertIn("role','list'", js)

    def test_the_pages_work_on_a_phone_screen_and_respect_motion_and_contrast_settings(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("min-block-size:44px", css)
        self.assertIn("(max-width:", css)
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn("prefers-contrast", css)
        self.assertIn("focus-visible", css)
        self.assertIn(".button-link{", css)
        self.assertIn("ul.plain.planner-questions li{white-space:pre-wrap}", css)      # FC-29 C-3: only the planner's question lists keep their line breaks ...
        self.assertNotIn("ul.plain li{white-space:pre-wrap", css)                       # ... every other plain list wraps normally
        self.assertIn("listLines(card,'Questions the planner asked',view.questions,'planner-questions')", (TEMPLATES / "dashboard.js").read_text())
        self.assertNotRegex(css, r"url\(\s*[\"']?https?:")

    def test_polling_is_bounded_visible_only_and_one_request_at_a_time(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("visibilitychange", js)
        self.assertIn("visibilityState", js)
        self.assertIn("ACT.polling", js)
        self.assertIn("4000:15000", js)
        self.assertIn("Math.min(60000", js)


class DashboardStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html, self.collector = parse("dashboard.html")
        self.js = (TEMPLATES / "dashboard.js").read_text()

    def test_the_sections_follow_the_request_from_question_to_result(self) -> None:
        # FC-31.5 (D-108): "Ask or request" is the message box docked under the two collapsed lines now, so the order is the headline, Your requests, User attention required, then the box.
        wanted = ['id="greeting"', "Your requests", "User attention required", 'id="start-dock"']
        positions = [self.html.index(f">{title}<") if f">{title}<" in self.html else self.html.index(title) for title in wanted]
        self.assertEqual(sorted(positions), positions, positions)
        # Stage 16c: the controller panels moved to the Status page; the Work page is the request flow only.
        self.assertNotIn("controller-details", self.html)
        self.assertNotIn("Controller and safety", self.html)

    def test_needed_ids_are_present(self) -> None:
        ids = {attrs["id"] for _tag, attrs in self.collector.tags if attrs.get("id")}
        for needed in ("start-new", "start-dock", "composer", "msg-text", "msg-send", "work-repository", "work-risk", "requests", "needs-you", "action-sheet", "action-status",
                       "sheet-confirm", "sheet-cancel", "token-form", "refresh", "request-announce"):
            self.assertIn(needed, ids)

    def test_ask_or_request_is_the_message_box_and_the_repository_and_risk_are_optional(self) -> None:
        # FC-31.5 (D-108): the old form is the project's own message box, docked on the start view; its limit is set by the script, and the repository and risk sit in a closed Options line.
        self.assertNotIn("Ask or request", self.html)
        self.assertNotIn("Act from here", self.html)
        self.assertRegex(self.html, r"<details id=\"start-options\" class=\"options start-options\"><summary>")
        self.assertNotRegex(self.html[self.html.index('id="start-options"'):][:60], r"\bopen\b")      # closed until the person opens it
        self.assertIn("The controller decides which it is", self.html)
        self.assertIn("const NEW_LIMIT=100000;", self.js)
        self.assertIn("box.maxLength=NEW_LIMIT", self.js)

    def test_what_needs_you_never_offers_a_command_as_the_only_action(self) -> None:
        self.assertIn("there is no button for it", self.js)
        self.assertIn("For reference, the command on the workstation", self.js)
        # The command is only ever rendered as a quiet hint, after the buttons.
        self.assertNotIn("Run this command", self.js)
        self.assertNotRegex(self.html, r"forgecommand (task|run|objective)")

    def test_state_is_always_written_in_words(self) -> None:
        self.assertIn("Where it stands", self.js)
        self.assertIn("view.state_label", self.js)
        self.assertIn("view.kind_label", self.js)
        self.assertIn("Answer as a question instead", self.js)
        self.assertIn("Plan as work instead", self.js)


class ReviewStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html, self.collector = parse("review.html")
        self.js = (TEMPLATES / "review.js").read_text()

    def test_review_page_has_its_regions_and_a_way_back(self) -> None:
        ids = {attrs["id"] for _tag, attrs in self.collector.tags if attrs.get("id")}
        for needed in ("summary", "tasks", "steps", "action-sheet", "sheet-confirm", "sheet-reason", "token-form", "state", "back-link", "action-status"):
            self.assertIn(needed, ids)
        self.assertIn('href="/work"', self.html)  # Stage 16c: the Work page is /work (/dashboard still serves it)
        self.assertEqual(["Review", "Access token needed", "Requests waiting for your review", "Summary", "Next steps"], self.collector.headings)      # FC-31.8b: the list section shares the page

    def test_review_page_labels_claims_and_never_runs_a_command(self) -> None:
        self.assertIn("the worker\\'s claim, not verified", self.js)
        self.assertIn("the reviewer\\'s words", self.js)
        self.assertIn("this page does not run them", self.js)
        self.assertIn("noopener noreferrer", self.js)
        self.assertIn("github\\.com", self.js)

    def test_review_decisions_use_the_existing_intents_only(self) -> None:
        for intent in ("task.cancel",):
            self.assertIn(intent, self.js)
        self.assertNotIn("work.submit", self.js)
        self.assertIn("publication.approve_local", self.js)      # (PX-1g-2: the page sends it, only with a step-up proof bound to the plan digest; publication.attest and publication.verify as in PX-1b)
        self.assertRegex(self.js, r"step_up:state\.proof")


class PagesServedTests(ActionWorld):
    def fetch(self, path: str, token: bool = False) -> tuple[int, dict, bytes]:
        headers = self.bearer(self.phone) if token else {}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=headers)

    def test_the_review_shell_is_served_without_a_token_with_the_strict_policy(self) -> None:
        for path in (f"/review/{REQUEST_ID}", "/assets/review.js", "/assets/dashboard.css"):
            status, headers, body = self.fetch(path)
            self.assertEqual(200, status, path)
            self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"], path)
            self.assertEqual("no-store", headers["cache-control"])
            self.assertEqual("DENY", headers["x-frame-options"])
            self.assertEqual("nosniff", headers["x-content-type-options"])
            self.assertNotIn("set-cookie", headers)
        status, _headers, body = self.fetch(f"/review/{REQUEST_ID}")
        self.assertIn(b"/assets/review.js", body)
        self.assertNotIn(b"rq-0123456789abcdef", body)  # the shell holds no request data

    def test_other_review_paths_are_not_found(self) -> None:
        for path in ("/review/bad", f"/review/{REQUEST_ID}/extra", "/review/rq-ZZZZ"):
            self.assertEqual(404, self.fetch(path, token=True)[0], path)
            self.assertEqual(401, self.fetch(path)[0], path)  # like every unknown path, it needs a token before it says anything
        for path in ("/review", "/review/"):      # FC-31.8b: the waiting-for-review list; a trailing slash is stripped before any lookup, as for every page
            self.assertEqual(200, self.fetch(path, token=True)[0], path)

    def test_the_review_data_still_needs_the_read_scope(self) -> None:
        status, _headers, _body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", f"/api/v1/requests/{REQUEST_ID}/review")
        self.assertEqual(401, status)


FAKE_DOM = r"""
const fs=require('fs');
class Node_{constructor(tag){this.tag=tag;this.kids=[];this.parent=null;this.attrs={};this.dataset={};this.listeners={};this.className='';this.hidden=false;this._text='';this.value='';this.disabled=false;this.tabIndex=0;this.id='';}
  get children(){return this.kids.filter(k=>k.tag!=='#text');}
  get childNodes(){return this.kids;}
  get textContent(){return this._text+this.kids.map(k=>k.textContent).join('');}
  set textContent(v){this.kids.forEach(k=>{k.parent=null;});this.kids=[];this._text=String(v);}
  append(...nodes){nodes.forEach(n=>{if(typeof n==='string')n=text(n);n.parent=this;this.kids.push(n);});}
  replaceChildren(...nodes){this.kids.forEach(k=>{k.parent=null;});this.kids=[];this._text='';this.append(...nodes);}
  remove(){if(this.parent){this.parent.kids=this.parent.kids.filter(k=>k!==this);this.parent=null;}}
  contains(n){for(let c=n;c;c=c.parent)if(c===this)return true;return false;}
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}
  setAttribute(k,v){this.attrs[k]=String(v);if(k==='id')this.id=String(v);}
  getAttribute(k){return this.attrs[k];}
  querySelector(){return new Node_('p');}
  querySelectorAll(){return [];}
  focus(){}
  scrollIntoView(){}
  click(){(this.listeners.click||[]).forEach(f=>f({preventDefault(){},key:''}));}
}
function text(s){const n=new Node_('#text');n._text=String(s);return n;}
function walk(n,visit){visit(n);n.kids.forEach(k=>walk(k,visit));}
function all(n,pred){const out=[];walk(n,x=>{if(pred(x))out.push(x);});return out;}
function buttons(n){return all(n,x=>x.tag==='button'||x.tag==='a');}
function labelled(n,label){return buttons(n).find(b=>b.textContent===label);}
const ids={};
const doc={body:new Node_('body'),visibilityState:'visible',listeners:{},
  getElementById(id){return ids[id]||(ids[id]=Object.assign(new Node_('div'),{id}));},
  createElement(tag){return new Node_(tag);},createTextNode(s){return text(s);},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},activeElement:null};
const store={'forgecommand.token':'tok'};
const posts=[];
function response(status,body){return {status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body};}
function win(pathname){return {sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=i+1;return a;}},location:{pathname}};}
function run(file,pathname,routes){
  const source=fs.readFileSync(file,'utf8');
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return response(200,{outcome:'SUCCEEDED',result:{}});}
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{});
    const value=routes[key];const given=typeof value==='function'?value(url):value;return given&&given.__status?response(given.__status,given.body):response(200,given);};      // {__status,body} answers with that status
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,win(pathname),fetchImpl,setTimeout,clearTimeout);
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
"""

DASHBOARD_SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const base={request_id:RID,created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:null,new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null};
const views=[
 Object.assign({},base,{request_id:'rq-aaaaaaaaaaaaaaaa',text:'Why is the sky blue?',state:'ANSWERED',state_label:'Answered',kind:'QUESTION',kind_label:'Answering as a question',sort_reason:'It asks for an explanation.',can_switch:true,
   answer:{text:'Because of Rayleigh scattering.',truncated:false}}),
 Object.assign({},base,{request_id:'rq-bbbbbbbbbbbbbbbb',text:'Tidy the docs',state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',kind:'WORK',kind_label:'Planning as work',can_cancel:true,can_switch:true,switch_to:'QUESTION',plan_id:'wp-0123456789abcdef',
   plan:{plan_id:'wp-0123456789abcdef',plan_digest:'d'.repeat(64),request:'Tidy the docs',risk:'MEDIUM',expires_at:'2026-10-08T10:30:00+00:00',view:{repositories:['local/notes'],task_count:1,tasks:[{title:'Update docs',depends_on:[],writes:['docs/**']}],checks:['python -m unittest'],capabilities:['implementation'],dispatch:'Confirming creates the new folder. Confirming starts 1 task.',
     new_project:{name:'notes',path:'/home/x/projects/notes',repository_id:'local/notes',words:'Confirming creates the new folder.'}}}}),
 Object.assign({},base,{request_id:'rq-cccccccccccccccc',text:'Where should this go?',state:'NEEDS_CHOICE',state_label:'Needs your choice',kind:'WORK',kind_label:'Planning as work',reason:'Choose which repository this work belongs in.',can_cancel:true,can_switch:true,needs_choice:{repositories:['example/forgecommand','local/notes']}}),
 Object.assign({},base,{request_id:'rq-dddddddddddddddd',text:'Add a feature',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',questions:['Which check should change?'],can_direct:true,
   tasks:[{task_id:'T-1',title:'Add the feature',state:'READY',state_label:'Ready: waiting for a worker',age_seconds:30,can_cancel:true,
     waiting:{code:'NO_WORKER_FOR_ROLE',forever:true,words:'Waiting: no worker is configured for the role x.',evidence:'no eligible capability'}}]}),
 Object.assign({},base,{request_id:'rq-eeeeeeeeeeeeeeee',text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',kind:'WORK',kind_label:'Planning as work',
   tasks:[{task_id:'T-2',title:'Fix it',state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',age_seconds:5,can_cancel:true,waiting:null}],
   review:{available:true,url:'/review/rq-eeeeeeeeeeeeeeee'},result:{headline:'1 file(s) changed; checks 1 of 1 passed.',reviewer:['T-2: independent review passed'],claims:[{task_id:'T-2',label:'The worker\'s own summary (claim)',text:'I fixed it'}]},next_steps:['Open the review page.']}),
 Object.assign({},base,{request_id:'rq-ffffffffffffffff',text:'Fix the missing file',state:'FAILED',state_label:'Could not finish',kind:'WORK',kind_label:'Planning as work',reason:'The planner needs more detail.',questions:['Which file should change?','Long question '+('q'.repeat(460))+' QUESTION_TAIL'],finished:true,can_direct:true}),
];
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:['work.submit','work.confirm','work.discard','request.cancel','request.switch_kind','request.direction','task.cancel','task.approve','controller.pause','controller.resume','controller.drain','controller.undrain','controller.emergency_stop','controller.clear_emergency_stop']},
 '/api/v1/requests':{requests:views},
 '/api/v1/attention':{items:[
   {kind:'APPROVAL',subject:'T-2',title:'Task T-2 is waiting for your decision',facts:[{label:'Task',value:'T-2'}],evidence:[],choices:[{key:'a',label:'Approve',effect:'x',intent:'task.approve',target:'T-2',human_only:true,needs_reason:true,default_reason:'ok',precondition_digest:'p'.repeat(64),params:{}}],command:'forgecommand task approve T-2'},
   {kind:'QUALIFICATION',subject:'qualification',title:'A model qualification needs action',facts:[{label:'What',value:'expires soon'}],evidence:[],choices:[],command:'forgecommand qualification run'},
   {kind:'WORK_PLAN',subject:'wp-0123456789abcdef',title:'Plan waiting',facts:[],evidence:[],choices:[]}]},
 '/api/v1/repositories':{data:[{repository_id:'example/forgecommand'}]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'PLAN_READY',status:'READY',plan_digest:'d'.repeat(64),task_id:'T-1',paused:false,questions:['Which file should change?']}},
};
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const requests=ids.requests;const cards=all(requests,n=>n.className.includes('request-card'));
  const out={cardCount:cards.length,headings:all(ids['needs-you'],n=>n.tag==='h3').length,text:requests.textContent,needs:ids['needs-you'].textContent,
    labels:buttons(requests).map(b=>b.textContent),links:all(requests,n=>n.tag==='a').map(n=>n.href),dockHidden:ids['start-dock'].hidden,
    selects:all(requests,n=>n.tag==='select').map(n=>n.id),inputs:all(requests,n=>n.tag==='input').map(n=>n.id),labelFors:all(requests,n=>n.tag==='label').map(n=>n.htmlFor),
    state:ids.state.textContent,needsButtons:buttons(ids['needs-you']).map(b=>b.textContent)};
  // Cancel the plan-ready request: sheet opens, shows state, confirm posts request.cancel with the digest and an idempotency key.
  const planCard=cards.find(c=>c.textContent.includes('Tidy the docs'));
  labelled(planCard,'Cancel').click();await sleep(60);
  out.sheetTitle=ids['sheet-title'].textContent;out.sheetDisabled=ids['sheet-confirm'].disabled;
  ids['sheet-confirm'].click();await sleep(60);out.noReasonPosted=posts.some(p=>p.intent_type==='request.cancel');      // FC-31.2: a person says why
  ids['sheet-reason'].value='Asked in the wrong project';ids['sheet-confirm'].click();await sleep(60);
  out.cancelPost=posts.find(p=>p.intent_type==='request.cancel')||null;
  // Switch the answered question to work.
  const answered=cards.find(c=>c.textContent.includes('Why is the sky blue'));
  labelled(answered,'Plan as work instead').click();await sleep(60);ids['sheet-confirm'].click();await sleep(60);
  out.switchPost=posts.find(p=>p.intent_type==='request.switch_kind')||null;
  // Choose a repository for the request that needs a choice.
  const choice=cards.find(c=>c.textContent.includes('Where should this go'));
  const select=all(choice,n=>n.tag==='select')[0];select.value='local/notes';(select.listeners.change||[]).forEach(f=>f());
  labelled(choice,'Plan as work').click();await sleep(60);ids['sheet-confirm'].click();await sleep(60);
  out.choicePost=posts.filter(p=>p.intent_type==='request.switch_kind')[1]||null;
  const clarification=cards.find(c=>c.textContent.includes('Fix the missing file'));
  out.clarificationLabels=buttons(clarification).map(b=>b.textContent);
  labelled(clarification,'Answer planner questions').click();await sleep(60);
  out.clarificationTitle=ids['direction-title'].textContent;out.clarificationQuestions=ids['direction-facts'].textContent;
  ids['direction-text'].value='src/app.py';(ids['direction-text'].listeners.input||[]).forEach(f=>f());ids['direction-send'].click();await sleep(60);
  out.answerPost=posts.find(p=>p.intent_type==='request.direction')||null;
  // Submit a new request: the model sorts it.
  doc.getElementById('work-risk').value='MEDIUM';ids['msg-text'].value='What is 2+2?';(ids['composer'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(80);
  out.submitPost=posts.find(p=>p.intent_type==='work.submit')||null;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

REVIEW_SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const summary={goal:'Fix the bug',repository_id:'local/notes',branch:'forgecommand/T-2/1',risk:'MEDIUM',attempt:1,attempts_allowed:3,base_sha:'a'.repeat(40),candidate_sha:'b'.repeat(40),verified:true,
  files:[{path:'docs/guide.md',added:3,removed:1}],files_total:1,files_truncated:false,lines_available:true,lines_added:3,lines_removed:1,checks:[{command:'python -m unittest',passed:true}],checks_total:1,
  review:{decision:'PASS',independence:'MODEL',reasons:['looks fine']},worker_claim:'I fixed it',rollout_mode:'SHADOW',notes:[],diff_available:true};
const data={request:{request_id:RID,text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'MEDIUM',repository_id:'local/notes',new_project:null},
  result:{headline:'1 file(s) changed (+3 -1 lines); the controller\'s checks: 1 of 1 passed.',reviewer:['T-2: independent review passed'],claims:[]},
  tasks:[{task_id:'T-2',title:'Fix it',state:'HUMAN_APPROVAL_REQUIRED',state_label:'Ready for your review',can_cancel:true,waiting:null,summary,
    choices:[{key:'a',label:'Approve',effect:'Approving lets the controller integrate this change.',intent:'task.approve',target:'T-2',human_only:true,needs_reason:true,default_reason:'Approved after reviewing the summary',precondition_digest:'p'.repeat(64),params:{}},
             {key:'r',label:'Reject',effect:'Rejecting sends it back.',intent:'task.reject',target:'T-2',human_only:false,needs_reason:true,default_reason:'Rejected',precondition_digest:'q'.repeat(64),params:{}}],
    publication:{published:true,remote:'origin',remote_branch:'refs/heads/forgecommand/T-2',remote_link:'https://github.com/o/r/tree/forgecommand/T-2',commands:[]}},
   {task_id:'T-3',title:'Docs',state:'ACCEPTED',state_label:'Done: accepted',can_cancel:false,waiting:null,summary:null,choices:[],publication:{published:false,commands:['git -C /x log --oneline abc..branch','git -C /x push origin branch']}}],
  next_steps:['T-3: publishing is manual.']};
let diffCalls=0;
const routes={
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:['task.approve','task.reject','task.retry','task.cancel']},
 ['/api/v1/requests/'+RID+'/review']:data,
 ['/api/v1/requests/'+RID+'/diff']:u=>{diffCalls++;return {diff:diffCalls===1?'+one\n+two':'+three',lines_shown:2,lines_total:3,offset:diffCalls===1?0:2,next_offset:diffCalls===1?2:null,truncated:diffCalls===1,pointer:'x'};},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
};
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  const out={state:ids.state.textContent,pills:ids['summary-pills'].textContent,summary:ids.summary.textContent,tasks:ids.tasks.textContent,steps:ids.steps.textContent,tables:all(ids.tasks,n=>n.tag==='table').length,
    links:all(ids.tasks,n=>n.tag==='a').map(n=>({href:n.href,rel:n.rel})),pres:all(ids.tasks,n=>n.tag==='pre').map(n=>n.textContent),labels:buttons(ids.tasks).map(b=>b.textContent)};
  labelled(ids.tasks,'Show diff').click();await sleep(60);
  out.diffAfterOne=all(ids.tasks,n=>n.className==='diff').map(n=>n.textContent);
  const more=labelled(ids.tasks,'Show more');out.moreHidden=more.hidden;more.click();await sleep(60);
  out.diffAfterTwo=all(ids.tasks,n=>n.className==='diff').map(n=>n.textContent);out.moreHiddenAfter=more.hidden;
  labelled(ids.tasks,'Approve').click();await sleep(60);
  out.sheetReasonShown=!ids['sheet-reason-wrap'].hidden;out.sheetReason=ids['sheet-reason'].value;
  ids['sheet-confirm'].click();await sleep(60);
  out.approvePost=posts.find(p=>p.intent_type==='task.approve')||null;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""

CLEAR_SCENARIO = FAKE_DOM + r"""
const ACTIONS=__ACTIONS__;
const base={created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:null,new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,asked_by:'reader-phone'};
const finished=(id,text,state,label,more)=>Object.assign({},base,{request_id:id,text:text,state:state,state_label:label,kind:'QUESTION',kind_label:'Answering as a question',finished:true,can_clear:true},more||{});
const live=Object.assign({},base,{request_id:'rq-cccccccccccccccc',text:'Add a feature',state:'PLAN_READY',state_label:'Plan ready: confirm or discard it',kind:'WORK',kind_label:'Planning as work',can_cancel:true,can_switch:true,switch_to:'QUESTION'});
const active=[finished('rq-aaaaaaaaaaaaaaaa','Why is the sky blue?','ANSWERED','Answered',{answer:{text:'Because of Rayleigh scattering.',truncated:false},can_switch:true}),
  finished('rq-bbbbbbbbbbbbbbbb','Tidy the docs','CANCELLED','Canceled',{kind:'WORK',kind_label:'Planning as work',reason:'Canceled by you before anything was started.'}),live];
const hidden=[Object.assign(finished('rq-dddddddddddddddd','What is a monad?','ANSWERED','Answered'),{can_clear:false,cleared:true,cleared_at:'2026-10-08T11:00:00+00:00',cleared_by:'tablet'})];
const urls=[];
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'reader-phone',scopes:['read'],actions:ACTIONS},
 '/api/v1/requests':u=>{urls.push(u);return {requests:u.includes('cleared=1')?hidden:active};},
 '/api/v1/attention':{items:[]},
 '/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'ANSWERED',finished:true,cleared:true,count:2,request_ids:['rq-aaaaaaaaaaaaaaaa','rq-bbbbbbbbbbbbbbbb']}},
};
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const requests=ids.requests;const cards=all(requests,n=>n.className.includes('request-card'));
  const card=text_=>cards.find(c=>c.textContent.includes(text_));
  const out={cardCount:cards.length,answeredLabels:buttons(card('Why is the sky blue')).map(b=>b.textContent),workLabels:buttons(card('Add a feature')).map(b=>b.textContent),
    cancelledLabels:buttons(card('Tidy the docs')).map(b=>b.textContent),askedFrom:card('Why is the sky blue').textContent.includes('Asked from reader-phone'),
    clearAllHidden:ids['clear-finished'].hidden,toggle:ids['show-cleared'].textContent,pressed:ids['show-cleared'].attrs['aria-pressed'],meta:ids['requests-meta'].textContent};
  if(ACTIONS.length){
    labelled(card('Why is the sky blue'),'Clear').click();await sleep(60);
    out.clearTitle=ids['sheet-title'].textContent;out.clearBody=ids['sheet-body'].textContent;out.clearConfirm=ids['sheet-confirm'].textContent;
    ids['sheet-confirm'].click();await sleep(60);
    out.clearPost=posts.find(p=>p.intent_type==='request.clear')||null;
    ids['clear-finished'].click();await sleep(60);
    out.allTitle=ids['sheet-title'].textContent;out.allBody=ids['sheet-body'].textContent;out.allConfirm=ids['sheet-confirm'].textContent;
    ids['sheet-confirm'].click();await sleep(60);
    out.allPost=posts.find(p=>p.intent_type==='request.clear_finished')||null;
  }
  ids['show-cleared'].click();await sleep(120);
  const shown=all(ids.requests,n=>n.className.includes('request-card'));
  out.clearedUrls=urls.filter(u=>u.includes('cleared=1'));out.clearedToggle=ids['show-cleared'].textContent;out.clearedPressed=ids['show-cleared'].attrs['aria-pressed'];
  out.clearedCount=shown.length;out.clearedText=ids.requests.textContent;out.clearedLabels=buttons(ids.requests).map(b=>b.textContent);out.clearedMeta=ids['requests-meta'].textContent;
  out.clearAllHiddenWhileShowingCleared=ids['clear-finished'].hidden;
  if(ACTIONS.length){
    labelled(shown[0],'Restore').click();await sleep(60);
    out.restoreTitle=ids['sheet-title'].textContent;ids['sheet-confirm'].click();await sleep(60);
    out.restorePost=posts.find(p=>p.intent_type==='request.restore')||null;
  }
  ids['show-cleared'].click();await sleep(120);
  out.backToggle=ids['show-cleared'].textContent;out.backCount=all(ids.requests,n=>n.className.includes('request-card')).length;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


class NodeSmokeTests(unittest.TestCase):
    def run_node(self, scenario: str, script: str) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_the_scripts_parse(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        for script in ("dashboard.js", "review.js"):
            done = subprocess.run([node, "--check", str(TEMPLATES / script)], capture_output=True, text=True, timeout=60)
            self.assertEqual(0, done.returncode, done.stderr)

    def test_the_dashboard_draws_a_card_for_each_request_and_sends_the_right_intents(self) -> None:
        seen = self.run_node(DASHBOARD_SCENARIO, "dashboard.js")
        self.assertEqual(6, seen["cardCount"])
        text = seen["text"]
        for phrase in ("Answering as a question", "Planning as work", "Why is the sky blue?", "Because of Rayleigh scattering.", "the model's words, not verified", "Which check should change?",
                       "Plan ready: confirm or discard it", "Confirming creates the new folder.", "Needs your choice", "Choose which repository this work belongs in.",
                       "no worker is configured for the role x.", "The controller's recorded reason: no eligible capability", "Ready for your review",
                       "1 file(s) changed; checks 1 of 1 passed.", "independent review passed", "I fixed it", "Open the review page."):
            self.assertIn(phrase, text, phrase)
        labels = seen["labels"]
        for label in ("Cancel", "Answer as a question", "Plan as work", "Plan as work instead", "Answer as a question instead", "Cancel the task", "Confirm the plan", "Discard the plan", "Review"):
            self.assertIn(label, labels, label)
        self.assertIn("Answer planner questions", seen["clarificationLabels"])
        self.assertIn("Which file should change?", seen["clarificationQuestions"])
        self.assertIn("QUESTION_TAIL", seen["clarificationQuestions"])
        self.assertEqual("Answer planner questions", seen["clarificationTitle"])
        self.assertEqual(["/review/rq-eeeeeeeeeeeeeeee"], seen["links"])
        self.assertEqual(1, len(seen["selects"]))
        self.assertEqual(seen["selects"] + seen["inputs"], seen["labelFors"])
        self.assertFalse(seen["dockHidden"])
        self.assertEqual("Work page loaded.", seen["state"])
        # "What needs you": a button for the decision, an explanation (and only a quiet hint) for the item with none, no plan items.
        needs = seen["needs"]
        self.assertIn("Task T-2 is waiting for your decision", needs)
        self.assertIn("there is no button for it", needs)
        self.assertIn("For reference, the command on the workstation: forgecommand qualification run", needs)
        self.assertNotIn("Plan waiting", needs)
        self.assertIn("Approve", seen["needsButtons"])
        # Cancel -> sheet -> confirm posts request.cancel bound to the digest just read.
        self.assertEqual("Cancel this request", seen["sheetTitle"])
        post = seen["cancelPost"]
        self.assertIsNotNone(post)
        self.assertFalse(seen["noReasonPosted"])      # (confirming with no reason sent nothing)
        self.assertEqual(("request.cancel", "rq-bbbbbbbbbbbbbbbb", "f" * 64, {"reason": "Asked in the wrong project"}), (post["intent_type"], post["target"], post["precondition_digest"], post["params"]))
        self.assertRegex(post["idempotency_key"], r"^ui-[0-9a-f]{32}$")
        switch = seen["switchPost"]
        self.assertEqual(("request.switch_kind", "rq-aaaaaaaaaaaaaaaa", {"kind": "WORK"}), (switch["intent_type"], switch["target"], switch["params"]))
        choice = seen["choicePost"]
        self.assertEqual(("rq-cccccccccccccccc", {"kind": "WORK", "repository_id": "local/notes"}), (choice["target"], choice["params"]))
        submit = seen["submitPost"]
        self.assertEqual(("work.submit", "work"), (submit["intent_type"], submit["target"]))
        answer = seen["answerPost"]
        self.assertIsNotNone(answer)
        self.assertEqual(("request.direction", "rq-ffffffffffffffff", {"direction": "src/app.py"}), (answer["intent_type"], answer["target"], answer["params"]))
        self.assertEqual(("What is 2+2?", "AUTO", "MEDIUM"), (submit["params"]["request"], submit["params"]["kind"], submit["params"]["risk"]))

    def test_the_review_page_shows_what_was_done_and_decides_through_the_sheet(self) -> None:
        seen = self.run_node(REVIEW_SCENARIO, "review.js")
        self.assertEqual("", seen["state"])      # FC-31.6e2a (D-122): a full read leaves the line empty
        for phrase in ("Fix the bug", "independent review passed"):
            self.assertIn(phrase, seen["summary"])
        self.assertIn("Ready for your review", seen["pills"])      # FC-31.6e3b (D-125): the state is a pill beside the heading, not a row
        tasks = seen["tasks"]
        for phrase in ("docs/guide.md", "Passed: python -m unittest", "looks fine", "the reviewer's words, not verified", "the worker's claim, not verified", "I fixed it",
                       "Published and verified: remote origin, branch refs/heads/forgecommand/T-2.", "Not published. Publishing is a manual step", "Done: accepted"):
            self.assertIn(phrase, tasks, phrase)
        self.assertEqual(1, seen["tables"])
        self.assertEqual([{"href": "https://github.com/o/r/tree/forgecommand/T-2", "rel": "noopener noreferrer"}], seen["links"])
        self.assertEqual(["git -C /x log --oneline abc..branch\ngit -C /x push origin branch"], seen["pres"])
        for label in ("Approve", "Reject", "Cancel the task", "Show diff"):
            self.assertIn(label, seen["labels"], label)
        self.assertIn("T-3: publishing is manual.", seen["steps"])
        # The diff is paged: the first page on "Show diff", the rest on "Show more" (which then disappears).
        self.assertEqual(["+one\n+two"], seen["diffAfterOne"])
        self.assertFalse(seen["moreHidden"])
        self.assertEqual(["+one\n+two\n+three"], seen["diffAfterTwo"])
        self.assertTrue(seen["moreHiddenAfter"])
        # Approve opens the sheet with a reason prefilled and posts the intent with the choice's digest.
        self.assertTrue(seen["sheetReasonShown"])
        self.assertEqual("Approved after reviewing the summary", seen["sheetReason"])
        post = seen["approvePost"]
        self.assertEqual(("task.approve", "T-2", "p" * 64, "Approved after reviewing the summary"), (post["intent_type"], post["target"], post["precondition_digest"], post["params"]["reason"]))


CLEAR_ACTIONS = ["work.submit", "request.cancel", "request.clear", "request.clear_finished", "request.restore", "request.switch_kind"]


class ClearPageTests(unittest.TestCase):
    """D-032: Clear, Clear all finished, Show cleared and Restore on the Work page, under node with the fake DOM."""

    def run_node(self, actions: list[str]) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        scenario = CLEAR_SCENARIO.replace("__ACTIONS__", json.dumps(actions))
        done = subprocess.run([node, "-e", scenario, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_finished_cards_offer_clear_and_an_answered_question_offers_no_cancel(self) -> None:
        seen = self.run_node(CLEAR_ACTIONS)
        self.assertEqual(3, seen["cardCount"])
        self.assertIn("Clear", seen["answeredLabels"])
        self.assertNotIn("Cancel", seen["answeredLabels"])
        self.assertIn("Clear", seen["cancelledLabels"])
        self.assertNotIn("Clear", seen["workLabels"])  # a request in progress is cancelled, not cleared
        self.assertIn("Cancel", seen["workLabels"])
        self.assertTrue(seen["askedFrom"], "each card says which device asked")
        self.assertFalse(seen["clearAllHidden"])
        self.assertEqual(("Show cleared", "false"), (seen["toggle"], seen["pressed"]))

    def test_clear_and_clear_all_open_a_confirm_sheet_and_send_the_right_intents(self) -> None:
        seen = self.run_node(CLEAR_ACTIONS)
        self.assertEqual("Clear this request", seen["clearTitle"])
        self.assertIn("Why is the sky blue?", seen["clearBody"])
        self.assertEqual("Clear the request", seen["clearConfirm"])
        post = seen["clearPost"]
        self.assertEqual(("request.clear", "rq-aaaaaaaaaaaaaaaa", {}, "f" * 64), (post["intent_type"], post["target"], post["params"], post["precondition_digest"]))
        self.assertRegex(post["idempotency_key"], r"^ui-[0-9a-f]{32}$")
        self.assertEqual("Clear all finished requests", seen["allTitle"])
        self.assertIn("Finished requests to clear", seen["allBody"])
        self.assertIn("2", seen["allBody"])  # the count comes from the controller's own reading, so the sheet states exactly what will be cleared
        self.assertEqual("Clear all finished", seen["allConfirm"])
        post = seen["allPost"]
        self.assertEqual(("request.clear_finished", "all", {}, "f" * 64), (post["intent_type"], post["target"], post["params"], post["precondition_digest"]))

    def test_show_cleared_lists_only_cleared_requests_with_restore_and_hides_clear_all(self) -> None:
        seen = self.run_node(CLEAR_ACTIONS)
        self.assertTrue(any("cleared=1" in url for url in seen["clearedUrls"]))
        self.assertEqual(("Hide cleared", "true"), (seen["clearedToggle"], seen["clearedPressed"]))
        self.assertEqual(1, seen["clearedCount"])
        self.assertIn("What is a monad?", seen["clearedText"])
        self.assertIn("cleared by tablet", seen["clearedText"])
        self.assertIn("Restore", seen["clearedLabels"])
        self.assertNotIn("Clear", seen["clearedLabels"])
        self.assertIn("cleared", seen["clearedMeta"])
        self.assertTrue(seen["clearAllHiddenWhileShowingCleared"])
        self.assertEqual("Restore this request", seen["restoreTitle"])
        post = seen["restorePost"]
        self.assertEqual(("request.restore", "rq-dddddddddddddddd", {}), (post["intent_type"], post["target"], post["params"]))
        self.assertEqual(("Show cleared", 3), (seen["backToggle"], seen["backCount"]))

    def test_a_read_only_token_sees_no_clear_restore_or_clear_all_buttons_but_can_still_look_at_cleared_requests(self) -> None:
        seen = self.run_node([])
        for labels in (seen["answeredLabels"], seen["cancelledLabels"], seen["workLabels"], seen["clearedLabels"]):
            for label in ("Clear", "Restore", "Cancel", "Clear all finished"):
                self.assertNotIn(label, labels)
        self.assertTrue(seen["clearAllHidden"])
        self.assertEqual(1, seen["clearedCount"])
        self.assertEqual("Hide cleared", seen["clearedToggle"])

    def test_the_work_page_has_the_controls_and_still_posts_only_to_the_intent_path(self) -> None:
        html, collector = parse("dashboard.html")
        buttons = {attrs.get("id"): attrs for tag, attrs in collector.tags if tag == "button"}
        self.assertEqual("button", buttons["show-cleared"]["type"])
        self.assertEqual("false", buttons["show-cleared"]["aria-pressed"])
        self.assertIn("hidden", buttons["clear-finished"])
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/intents)'", js))))
        self.assertEqual({"/api/v1/intents", "/api/v1/documents", "/api/v1/step-up"}, post_destinations(js))   # the intent path, (Stage 17c) the document upload path and (PX-1i-2) the step-up for Finalize this result
        self.assertEqual(["/api/v1/documents", "/api/v1/intents", "/api/v1/step-up", "var:path"], fetch_targets(js))
        self.assertEqual(["/api/v1/documents"], sorted(set(re.findall(r"fetch\('(/api/v1/documents)'", js))))
        self.assertEqual(["/api/v1/step-up"], sorted(set(re.findall(r"fetch\('(/api/v1/step-up)'", js))))
        for intent in ("request.clear", "request.clear_finished", "request.restore"):
            self.assertIn(f"'{intent}'", js)


if __name__ == "__main__":
    unittest.main()
