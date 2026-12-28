"""FC-37.1: confirmed small fixes from a code review (findings U1, U2, S3, M5, U4, U7, U8, U9, D8) and the outside-review points S1 to S8 that were accepted at the freeze.

Server tests run real throwaway listeners (a scratch database, a free port on 127.0.0.1); the page tests run the real page scripts under node against a tiny fake DOM, a fake
controller and fake timers (so a deadline is fired by hand and nothing waits for real).  Nothing here touches a live controller.
"""
from __future__ import annotations

import argparse
import contextlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand.database import CURRENT_SCHEMA_VERSION
from forgecommand.service import CONTENT_SECURITY_POLICY, BackgroundServer, make_handler
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.script_rules import page_script
from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.composed_pages import page_text

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SHADOW_SENTENCE = "Shadow: nothing is pushed, published or deployed."
PAGES = ("dashboard.html", "status.html", "admin.html", "skills.html", "account.html", "agent-map.html", "docs.html", "review.html")      # every page that has the safety bar (sign-in has none)
PAGE_SCRIPTS = {"dashboard.html": "dashboard.js", "status.html": "status.js", "admin.html": "admin.js", "skills.html": "skills.js", "account.html": "account.js",
                "agent-map.html": "agent-map.js", "docs.html": "docs.js", "review.html": "review.js"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------------------------ the node harness
PRELUDE = FAKE_DOM + r"""
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
Node_.prototype.focus=function(){doc.activeElement=this;};
doc.documentElement=new Node_('html');
const F=JSON.parse(process.env.FILES||'{}');
let PAGE_IDS=null;                                   // when set, only the ids of one page's HTML exist (so a page without the element it needs shows up as a missing element)
doc.getElementById=function(id){if(PAGE_IDS&&!PAGE_IDS.has(id))return null;return ids[id]||(ids[id]=Object.assign(new Node_('div'),{id}));};
const timers=[];
function fakeSetTimeout(cb,ms){const t={cb,ms,cleared:false,fired:false};timers.push(t);return t;}
function fakeClearTimeout(t){if(t)t.cleared=true;}
const waiting=ms=>timers.filter(t=>!t.cleared&&!t.fired&&(ms===undefined||t.ms===ms));
async function fire(ms){const t=waiting(ms)[0];if(!t)return false;t.fired=true;await t.cb();return true;}
let skew=0;const realNow=Date.now.bind(Date);Date.now=()=>realNow()+skew;
const log=[];let counter=0;
function wait(signal){return new Promise((resolve,reject)=>{if(signal)signal.addEventListener('abort',()=>reject(Object.assign(new Error('aborted'),{name:'AbortError'})));});}      // never answers unless the page gives up
function reply(status,body,date){return {status,ok:status>=200&&status<300,headers:{get:n=>n==='Date'?(date||null):null},text:async()=>JSON.stringify(body),json:async()=>body};}
function stalledBody(){return {status:200,ok:true,headers:{get:()=>null},text:()=>new Promise(()=>{}),json:()=>new Promise(()=>{})};}      // the headers arrive and the body never completes
function launch(files,pathname,route,extra){
  const w=Object.assign({sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=String(v);},removeItem:k=>{delete store[k];}},
    localStorage:{getItem:()=>null,setItem(){},removeItem(){}},
    crypto:{getRandomValues:a=>{counter+=1;for(let i=0;i<a.length;i++)a[i]=(counter*7+i)%256;return a;}},
    location:{pathname,search:'',hash:'',origin:'https://forge.example.test',assign(){},replace(){}},history:{replaceState(){}}},extra||{});
  const fetchImpl=(url,options)=>{const method=(options&&options.method)||'GET';const entry={url,method,body:options&&options.body?JSON.parse(options.body):null,headers:(options&&options.headers)||{}};log.push(entry);return Promise.resolve(route(entry,options||{}));};
  files.forEach(file=>new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(file,'utf8'))(doc,w,fetchImpl,fakeSetTimeout,fakeClearTimeout));
  return w;
}
const ACTIONS=['controller.pause','controller.resume','controller.drain','controller.undrain','controller.emergency_stop','controller.clear_emergency_stop'];
function health(mode,extra){const facts=mode===undefined?{}:{rollout_mode:mode};
  return {schema_version:'1.0',data:Object.assign({level:'ok',headline:'Everything is healthy.',switches:{paused:false,workers_drain:false,emergency_stop:false},
    rows:[{area:'controller',label:'Controller',state:'HEALTHY',level:'ok',sentence:'Controller.',facts:facts}]},extra||{}),meta:{}};}
const SESSION={principal_id:'phone',scopes:['read','control:switch'],actions:ACTIONS};
const txt=id=>{const node=doc.getElementById(id);return node?node.textContent:null;};
const mark=id=>{const node=doc.getElementById(id);return node?node.dataset.mode:null;};
"""


def page_ids(name: str) -> list[str]:
    return sorted(set(re.findall(r'\sid="([^"]+)"', page_text(name))))


def run_node(case: unittest.TestCase, scenario: str, files: dict[str, str] | None = None, ids: list[str] | None = None, env_extra: dict[str, str] | None = None) -> dict:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    env = dict(os.environ, FILES=json.dumps({key: str(TEMPLATES / value) for key, value in (files or {}).items()}), **(env_extra or {}))
    body = PRELUDE + (f"PAGE_IDS=new Set({json.dumps(ids)});\n" if ids is not None else "") + scenario
    done = subprocess.run([binary, "-e", body], capture_output=True, text=True, timeout=90, env=env)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


# ------------------------------------------------------------------------------------------------------------------ U1, S2, S6: the sign-in-free listener
ROUTES = ("/", "/dashboard", "/work", "/work/pj-0123456789abcdef", "/work/pj-0123456789abcdef/m-0123456789abcdef")
VARIANTS = tuple(route + suffix for route in ROUTES for suffix in ("", "/", "?limit=5") if route + suffix not in ("//", "//?limit=5")) + ("/work/not-a-project",)
LANDING = {"/", "/dashboard"}


class LandingTests(AdminWorld):
    """Criteria 1 and 2 and S2 and S6 (the route matrix) on real listeners."""

    def setUp(self) -> None:
        super().setUp()
        self.free = self.loopback(emergency=False)       # the read-only loopback listener: no sign-in
        self.token = self.people["alex-phone"]

    def fetch(self, port: int, method: str, path: str, *, host: str | None = None, token: str | None = None) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Host": host or f"127.0.0.1:{port}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, body

    def kind(self, body: str) -> str:
        if "<h1>Status</h1>" in body:
            return "status"
        if "<h1>Work</h1>" in body:
            return "work"
        if "<h1>Projects need sign-in</h1>" in body:
            return "statement"
        return "other"

    def test_the_route_matrix_on_the_listener_with_no_sign_in(self) -> None:
        for path in VARIANTS:
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    status, headers, raw = self.fetch(self.free, method, path)
                    base = path.split("?")[0].rstrip("/") or "/"
                    if path == "/work/not-a-project":      # a segment that is not a project still gets the plain statement (the page shells hold no data)
                        base = "/work/x"
                    self.assertEqual(200, status, (path, raw[:200]))
                    self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                    body = raw.decode()
                    if method == "HEAD":
                        self.assertEqual(b"", raw)
                        self.assertEqual(self.fetch(self.free, "GET", path)[1]["content-length"], headers["content-length"])
                        continue
                    self.assertEqual("status" if base in LANDING else "statement", self.kind(body), path)
                    # none of them starts Work's data reads: not its script, not the projects route, not the sidebar that would ask for projects on a page with a session
                    self.assertNotIn("/assets/dashboard.js", body)
                    self.assertNotIn("/api/v1/work-projects", body)
                    if self.kind(body) == "statement":
                        self.assertNotIn("sidebar.js", body)
                        self.assertNotIn("/assets/shell.js", body)
                        self.assertNotIn("<script src=\"/assets/dashboard", body)

    def test_the_statement_has_no_link_to_a_form_that_cannot_sign_in_and_says_how_to_reach_one(self) -> None:      # S2
        body = self.fetch(self.free, "GET", "/work")[2].decode()
        self.assertIn("Projects need sign-in", body)
        self.assertNotIn('href="/sign-in', body)           # nothing on this listener links to the sign-in page
        self.assertNotIn("<form", body)
        self.assertIn("signed-in address", body)           # ... and the words say where to go instead
        self.assertIn("cannot sign anyone in", body)
        # the credential flow really is unavailable here, so a link to it would have been a dead end
        for route in ("/api/v1/sign-in", "/api/v1/intents"):
            connection = http.client.HTTPConnection("127.0.0.1", self.free, timeout=10)
            connection.request("POST", route, body=b"{}", headers={"Host": f"127.0.0.1:{self.free}", "Content-Type": "application/json"})
            self.assertEqual(405, connection.getresponse().status, route)
            connection.close()
        # the statement is a plain static page: one script (the theme), no inline script, style or handler
        self.assertEqual(['<script src="/assets/theme.js">'], re.findall(r"<script[^>]*>", body))
        self.assertNotRegex(body.lower(), r"\bon[a-z]+\s*=|<style|\sstyle=")

    def test_sign_in_on_the_listener_with_no_sign_in_is_the_statement_not_a_form(self) -> None:      # R3
        for path in ("/sign-in", "/sign-in/", "/sign-in?next=/work", "/sign-in?next=/work&code=abc&state=xyz", "/sign-in/?next=/status"):
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    status, headers, raw = self.fetch(self.free, method, path)
                    self.assertEqual(200, status)
                    if method == "HEAD":
                        self.assertEqual(b"", raw)
                        continue
                    body = raw.decode()
                    self.assertEqual("statement", self.kind(body))
                    self.assertNotIn("<form", body)
                    self.assertNotIn("sign-in.js", body)
                    self.assertNotIn("password", body.lower().replace("anyone in", ""))      # no password field, no "Sign in with your password"
        for path in ("/sign-in", "/sign-in/", "/sign-in?next=/work"):                                   # the signed-in listener is unchanged: the working form
            body = self.fetch(self.port, "GET", path)[2].decode()
            self.assertIn('id="password-form"', body, path)
            self.assertIn("/assets/sign-in.js", body, path)
        self.assertEqual(400, self.fetch(self.free, "GET", "/sign-in", host="evil.example.test")[0])

    def test_the_emergency_administrator_does_not_need_the_form_and_keeps_working_exactly_as_before(self) -> None:      # R3
        passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        port = self.loopback(emergency=True)
        status, _headers, raw = self.fetch(port, "GET", "/sign-in")
        self.assertEqual("statement", self.kind(raw.decode()))
        self.assertEqual(200, self.fetch(port, "GET", "/admin")[0])                                  # the page the emergency administrator uses
        status, _headers, body = self.lo(port, "POST", "/api/v1/admin/emergency/sign-in", {"passphrase": passphrase})
        self.assertEqual(200, status, body)
        session = {"X-ForgeCommand-Emergency-Session": body["session"]}
        status, _headers, state = self.lo(port, "GET", "/api/v1/admin/emergency/state", headers=session)
        self.assertEqual((200, True), (status, bool(state.get("emergency"))))
        params = {"name": "team-admin", "role": "admin"}
        preview = "/api/v1/admin/preview?type=admin.account.create&target=account&params=" + urllib.parse.quote(json.dumps(params))
        status, _headers, shown = self.lo(port, "GET", preview, headers=session)
        self.assertEqual(200, status, shown)
        envelope = self.service.new_envelope("admin.account.create", "account", params, idempotency_key="ui-emergency-r3", precondition_digest=shown["precondition_digest"])
        status, _headers, done = self.lo(port, "POST", "/api/v1/intents", envelope, headers=session)
        self.assertEqual((200, "SUCCEEDED"), (status, done.get("outcome")), done)
        # no script of the admin page reaches for the sign-in page while there is no session route (a 404 is not a 401), and the shell only goes there on a 401
        shell = (TEMPLATES / "shell.js").read_text()
        self.assertIn("if(response.status===401)goToSignIn();", shell)
        self.assertNotRegex((TEMPLATES / "admin.js").read_text(), r"(?:assign|replace|href)[^;\n]{0,40}['\"]/sign-in")      # the admin page never sends the person to the sign-in page

    def test_the_listener_with_no_sign_in_gains_no_data_route(self) -> None:
        for route in ("/api/v1/work-projects", "/api/v1/work-projects?limit=50", "/api/v1/attention", "/api/v1/session", "/api/v1/decisions", "/api/v1/preferences"):
            status, _headers, raw = self.fetch(self.free, "GET", route)
            self.assertEqual(404, status, route)
            self.assertEqual("not_found", json.loads(raw)["error"], route)

    def test_a_signed_in_listener_keeps_work_as_home(self) -> None:          # criterion 2
        for path in VARIANTS:
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    status, headers, raw = self.fetch(self.port, method, path)
                    self.assertEqual(200, status)
                    if method == "GET":
                        self.assertEqual("work", self.kind(raw.decode()), path)
                        self.assertIn("/assets/dashboard.js", raw.decode())
                    else:
                        self.assertEqual(b"", raw)
        self.assertEqual(401, self.fetch(self.port, "GET", "/api/v1/work-projects")[0])      # the data behind it still needs the sign-in

    def test_an_unauthorized_host_is_refused_on_every_route_on_both_listeners(self) -> None:
        for port in (self.free, self.port):
            for path in VARIANTS:
                for method in ("GET", "HEAD"):
                    with self.subTest(port=port == self.free, path=path, method=method):
                        status, _headers, raw = self.fetch(port, method, path, host="evil.example.test")
                        self.assertEqual(400, status)
                        self.assertNotIn(b"<h1>", raw)

    def test_the_payload_a_reader_without_sign_in_already_gets_carries_the_mode_and_nothing_more(self) -> None:      # criterion 3 (the reader without sign-in), no new field
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), safe_settings={"rollout_mode": "SHADOW"}, host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "test-readonly").start().stop)
        status, _headers, raw = self.fetch(port, "GET", "/api/v1/health-summary")
        self.assertEqual(200, status)
        row = next(item for item in json.loads(raw)["data"]["rows"] if item["area"] == "controller")
        self.assertEqual("SHADOW", row["facts"]["rollout_mode"])
        self.assertEqual({"version", "schema", "integrity", "rollout_mode", "paused", "workers_drain", "emergency_stop", "guide"}, set(row["facts"]) - {"input_reader_ceiling", "input_reader_ceiling_reached_at"})      # (M6-AUTH: with accounts the no-sign-in reader is read as a non-administrator, who also sees the reader ceiling)      # the mode was already there; no credential or setting was added (guide, P10-05: a fixed /docs link or None)
        self.assertNotRegex(raw.decode(), r"fct1|fcs1|password|secret")

    def test_the_content_security_policy_is_unchanged(self) -> None:
        self.assertEqual("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; base-uri 'none'; "
                         "form-action 'none'; frame-ancestors 'none'", CONTENT_SECURITY_POLICY)


SIDEBAR_FREE = r"""
(async()=>{
  const out={};
  launch([F.shell,F.sidebar],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(404,{error:'not_found'});
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    return reply(404,{});
  });
  await sleep(40);
  for(let i=0;i<4;i++){ids.refresh.click();await sleep(30);}
  out.note=txt('nav-project-list');out.who=txt('nav-user-name');out.role=txt('nav-user-role');
  out.asked=log.filter(e=>e.url.startsWith('/api/v1/work-projects')).length;
  out.sessionReads=log.filter(e=>e.url==='/api/v1/session').length;
  out.mode=txt('bar-mode');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class SidebarOnTheFreeListenerTests(unittest.TestCase):
    def test_the_sidebar_says_to_sign_in_and_never_asks_for_projects_or_retries(self) -> None:      # criterion 1 (sidebar), and the reader without sign-in sees the mode
        seen = run_node(self, SIDEBAR_FREE, {"shell": "shell.js", "sidebar": "sidebar.js"}, page_ids("status.html"))
        self.assertEqual("Sign in to see your projects.", seen["note"])
        self.assertNotIn("could not be loaded", seen["note"])
        self.assertEqual(("Not signed in", "Sign in to see your projects."), (seen["who"], seen["role"]))
        self.assertEqual(0, seen["asked"])                  # no projects read, so no loop of failed reads
        self.assertEqual(1, seen["sessionReads"])           # the controller said "no sign-in here" once; it is not asked again on every refresh
        self.assertEqual(SHADOW_SENTENCE, seen["mode"])


# ------------------------------------------------------------------------------------------------------------------ U2, S1: the mode in the safety bar
MODE_EVERY_PAGE = r"""
(async()=>{
  const out={};
  let mode='SHADOW',rows=null;
  launch([F.shell],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary'){const h=health(mode);if(rows==='none')h.data.rows=[];if(rows==='bare')h.data.rows=[{area:'controller',facts:{}}];return reply(200,h);}
    return reply(404,{});
  });
  await sleep(40);
  out.shadow={text:txt('bar-mode'),mark:mark('bar-mode')};
  mode=undefined;ids.refresh.click();await sleep(40);out.removed={text:txt('bar-mode'),mark:mark('bar-mode')};
  mode='unknown';ids.refresh.click();await sleep(40);out.word={text:txt('bar-mode'),mark:mark('bar-mode')};          // what the controller itself writes when it has no mode
  mode='shadow';ids.refresh.click();await sleep(40);out.lower={text:txt('bar-mode'),mark:mark('bar-mode')};          // a value this page does not know is not "shadow"
  mode='SHADOW';rows='none';ids.refresh.click();await sleep(40);out.noRow={text:txt('bar-mode')};
  rows=null;mode='BRANCH_PUSH';ids.refresh.click();await sleep(40);out.other={text:txt('bar-mode'),mark:mark('bar-mode')};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

MODE_SIGNED_OUT = r"""
(async()=>{
  const out={};
  launch([F.shell],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(401,{});
    if(e.url==='/api/v1/health-summary')return reply(401,{});
    return reply(404,{});
  });
  await sleep(40);
  out.text=txt('bar-mode');out.mark=mark('bar-mode');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

MODE_STALE = r"""
(async()=>{
  const out={};
  let mode='SHADOW',stall='none';
  launch([F.shell],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary'){
      if(stall==='headers')return wait(o.signal);
      if(stall==='ignores')return new Promise(()=>{});          // a fetch that ignores the page's signal altogether
      if(stall==='body')return Promise.resolve(stalledBody());
      return reply(200,health(mode));
    }
    return reply(404,{});
  });
  await sleep(40);
  out.first=txt('bar-mode');
  // S1: the controller leaves shadow mode, and the next answer says so
  mode='BRANCH_PUSH';ids.refresh.click();await sleep(40);out.changed=txt('bar-mode');
  // ... and then the refresh that carries the mode stalls: the page must not go on saying the old thing
  stall='headers';ids.refresh.click();await sleep(30);out.waiting=txt('bar-mode');
  const fired=await fire(20000);await sleep(30);
  out.deadline={fired:fired,mode:txt('bar-mode'),note:txt('updated-note'),bar:txt('bar-state')};
  stall='none';mode='SHADOW';ids.refresh.click();await sleep(40);out.recovered=txt('bar-mode');out.guardReleased=log.filter(e=>e.url==='/api/v1/health-summary').length;
  // staleness by age alone (two refresh intervals = 16 s): no new answer, the clock moves on, the label stops claiming anything
  skew=10000;await fire(1000);out.age10=txt('bar-mode');
  skew=17000;await fire(1000);out.age17=txt('bar-mode');
  skew=0;ids.refresh.click();await sleep(40);out.fresh=txt('bar-mode');
  // S4: the headers arrive and the body never completes
  stall='body';ids.refresh.click();await sleep(30);
  const firedBody=await fire(20000);await sleep(30);
  out.body={fired:firedBody,mode:txt('bar-mode'),note:txt('updated-note')};
  stall='none';ids.refresh.click();await sleep(40);out.afterBody=txt('bar-mode');
  // a fetch that never settles and ignores the signal is bounded too
  stall='ignores';ids.refresh.click();await sleep(30);
  const firedIgnore=await fire(20000);await sleep(30);
  out.ignores={fired:firedIgnore,mode:txt('bar-mode')};
  stall='none';ids.refresh.click();await sleep(40);out.afterIgnore=txt('bar-mode');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class ModeBarTests(unittest.TestCase):
    def test_every_page_has_the_mode_in_its_bar_and_no_page_hard_codes_it(self) -> None:
        for page in PAGES:
            html = page_text(page)
            with self.subTest(page):
                self.assertEqual(1, html.count('id="bar-mode"'))
                self.assertRegex(html, r'<p id="bar-mode" class="bar-mode" role="status" aria-live="polite" data-mode="unknown">Mode unknown</p>')      # until the controller answers, nothing is claimed
                self.assertLess(html.index('id="bar-state"'), html.index('id="bar-mode"'))
                self.assertIn('src="/assets/shell.js"', html)
                self.assertNotIn("Shadow:", html)
        for script in sorted(TEMPLATES.glob("*.js")):
            self.assertEqual(1 if script.name == "shell.js" else 0, script.read_text().count(SHADOW_SENTENCE), script.name)
        self.assertNotIn("Shadow", (TEMPLATES / "dashboard.css").read_text())

    def test_each_page_shows_shadow_from_the_payload_and_mode_unknown_without_it(self) -> None:
        for page in PAGES:
            with self.subTest(page):
                seen = run_node(self, MODE_EVERY_PAGE, {"shell": "shell.js"}, page_ids(page))
                self.assertEqual({"text": SHADOW_SENTENCE, "mark": "shadow"}, seen["shadow"])
                self.assertEqual({"text": "Mode unknown", "mark": "unknown"}, seen["removed"])      # the field removed from the payload
                self.assertEqual({"text": "Mode unknown", "mark": "unknown"}, seen["word"])
                self.assertEqual({"text": "Mode unknown", "mark": "unknown"}, seen["lower"])
                self.assertEqual("Mode unknown", seen["noRow"]["text"])
                self.assertEqual({"text": "Mode: branch push.", "mark": "other"}, seen["other"])      # a known mode that is not shadow is named, not blessed

    def test_a_reader_who_is_not_signed_in_is_told_the_mode_is_unknown(self) -> None:
        seen = run_node(self, MODE_SIGNED_OUT, {"shell": "shell.js"}, page_ids("status.html"))
        self.assertEqual(("Mode unknown", "unknown"), (seen["text"], seen["mark"]))

    def test_a_failed_stalled_or_old_refresh_turns_the_label_to_mode_unknown(self) -> None:      # S1 and S4
        seen = run_node(self, MODE_STALE, {"shell": "shell.js"}, page_ids("status.html"))
        self.assertEqual(SHADOW_SENTENCE, seen["first"])
        self.assertEqual("Mode: branch push.", seen["changed"])
        self.assertEqual("Mode: branch push.", seen["waiting"])                 # within the deadline the last answer still stands
        self.assertTrue(seen["deadline"]["fired"])
        self.assertEqual("Mode unknown", seen["deadline"]["mode"])               # shadow, then a changed mode, then a stalled refresh: never the old word
        self.assertIn("last refresh failed", seen["deadline"]["note"])
        self.assertIn("did not answer", seen["deadline"]["bar"])
        self.assertEqual(SHADOW_SENTENCE, seen["recovered"])
        self.assertGreaterEqual(seen["guardReleased"], 4)                        # the single-flight guard was released, so later refreshes ran
        self.assertEqual(SHADOW_SENTENCE, seen["age10"])                         # under two refresh intervals old
        self.assertEqual("Mode unknown", seen["age17"])                          # over two refresh intervals old
        self.assertEqual(SHADOW_SENTENCE, seen["fresh"])
        self.assertTrue(seen["body"]["fired"])                                    # S4: the body never completes
        self.assertEqual("Mode unknown", seen["body"]["mode"])
        self.assertIn("last refresh failed", seen["body"]["note"])
        self.assertEqual(SHADOW_SENTENCE, seen["afterBody"])
        self.assertTrue(seen["ignores"]["fired"])
        self.assertEqual("Mode unknown", seen["ignores"]["mode"])
        self.assertEqual(SHADOW_SENTENCE, seen["afterIgnore"])

    def test_the_bar_label_fits_at_phone_width_by_wrapping_inside_the_bar(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertRegex(css, r"\.bar-mode\{[^}]*overflow-wrap:anywhere")
        self.assertNotRegex(css, r"@media \(max-width:39\.99rem\)\{[^\n]*\.bar-mode\{flex:1 1 100%\}")          # FC-31.6e1a: state and mode may share a line on a phone; the words still wrap inside the bar
        self.assertRegex(css, r'\.bar-mode\[data-mode=unknown\]::before\{content:"\\25B2')          # a mark as well as words: unknown is not told by colour alone


# ------------------------------------------------------------------------------------------------------------------ U9, S4, S5: deadlines, unknown outcomes, one effect
WRITE_TIMEOUT = r"""
(async()=>{
  const out={};
  let effects=0;const seen=new Map();let dropNext=true;
  const digestNow=()=>String(effects).repeat(64);
  launch([F.shell],'/work',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    if(e.url.startsWith('/api/v1/intents/precondition'))return reply(200,{precondition_digest:digestNow(),facts:{paused:false,workers_drain:false,emergency_stop:false}});
    if(e.url==='/api/v1/intents'&&e.method==='POST'){
      const body=e.body,prior=seen.get(body.idempotency_key);
      if(prior){return prior.digest===body.precondition_digest?reply(200,{outcome:'SUCCEEDED',idempotent_replay:true,result:{}}):reply(409,{message:'This idempotency key was already used by a different request.'});}
      seen.set(body.idempotency_key,{digest:body.precondition_digest});effects+=1;      // the controller commits ...
      if(dropNext){dropNext=false;return wait(o.signal);}                                 // ... and its answer never arrives
      return reply(200,{outcome:'SUCCEEDED',result:{}});
    }
    return reply(404,{});
  });
  await sleep(40);
  ids['bar-pause'].click();await sleep(30);
  out.sheetOpen=ids['bar-sheet'].hidden===false;
  ids['bar-confirm'].click();await sleep(30);
  out.waiting={posts:log.filter(e=>e.method==='POST').length,error:ids['bar-sheet-error'].hidden};
  const fired=await fire(60000);await sleep(30);
  out.timedOut={fired:fired,error:txt('bar-sheet-error'),shown:ids['bar-sheet-error'].hidden===false,sheetStill:ids['bar-sheet'].hidden===false,confirmEnabled:ids['bar-confirm'].disabled===false};
  await sleep(60);
  out.noResend=log.filter(e=>e.method==='POST').length;                    // nothing is sent again by itself
  ids['bar-cancel'].click();                                                // the person closes it and looks
  ids.refresh.click();await sleep(40);
  ids['bar-pause'].click();await sleep(30);                                 // ... and opens it again: a new sheet, a new key, a new digest
  out.reopened={digest:log.filter(e=>e.url.startsWith('/api/v1/intents/precondition')).map(e=>e.url).length};
  ids['bar-confirm'].click();await sleep(40);
  const posts=log.filter(e=>e.method==='POST');
  out.first={key:posts[0].body.idempotency_key,digest:posts[0].body.precondition_digest};
  out.second=posts.length>1?{key:posts[1].body.idempotency_key,digest:posts[1].body.precondition_digest}:null;
  out.effects=effects;out.sheetClosed=ids['bar-sheet'].hidden===true;out.message=txt('bar-message');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

READS_AND_WRITES = r"""
(async()=>{
  const out={};
  let stall=false,calls=0;
  launch([F.shell,F.fleet,F.status],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    if(e.url.startsWith('/api/v1/capacity')){calls+=1;return stall?wait(o.signal):reply(200,{data:{running:[],running_has_more:false,slots:{in_use:0,model_slots:2,worker_limit:2},recent_attempts:[]},meta:{}});}
    return reply(404,{});
  });
  await sleep(60);
  out.before=txt('capacity');
  stall=true;ids.refresh.click();await sleep(40);
  const fired=await fire(20000);await sleep(40);
  out.failed={fired:fired,capacity:txt('capacity'),note:txt('updated-note')};
  stall=false;const before=calls;ids.refresh.click();await sleep(60);
  out.later={calls:calls-before,capacity:txt('capacity')};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

SIGN_IN_TIMEOUT = r"""
(async()=>{
  const out={};
  launch([F.signin],'/sign-in',(e,o)=>{
    if(e.url.startsWith('/api/v1/sign-in/oidc'))return reply(404,{});
    if(e.url==='/api/v1/sign-in'&&e.method==='POST')return wait(o.signal);          // the controller never answers
    return reply(404,{});
  });
  await sleep(30);
  doc.getElementById('sign-in-name').value='Alex';doc.getElementById('sign-in-password').value='purple harbor lantern 47';
  (ids['password-form'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(30);
  out.posts=log.filter(e=>e.method==='POST').length;
  const fired=await fire(60000);await sleep(30);
  out.error={fired:fired,text:txt('sign-in-error'),shown:ids['sign-in-error'].hidden===false,enabled:ids['sign-in-submit'].disabled===false};
  await sleep(60);out.postsAfter=log.filter(e=>e.method==='POST').length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


# R1: the controller as the probe found it: a key seen before answers from its record whatever the page now wants.  Pause with K1 is applied but its answer is lost; resume (a new key) is answered;
# then the person pauses again.  The page must not bring K1 back.
PAUSE_RESUME_PAUSE = r"""
let W=null;
(async()=>{
  const out={};
  let paused=false,stale=false;const rows=new Map();let dropNext=true;
  const digestNow=()=>(paused?'p':'r').repeat(64);
  W=launch([F.shell],'/work',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW',{switches:{paused:stale?false:paused,workers_drain:false,emergency_stop:false}}));
    if(e.url.startsWith('/api/v1/intents/precondition'))return reply(200,{precondition_digest:digestNow(),facts:{paused:paused,workers_drain:false,emergency_stop:false}});
    if(e.url==='/api/v1/intents'&&e.method==='POST'){
      const b=e.body,request=b.intent_type+'|'+b.target+'|'+b.precondition_digest,prior=rows.get(b.idempotency_key);
      if(prior)return prior===request?reply(200,{outcome:'SUCCEEDED',idempotent_replay:true,result:{}}):reply(409,{message:'This idempotency key was already used by a different request.'});
      rows.set(b.idempotency_key,request);
      paused=b.intent_type==='controller.pause';
      if(dropNext){dropNext=false;return wait(o.signal);}
      return reply(200,{outcome:'SUCCEEDED',idempotent_replay:false,result:{}});
    }
    return reply(404,{});
  });
  const posts=()=>log.filter(e=>e.method==='POST'&&e.url==='/api/v1/intents');
  await sleep(40);
  ids['bar-pause'].click();await sleep(30);ids['bar-confirm'].click();await sleep(30);
  await fire(60000);await sleep(30);                                   // the answer to the first pause never came
  out.unknown=txt('bar-sheet-error');
  ids['bar-cancel'].click();ids.refresh.click();await sleep(40);       // look: the controller says it is paused, so the bar now offers Resume
  out.offers={pause:ids['bar-pause'].hidden,resume:ids['bar-resume'].hidden};
  const afterLook=window_answered();
  ids['bar-resume'].click();await sleep(30);ids['bar-confirm'].click();await sleep(40);
  out.resumed={paused:paused,message:txt('bar-message'),answered:window_answered()-afterLook};
  ids.refresh.click();await sleep(40);
  ids['bar-pause'].click();await sleep(30);ids['bar-confirm'].click();await sleep(40);
  const sent=posts();
  out.keys=sent.map(e=>e.body.idempotency_key);
  out.types=sent.map(e=>e.body.intent_type);
  out.paused=paused;out.message=txt('bar-message');out.third={key:sent[2]&&sent[2].body.idempotency_key,digest:sent[2]&&sent[2].body.precondition_digest};
  console.log(JSON.stringify(out));process.exit(0);
})();
function window_answered(){return W.ForgeShell.act.answered();}
"""

REPLAY_WORDS_BAR = r"""
(async()=>{
  const out={};
  let paused=false;const rows=new Map();let dropNext=true;
  launch([F.shell],'/work',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));                      // a view that has not caught up: it still offers Pause
    if(e.url.startsWith('/api/v1/intents/precondition'))return reply(200,{precondition_digest:(paused?'p':'r').repeat(64),facts:{paused:false,workers_drain:false,emergency_stop:false}});
    if(e.url==='/api/v1/intents'&&e.method==='POST'){
      const b=e.body,request=b.intent_type+'|'+b.precondition_digest,prior=rows.get(b.idempotency_key);
      if(prior)return reply(200,{outcome:'SUCCEEDED',idempotent_replay:true,result:{}});
      rows.set(b.idempotency_key,request);paused=true;
      if(dropNext){dropNext=false;return wait(o.signal);}
      return reply(200,{outcome:'SUCCEEDED',idempotent_replay:false,result:{}});
    }
    return reply(404,{});
  });
  await sleep(40);
  ids['bar-pause'].click();await sleep(30);ids['bar-confirm'].click();await sleep(30);
  await fire(60000);await sleep(30);
  ids['bar-cancel'].click();ids['bar-pause'].click();await sleep(30);
  const before=log.filter(e=>e.url==='/api/v1/health-summary').length;
  ids['bar-confirm'].click();await sleep(60);
  out.message=txt('bar-message');out.sheetHidden=ids['bar-sheet'].hidden;out.refreshed=log.filter(e=>e.url==='/api/v1/health-summary').length>before;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

SLOW_READS = r"""
(async()=>{
  const out={};
  const w=launch([F.shell],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    return wait(o.signal);
  });
  await sleep(40);
  const kinds={};
  for(const path of ['/api/v1/requests/rq-0123456789abcdef/diff?task=T-1&offset=0&limit=400','/api/v1/tasks/T-1/diff','/api/v1/requests/rq-0123456789abcdef/review','/api/v1/dashboard?limit=50','/api/v1/requests/rq-0123456789abcdef','/api/v1/requests','/api/v1/capacity?limit=50','/api/v1/work-projects/pj-0123456789abcdef/messages']){
    const before20=waiting(20000).length,before60=waiting(60000).length;
    w.ForgeShell.get(path).catch(()=>{});await sleep(5);
    kinds[path]=waiting(60000).length>before60?60000:(waiting(20000).length>before20?20000:null);
  }
  out.kinds=kinds;
  // the slow one gives up at its own limit, and the general limit is not touched by it
  const slow=w.ForgeShell.get('/api/v1/tasks/T-9/diff');let state='waiting';slow.then(()=>{state='answered';},()=>{state='failed';});
  await sleep(5);const at20=await fire(20000);await sleep(5);out.stillWaitingAfter20=state;
  let at60=false;while(await fire(60000))at60=true;await sleep(5);out.afterSlow={fired:at60,state:state};      // (every slow read still waiting gives up at its own limit)
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

FLEET_REQUALIFY_READS = r"""
(async()=>{
  const out={};
  launch([F.shell,F.fleet,F.status],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return process.env.SESSION_STATUS==='404'?reply(404,{error:'not_found'}):reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    return reply(404,{error:'not_found'});
  });
  await sleep(80);ids.refresh.click();await sleep(60);ids.refresh.click();await sleep(60);
  out.requalify=log.filter(e=>e.url==='/api/v1/fleet-requalify').length;
  out.notFound=[...new Set(log.map(e=>e.url))].filter(u=>u!=='/api/v1/session'&&u!=='/api/v1/health-summary');
  out.sessionReads=log.filter(e=>e.url==='/api/v1/session').length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

# FC-37.5b: a decision is waiting; the card leads to the Work page's list on a listener with no sign-in (no read is made), and to the newest message on a signed-in one.
DECISION_READS = r"""
(async()=>{
  const out={};
  launch([F.shell,F.fleet,F.status],'/status',(e,o)=>{
    if(e.url==='/api/v1/session')return process.env.SESSION_STATUS==='404'?reply(404,{error:'not_found'}):reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    if(e.url.startsWith('/api/v1/dashboard'))return reply(200,{data:{work_counts:{HUMAN_APPROVAL_REQUIRED:2},active_tasks:[],local_integration:[],publications:[]},meta:{collected_at:'t',audit_high_watermark:3}});
    if(e.url.startsWith('/api/v1/decisions'))return reply(200,{decisions:[{work_project_id:'pj-0123456789abcdef',message_id:'m-0123456789abcdef'}]});
    return reply(404,{error:'not_found'});
  });
  await sleep(80);ids.refresh.click();await sleep(80);
  out.decisionReads=log.filter(e=>e.url.startsWith('/api/v1/decisions')).length;
  out.href=ids['count-link-HUMAN_APPROVAL_REQUIRED']?ids['count-link-HUMAN_APPROVAL_REQUIRED'].getAttribute('href'):null;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class TimeoutTests(unittest.TestCase):
    def test_an_intent_that_gets_no_answer_says_the_outcome_is_unknown_keeps_its_key_and_is_never_resent_by_itself(self) -> None:      # criterion 8, S5
        seen = run_node(self, WRITE_TIMEOUT, {"shell": "shell.js"}, page_ids("status.html"))
        self.assertTrue(seen["sheetOpen"])
        self.assertEqual(1, seen["waiting"]["posts"])
        self.assertTrue(seen["timedOut"]["fired"])
        message = seen["timedOut"]["error"]
        self.assertIn("outcome is unknown", message)
        self.assertIn("Look first", message)
        self.assertNotRegex(message.lower(), r"\bfailed\b|\bfailure\b|did not work")       # never "failed"
        self.assertTrue(seen["timedOut"]["confirmEnabled"])                                  # the person may decide; nothing happens by itself
        self.assertEqual(1, seen["noResend"])
        # commit, drop the response, look, send again: the same key and the same digest go out, the controller answers from its record, and there is one effect
        self.assertIsNotNone(seen["second"])
        self.assertEqual(seen["first"], seen["second"])
        self.assertEqual(1, seen["effects"])
        self.assertTrue(seen["sheetClosed"])
        # R1: the answer came from the controller's record of the first request, so the page says exactly that and does not claim a fresh result
        self.assertIn("already had this exact request on record", seen["message"])
        self.assertIn("It was done earlier", seen["message"])
        self.assertNotIn("Dispatch is paused", seen["message"])

    def test_a_read_that_never_settles_takes_the_failure_path_and_later_refreshes_run(self) -> None:      # criterion 8, a page's own read
        seen = run_node(self, READS_AND_WRITES, {"shell": "shell.js", "fleet": "fleet.js", "status": "status.js"}, page_ids("status.html"))
        self.assertTrue(seen["failed"]["fired"])
        self.assertIn("did not answer", seen["failed"]["capacity"])
        self.assertIn("could not be updated", seen["failed"]["capacity"])
        self.assertGreaterEqual(seen["later"]["calls"], 1)
        self.assertNotIn("did not answer", seen["later"]["capacity"])

    def test_a_sign_in_that_gets_no_answer_says_it_could_not_be_confirmed_and_is_not_resent(self) -> None:
        seen = run_node(self, SIGN_IN_TIMEOUT, {"signin": "sign-in.js"}, page_ids("sign-in.html"))
        self.assertEqual(1, seen["posts"])
        self.assertTrue(seen["error"]["fired"])
        self.assertIn("could not be confirmed", seen["error"]["text"])
        self.assertIn("Nothing was sent again", seen["error"]["text"])
        self.assertTrue(seen["error"]["shown"] and seen["error"]["enabled"])
        self.assertEqual(1, seen["postsAfter"])

    def test_a_held_key_never_meets_a_later_different_request(self) -> None:      # R1: pause (answer lost), resume, pause
        seen = run_node(self, PAUSE_RESUME_PAUSE, {"shell": "shell.js"}, page_ids("status.html"))
        self.assertIn("outcome is unknown", seen["unknown"])
        self.assertEqual({"pause": True, "resume": False}, seen["offers"])                      # after looking, the bar offers Resume
        self.assertEqual(["controller.pause", "controller.resume", "controller.pause"], seen["types"])
        first, resume, third = seen["keys"]
        self.assertEqual(3, len({first, resume, third}))                                          # the later pause did not bring the first pause's key back
        self.assertEqual(1, seen["resumed"]["answered"])
        self.assertFalse(seen["resumed"]["paused"])
        self.assertTrue(seen["paused"])                                                           # the controller really is paused: the third request was applied, not answered from the record
        self.assertIn("Dispatch is paused", seen["message"])
        self.assertNotIn("already had this exact request", seen["message"])
        self.assertEqual("r" * 64, seen["third"]["digest"])                                       # a fresh request carries its own fresh digest

    def test_an_answer_from_the_record_is_said_as_that_on_the_bar_and_the_bar_is_read_again(self) -> None:      # R1 (words)
        seen = run_node(self, REPLAY_WORDS_BAR, {"shell": "shell.js"}, page_ids("status.html"))
        self.assertIn("already had this exact request on record", seen["message"])
        self.assertIn("It was done earlier", seen["message"])
        self.assertIn("look at the current state", seen["message"])
        self.assertNotIn("Dispatch is paused", seen["message"])
        self.assertTrue(seen["sheetHidden"])
        self.assertTrue(seen["refreshed"])

    def test_every_path_that_handles_an_intent_answer_handles_a_replay(self) -> None:      # R1 (words on every path)
        calls = {"shell.js": 1, "review.js": 3, "dashboard.js": 7, "status.js": 2, "fleet.js": 1, "agent-map.js": 3, "sidebar.js": 3, "account.js": 1, "admin.js": 3, "skills.js": 2, "environments.js": 1}
        for name, count in calls.items():
            source = page_script((TEMPLATES / name).read_text())
            found = len(re.findall(r"(?<![\w.])(?:door\.act\.|act\.)?sendIntent\(", source)) - len(re.findall(r"function sendIntent\(", source)) - len(re.findall(r"return door\.act\.sendIntent\(", source))
            self.assertEqual(count, found, f"{name}: the number of places that send an intent changed; add the replay branch to the new one and update this table")
            self.assertGreaterEqual(len(re.findall(r"idempotent_replay===true", source)), count, name)
        # the Environments page sends every intent through one helper; each of its six callers answers a replay with the record's words, never as this request's result
        environments = page_script((TEMPLATES / "environments.js").read_text())
        senders = re.findall(r"await intent\('(environment\.\w+)'", environments)
        self.assertEqual(["environment.advance", "environment.withdraw", "environment.draft", "environment.edit", "environment.confirm", "environment.execute"], senders)
        self.assertEqual(len(senders), len(re.findall(r"\.idempotent_replay===true\)\{[^}]*body\.message", environments)))
        self.assertNotIn("||body.idempotent_replay===true", environments)
        # the words are one sentence, in the shell and in the two scripts that can run without it
        shell = (TEMPLATES / "shell.js").read_text()
        words = re.search(r"const REPLAY_WORDS='([^']+)'", shell).group(1)
        for name in ("dashboard.js", "review.js"):
            self.assertIn(f"const REPLAY_WORDS='{words}'", (TEMPLATES / name).read_text(), name)
        # the Work page's own held keys follow the same rule: they are dropped when any other intent has been answered
        dashboard = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual(3, dashboard.count("epoch:answeredNow()"))      # FC-31.7b: the decision card's held key is the third
        self.assertEqual(3, dashboard.count(".epoch===answeredNow()"))
        self.assertIn("PENDING.clear();ANSWERED+=1;", shell)
        self.assertNotIn("noteServerTime(response);if(name)PENDING.delete(name)", shell)

    def test_a_skills_change_and_ending_other_sign_ins_say_an_answer_from_the_record_is_that(self) -> None:      # R1 (words, two more pages)
        skills = run_node(self, SKILLS_CLOCK, {"shell": "shell.js", "skills": "skills.js"}, page_ids("skills.html"), {"REPLAY": "1"})
        self.assertIn("already had this exact request on record", skills["said"])
        self.assertTrue(skills["sheetHidden"])
        self.assertNotIn("is disabled", skills["said"])
        account = run_node(self, END_OTHERS, {"shell": "shell.js", "account": "account.js"}, page_ids("account.html"), {"REPLAY": "1"})
        self.assertIn("already had this exact request on record", account["confirmed"]["said"])
        self.assertNotIn("were ended", account["confirmed"]["said"])
        self.assertTrue(account["confirmed"]["hidden"])

    def test_the_named_slow_reads_have_sixty_seconds_and_nothing_else_does(self) -> None:      # R6
        seen = run_node(self, SLOW_READS, {"shell": "shell.js"}, page_ids("status.html"))
        slow = {"/api/v1/requests/rq-0123456789abcdef/diff?task=T-1&offset=0&limit=400", "/api/v1/tasks/T-1/diff", "/api/v1/requests/rq-0123456789abcdef/review"}
        for path, limit in seen["kinds"].items():
            self.assertEqual(60000 if path in slow else 20000, limit, path)
        self.assertEqual("waiting", seen["stillWaitingAfter20"])                    # the general limit does not touch a diff read
        self.assertTrue(seen["afterSlow"]["fired"])
        self.assertEqual("failed", seen["afterSlow"]["state"])
        shell = (TEMPLATES / "shell.js").read_text()
        self.assertIn("gitread    60 s", shell)
        self.assertIn("The Status snapshot", shell)           # the reason it is not in the class is written where the class is
        self.assertIn("The general read limit is NOT raised", shell)

    def test_the_status_page_does_not_ask_the_read_only_listener_for_a_route_it_does_not_have(self) -> None:      # R5
        free = run_node(self, FLEET_REQUALIFY_READS, {"shell": "shell.js", "fleet": "fleet.js", "status": "status.js"}, page_ids("status.html"), {"SESSION_STATUS": "404"})
        self.assertEqual(0, free["requalify"])
        self.assertEqual(1, free["sessionReads"])             # what remains: the one probe that tells the page there is no sign-in here (and again on every tenth refresh)
        signed_in = run_node(self, FLEET_REQUALIFY_READS, {"shell": "shell.js", "fleet": "fleet.js", "status": "status.js"}, page_ids("status.html"), {"SESSION_STATUS": "200"})
        self.assertGreaterEqual(signed_in["requalify"], 1)    # a signed-in page still reads it

    def test_the_status_page_does_not_ask_the_read_only_listener_for_the_newest_decision(self) -> None:      # FC-37.5b
        free = run_node(self, DECISION_READS, {"shell": "shell.js", "fleet": "fleet.js", "status": "status.js"}, page_ids("status.html"), {"SESSION_STATUS": "404"})
        self.assertEqual(0, free["decisionReads"])
        self.assertEqual("/work#needs-heading", free["href"])
        signed_in = run_node(self, DECISION_READS, {"shell": "shell.js", "fleet": "fleet.js", "status": "status.js"}, page_ids("status.html"), {"SESSION_STATUS": "200"})
        self.assertGreaterEqual(signed_in["decisionReads"], 1)      # a signed-in page still reads it
        self.assertEqual("/work/pj-0123456789abcdef/m-0123456789abcdef", signed_in["href"])

    def test_the_numbers_are_one_set_and_every_request_is_in_the_operation_matrix(self) -> None:
        shell = (TEMPLATES / "shell.js").read_text()
        self.assertIn("const DEADLINES={read:20000,download:20000,gitread:60000,intent:60000,credential:60000};", shell)
        self.assertIn("const DEADLINES={read:20000,credential:60000};", (TEMPLATES / "sign-in.js").read_text())      # the sign-in page loads no shell, so it carries the same numbers
        # every place a script calls fetch itself, by file.  The shared wrapper is the one that applies the deadline; the rest are the fallbacks used only where shell.js is absent
        # (a test), the sign-in page's own copy, and the one exempt request: the document upload, which has no deadline on purpose (a large file legitimately takes minutes).
        allowed = {"shell.js": 1, "sign-in.js": 1, "dashboard.js": 4, "review.js": 3, "account.js": 2, "agent-map.js": 1, "sidebar.js": 1, "status.js": 2, "fleet.js": 0, "docs.js": 1, "admin.js": 1, "environments.js": 0, "skills.js": 0, "theme.js": 0}
        for script in sorted(TEMPLATES.glob("*.js")):
            self.assertEqual(allowed[script.name], len(re.findall(r"\bfetch\(", page_script(script.read_text()))), script.name)
        dashboard = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("the one request in the pages that has NO deadline, on purpose", dashboard)
        self.assertEqual(["/api/v1/documents"], re.findall(r"fetch\('(/api/v1/documents)'", dashboard))
        # a script that has a fallback uses the shared door first
        for name in ("dashboard.js", "review.js", "status.js", "agent-map.js"):
            self.assertRegex((TEMPLATES / name).read_text(), r"door\.get\(path\)", name)
        for name in ("account.js", "sidebar.js"):
            self.assertIn("net.request('credential','/api/v1/sign-out'", (TEMPLATES / name).read_text(), name)


# ------------------------------------------------------------------------------------------------------------------ U8, S7: the Skills clock
SKILLS_CLOCK = r"""
(async()=>{
  const out={};
  skew=2*3600*1000;                                       // the client clock is two hours ahead
  const serverNow=realNow();
  const serverDate=new Date(serverNow).toUTCString();
  const registry={schema_version:'1.0',version:7,readable:true,skills:[{id:'script-skill',name:'Script skill',status:'enabled',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'abc',check:null,assignments:[]}],connections:[],command_approvals:[]};
  launch([F.shell,F.skills],'/skills',(e,o)=>{
    if(e.url==='/api/v1/session'||e.url==='/api/v1/health-summary')return wait(o.signal);      // the shell's own refresh is delayed: it cannot teach the clock first
    if(e.url.startsWith('/api/v1/skills/registry'))return reply(200,registry);                  // none of the page's other answers carries a Date
    if(e.url.startsWith('/api/v1/skills/offers'))return reply(200,{offers:[],words:'None.'});
    if(e.url.startsWith('/api/v1/keys/names'))return reply(200,{keys:[]});
    if(e.url.startsWith('/api/v1/account'))return reply(200,{password:{set:true},authenticator:'none'});
    if(e.url.startsWith('/api/v1/admin/preview'))return reply(200,{precondition_digest:'d'.repeat(64),preview:{title:'t',changes:['A line'],warnings:[],blocked:null}},serverDate);      // only the mandatory preview does
    if(e.url==='/api/v1/intents'&&e.method==='POST')return reply(200,Object.assign({outcome:'SUCCEEDED',result:{}},process.env.REPLAY?{idempotent_replay:true}:{}));
    return reply(404,{});
  });
  await sleep(80);
  const disable=all(ids.skills,n=>n.tag==='button'&&n.textContent==='Disable')[0];
  disable.click();await sleep(40);
  ids['confirm-go'].click();await sleep(40);
  const post=log.find(e=>e.method==='POST'&&e.url==='/api/v1/intents');
  out.sent=!!post;
  if(post){out.issuedOff=Math.abs(Date.parse(post.body.issued_at)-serverNow);out.expiresAfter=Date.parse(post.body.expires_at)-Date.parse(post.body.issued_at);}
  out.shellReadsStillWaiting=log.filter(e=>e.url==='/api/v1/session').length>0;
  out.said=txt('skills-message');out.sheetHidden=ids['confirm-sheet'].hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class SkillsClockTests(unittest.TestCase):
    def test_a_skills_action_straight_after_its_preview_uses_the_controllers_time_with_a_client_clock_two_hours_off(self) -> None:      # criterion 7, S7
        seen = run_node(self, SKILLS_CLOCK, {"shell": "shell.js", "skills": "skills.js"}, page_ids("skills.html"))
        self.assertTrue(seen["sent"])
        self.assertTrue(seen["shellReadsStillWaiting"])
        self.assertLess(seen["issuedOff"], 10000)           # within seconds of the controller's time, not two hours (7,200,000 ms) away
        self.assertEqual(300000, seen["expiresAfter"])

    def test_no_script_builds_an_envelope_from_the_raw_clock(self) -> None:
        holders = {}
        for script in sorted(TEMPLATES.glob("*.js")):
            source = page_script(script.read_text())
            if re.search(r"\bissued_at\s*:", source):          # the field an envelope's time is written to
                holders[script.name] = source
        self.assertEqual({"shell.js", "dashboard.js", "review.js"}, set(holders))      # the only builders; the Skills page has none of its own
        for name, source in holders.items():
            builder = source[source.index("function buildEnvelope"):][:1400]
            self.assertIn("Date.now()+serverOffset", builder, name)         # every one of them corrects the clock with the server's time
        skills = (TEMPLATES / "skills.js").read_text()
        for needed in ("door.act.buildEnvelope(", "door.act.sendIntent("):
            self.assertIn(needed, skills)
        self.assertNotIn("function envelope", skills)
        self.assertNotIn("Date.now", skills)
        # the other builders prefer the shared one, with the same corrected clock
        for name in ("dashboard.js", "review.js"):
            self.assertIn("return door.act.buildEnvelope(intent,target,params,digest,key);", (TEMPLATES / name).read_text())


# ------------------------------------------------------------------------------------------------------------------ U7, S8: ending the other sign-ins
END_OTHERS = r"""
(async()=>{
  const out={};
  let others=1,unreadable=false;
  const sessions=()=>{const list=[{session_id:'0123456789abcdef',device:'This browser',address:'192.0.2.1',method:'password',remembered:false,signed_in_at:'t',last_seen_at:'t',expires_at:'t',idle_limit_seconds:7200,this_one:true}];
    for(let i=0;i<others;i++)list.push({session_id:'fedcba98765432'+String(10+i),device:'Other '+i,address:'192.0.2.'+(10+i),method:'password',remembered:false,signed_in_at:'t',last_seen_at:'t',expires_at:'t',idle_limit_seconds:7200,this_one:false});return list;};
  const view=()=>({schema_version:'1.0',account:{name:'Alex',role:'admin',state:'active'},sign_in:{kind:'password',session_id:'0123456789abcdef',device:'This browser',method:'password',remembered:false,expires_at:'2026-10-10T20:00:00+00:00',idle_limit_seconds:7200},password:{set:true,set_at:'t'},authenticator:'none',sessions:sessions(),rules:{}});
  launch([F.shell,F.account],'/account',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,SESSION);
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    if(e.url==='/api/v1/account'){if(unreadable)return reply(500,{});return reply(200,view());}
    if(e.url==='/api/v1/preferences')return reply(200,{preferences:{'work.submit_default':'queue'}});
    if(e.url.startsWith('/api/v1/intents/precondition'))return reply(200,{precondition_digest:'f'.repeat(64),facts:{}});
    if(e.url==='/api/v1/intents'&&e.method==='POST'){others=0;return reply(200,Object.assign({outcome:'SUCCEEDED',result:{sessions_ended:3}},process.env.REPLAY?{idempotent_replay:true}:{}));}
    return reply(404,{});
  });
  await sleep(80);
  const button=doc.getElementById('sessions-others');
  const intents=()=>log.filter(e=>e.method==='POST'&&e.url==='/api/v1/intents').length;
  // 1. the page showed one other sign-in; by the time the button is used there are three: the sheet re-reads and says three, and nothing is sent
  others=3;button.click();await sleep(60);
  out.opened={hidden:ids['end-sheet'].hidden,count:txt('end-count'),sent:intents(),focus:doc.activeElement&&doc.activeElement.id,confirm:ids['end-confirm'].disabled};
  // 2. Escape cancels: nothing sent, the sheet closes, focus returns to the button
  (ids['end-sheet'].listeners.keydown||[]).forEach(f=>f({key:'Escape',preventDefault(){}}));
  out.escaped={hidden:ids['end-sheet'].hidden,sent:intents(),focus:doc.activeElement&&doc.activeElement.id};
  // 3. Cancel does the same
  button.click();await sleep(60);ids['end-cancel'].click();
  out.cancelled={hidden:ids['end-sheet'].hidden,sent:intents(),focus:doc.activeElement&&doc.activeElement.id};
  // 4. the list cannot be read: the sheet says so plainly and still lets the person choose
  unreadable=true;button.click();await sleep(60);
  out.unreadable={count:txt('end-count'),confirm:ids['end-confirm'].disabled,sent:intents()};
  ids['end-confirm'].click();await sleep(80);
  out.confirmed={sent:intents(),type:log.filter(e=>e.method==='POST')[0].body.intent_type,hidden:ids['end-sheet'].hidden,said:txt('account-message')};
  // 5. nothing to end: said, and nothing can be confirmed
  unreadable=false;others=0;button.click();await sleep(60);
  out.none={count:txt('end-count'),confirm:ids['end-confirm'].disabled};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class EndOtherSignInsTests(unittest.TestCase):
    def test_ending_other_sign_ins_needs_a_confirmation_that_reads_again_and_cancelling_sends_nothing(self) -> None:      # criterion 6, S8
        seen = run_node(self, END_OTHERS, {"shell": "shell.js", "account": "account.js"}, page_ids("account.html"))
        self.assertFalse(seen["opened"]["hidden"])
        self.assertIn("This will end 3 other sign-ins", seen["opened"]["count"])      # the current count, read again, not the one the page was drawn with
        self.assertEqual(0, seen["opened"]["sent"])
        self.assertEqual("end-confirm", seen["opened"]["focus"])
        self.assertEqual((True, 0, "sessions-others"), (seen["escaped"]["hidden"], seen["escaped"]["sent"], seen["escaped"]["focus"]))
        self.assertEqual((True, 0, "sessions-others"), (seen["cancelled"]["hidden"], seen["cancelled"]["sent"], seen["cancelled"]["focus"]))
        self.assertIn("could not be read", seen["unreadable"]["count"])
        self.assertIn("You can still end them all", seen["unreadable"]["count"])
        self.assertFalse(seen["unreadable"]["confirm"])
        self.assertEqual(0, seen["unreadable"]["sent"])
        self.assertEqual(("account.sessions.end_others", 1, True), (seen["confirmed"]["type"], seen["confirmed"]["sent"], seen["confirmed"]["hidden"]))
        self.assertIn("3 other sign-ins were ended", seen["confirmed"]["said"])
        self.assertIn("no other sign-ins", seen["none"]["count"])
        self.assertTrue(seen["none"]["confirm"])

    def test_the_sheet_is_markup_the_page_does_not_build_and_sends_only_through_the_one_intent(self) -> None:
        html = page_text("account.html")
        self.assertRegex(html, r'<section id="end-sheet" class="sheet" role="alertdialog" aria-labelledby="end-title" aria-describedby="end-intro end-count" tabindex="-1" hidden>')
        script = (TEMPLATES / "account.js").read_text()
        self.assertEqual(1, script.count("'account.sessions.end_others'"))
        self.assertLess(script.index("function openEndSheet"), script.index("'account.sessions.end_others'"))


# ------------------------------------------------------------------------------------------------------------------ U4: a fresh root
class FreshRootLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-fresh-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out):
            status = cli.main(list(argv))
        return status, out.getvalue()

    def test_status_on_a_fresh_root_prints_its_refusal_and_no_log_note_and_creates_nothing(self) -> None:      # criterion 5
        status, out = self.run_cli("--root", str(self.root), "status")
        self.assertEqual(1, status)
        self.assertTrue(out.startswith("Refused: "), out)
        self.assertNotIn("Result not logged", out)
        self.assertEqual([], list(self.root.iterdir()))          # logging still never creates a root or a runtime directory

    def test_a_write_failure_on_a_real_runtime_directory_still_prints_the_note(self) -> None:
        (self.root / ".runtime").mkdir()
        (self.root / ".runtime" / "logs").write_text("not a directory")           # the log directory cannot be made
        status, out = self.run_cli("--root", str(self.root), "status")
        self.assertEqual(1, status)
        self.assertEqual(1, out.count("(Result not logged:"))
        self.assertTrue((self.root / ".runtime" / "logs").is_file())

    def test_a_runtime_path_that_is_not_a_directory_is_not_mistaken_for_a_fresh_root(self) -> None:
        (self.root / ".runtime").write_text("in the way")
        _status, out = self.run_cli("--root", str(self.root), "status")
        self.assertIn("(Result not logged:", out)
        self.assertIn("is not a directory", out)

    def test_a_missing_root_keeps_its_note(self) -> None:
        _status, out = self.run_cli("--root", str(self.root / "missing"), "status")
        self.assertIn("(Result not logged:", out)

    def test_the_log_helper_raises_the_quiet_kind_only_for_a_missing_runtime_directory(self) -> None:
        with self.assertRaises(cli._NoRuntimeDirectory):
            cli._write_cli_log(argparse.Namespace(root=str(self.root)), 0)
        self.assertTrue(issubclass(cli._NoRuntimeDirectory, OSError))


# ------------------------------------------------------------------------------------------------------------------ S3, M5, D8: documents and the repository
def current_docs() -> list[Path]:
    found = [ROOT / "README.md", ROOT / "CLAUDE.md", ROOT / "AGENTS.md"]
    found.extend(sorted(DOCS.rglob("*.md")))
    return found


class DocumentTests(unittest.TestCase):
    def test_the_security_model_states_what_the_code_does_about_the_token(self) -> None:      # criterion 4, S3
        text = (DOCS / "security-model" / "README.md").read_text()
        self.assertIn("never in a cookie or a URL", text)
        self.assertIn("session storage", text)
        self.assertIn("Remember this device", text)
        self.assertNotIn("never in a cookie, a URL or local storage", text)

    def test_no_current_document_claims_the_token_is_never_in_local_storage(self) -> None:
        absolute = re.compile(r"never in a cookie, a URL or local storage|never in a cookie, a URL or in local storage", re.I)
        offenders = [str(path.relative_to(ROOT)) for path in current_docs() if absolute.search(path.read_text())]
        self.assertEqual([], offenders)
        for name in ("observability.md", "guides/sign-in.md", "ux-contract-v1.0.md"):      # the places that said "only in the tab" now say what Remember this device does
            self.assertIn("Remember this device", (DOCS / name).read_text(), name)

    def test_the_standing_authorization_is_not_in_any_current_document_but_is_kept_as_history(self) -> None:      # criterion 4, M5
        for path in current_docs():
            text = path.read_text()
            with self.subTest(str(path.relative_to(ROOT))):
                self.assertNotIn("Standing operator authorization", text)
                self.assertNotIn("the development agent may commit", text)
                self.assertNotIn("under the standing authorization", text)
        self.assertFalse((DOCS / "archive").exists(), "the record is kept in git history, not in the tree")

    def test_current_states_the_facts_at_this_release(self) -> None:
        current = (DOCS / "state" / "CURRENT.md").read_text()
        self.assertIn(f"The schema version is {CURRENT_SCHEMA_VERSION} ", current)
        self.assertNotIn("**Not released or deployed.** Stages 19", current)
        self.assertIn("Release status (corrected by FC-37.1)", current)

    def test_current_names_no_installed_build_and_decisions_use_the_next_number(self) -> None:      # R7
        current = (DOCS / "state" / "CURRENT.md").read_text()
        paragraph = current[current.index("**Release status (corrected by FC-37.1).**"):].split("\n- ", 1)[0]
        self.assertNotRegex(paragraph, r"forgecommand-[0-9a-f]{7}|installed build|be0e596|fc5d942")
        self.assertIn("No release is tagged yet", paragraph)
        self.assertIn("facts of that deployment", paragraph)
        self.assertIn("no migration; D-105.**", current)

    def test_no_text_promises_that_a_request_cannot_run_twice(self) -> None:      # R2
        overpromise = re.compile(r"cannot (?:run|be (?:sent|done|recorded)) twice|safely, because it cannot", re.I)
        offenders = [str(path.relative_to(ROOT)) for path in [*current_docs(), *sorted(TEMPLATES.glob("*.js")), *sorted((ROOT / "src" / "forgecommand" / "docs_shipped" / "docs" / "guides").glob("*.md"))] if overpromise.search(path.read_text())]
        self.assertEqual([], offenders)
        guide = " ".join((DOCS / "guides" / "read-status.md").read_text().split())
        for needed in ("within 15 minutes", "until the page is reloaded", "the change may run again"):
            self.assertIn(needed, guide, needed)
        self.assertIn("within 15 minutes", (DOCS / "ux-contract-v1.0.md").read_text())
        self.assertIn("within 15 minutes and before you reload it", (ROOT / "src" / "forgecommand" / "docs_shipped" / "docs" / "guides" / "answer-a-decision.md").read_text())
        for name in ("shell.js", "dashboard.js", "review.js", "fleet.js", "admin.js", "agent-map.js", "sidebar.js"):
            self.assertIn("after a reload", (TEMPLATES / name).read_text(), name)
        self.assertNotIn("sessionStorage.setItem('forgecommand.pending", (TEMPLATES / "shell.js").read_text())      # no storage was added for the held keys
        self.assertNotRegex((TEMPLATES / "shell.js").read_text().split("const RETAIN_MS")[1].split("function buildEnvelope")[0], r"sessionStorage|localStorage|indexedDB|document\.cookie")

    def test_every_copy_of_the_never_in_a_url_claim_names_the_one_time_sign_in_link(self) -> None:      # R4
        claim = re.compile(r"never in a cookie or (?:a URL|an address)")
        found = 0
        for path in current_docs():
            text = path.read_text()
            for match in claim.finditer(text):
                found += 1
                self.assertIn("one-time sign-in link", text[match.start():match.start() + 500], str(path.relative_to(ROOT)))
        self.assertGreaterEqual(found, 2)
        self.assertIn("#token=", (DOCS / "security-model" / "README.md").read_text().split("A token travels only")[1][:600])

    def test_the_documents_describe_the_read_only_address_as_it_now_behaves(self) -> None:      # U1
        for path, needed in (("docs/security-model/README.md", "Status page at `/` and `/dashboard`"), ("docs/operations/README.md", "opens the Status page at `/` and `/dashboard`"),
                             ("docs/guides/administer-from-the-cli.md", "`/` and `/dashboard` both open the Status page"), ("README.md", "opens the Status page")):
            self.assertIn(needed, (ROOT / path).read_text(), path)
        guide = " ".join((DOCS / "guides" / "read-status.md").read_text().split())
        for needed in ("Mode unknown", "Shadow: nothing is pushed, published or deployed.", "the outcome is unknown", "20-second limit", "60-second limit", "Escape"):
            self.assertIn(needed, guide, needed)

    def test_no_model_vendor_or_workstation_value_in_the_new_product_text(self) -> None:
        # the words are built from parts so that this file does not hold them itself
        banned = ["her" + "dr", "o" + "pus", "son" + "net", "hai" + "ku", "cla" + "ude", "co" + "dex", "so" + "l\\b", "ter" + "ra\\b", "lu" + "na\\b", "halo" + "gen", "/home/", "joe" + "does"]
        pattern = re.compile("|".join(banned), re.I)
        shell = (TEMPLATES / "shell.js").read_text()
        new_words = shell[shell.index("const DEADLINES="):shell.index("function deadlineError")] + shell[shell.index("const MODE_WORDS"):shell.index("const MODE_FRESH_MS")]
        self.assertEqual([], pattern.findall(new_words))
        self.assertEqual([], pattern.findall((TEMPLATES / "projects-need-sign-in.html").read_text()))

    def test_pid_files_are_not_tracked_and_are_ignored(self) -> None:      # criterion 9, D8
        self.assertFalse((ROOT / "stub.pid").exists())
        self.assertIn("*.pid", (ROOT / ".gitignore").read_text().splitlines())
        git = shutil.which("git")
        if git and (ROOT / ".git").exists():
            listed = subprocess.run([git, "-C", str(ROOT), "ls-files", "*.pid", "**/*.pid"], capture_output=True, text=True).stdout.split()
            self.assertEqual([], listed)
            ignored = subprocess.run([git, "-C", str(ROOT), "check-ignore", "-q", "service-stub.pid"]).returncode
            self.assertEqual(0, ignored)


class SafetyOfThePagesTests(unittest.TestCase):
    def test_no_script_gained_an_html_injection_sink_or_storage_use(self) -> None:
        for name in ("shell.js", "account.js", "skills.js", "sidebar.js", "sign-in.js", "status.js", "admin.js", "docs.js", "agent-map.js", "dashboard.js", "review.js"):
            source = page_script((TEMPLATES / name).read_text(), writes=name == "sign-in.js")
            for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "document.cookie", "WebSocket", "EventSource", "XMLHttpRequest"):
                self.assertNotIn(forbidden, source, f"{name}: {forbidden}")
        for name in ("projects-need-sign-in.html", *PAGES):
            html = page_text(name)
            self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>", name)
            self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=", name)
            self.assertNotIn("<style", html.lower(), name)
            self.assertNotRegex(html, r"\sstyle=", name)

    def test_the_new_page_is_packaged(self) -> None:
        self.assertIn("templates/projects-need-sign-in.html", (ROOT / "pyproject.toml").read_text())

    def test_the_new_page_is_in_the_built_wheel(self) -> None:
        import sys
        import zipfile
        work = Path(tempfile.mkdtemp(prefix="fc-wheel-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"):
            if (ROOT / name).exists():
                shutil.copy(ROOT / name, work / name)
        shutil.copytree(ROOT / "src", work / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
        shutil.copytree(ROOT / "bin", work / "bin")
        done = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", str(work / "out"), str(work)], capture_output=True, text=True, timeout=300, cwd=work)
        if done.returncode != 0:
            self.skipTest("the build tools are not installed here: " + done.stderr[-200:])
        names = zipfile.ZipFile(next((work / "out").glob("*.whl"))).namelist()
        self.assertIn("forgecommand/templates/projects-need-sign-in.html", names)
        self.assertIn("forgecommand/templates/shell.js", names)


if __name__ == "__main__":
    unittest.main()
