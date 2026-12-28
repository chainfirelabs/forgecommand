"""Stage 17a.4 (D-035): the sign-in page and the account page, checked structurally and (where node is installed) run against a tiny fake DOM and a fake controller.

The controller decides everything (see test_password_sign_in and test_password_admin).  Here the pages are checked to be static shells under the strict policy that build nothing
from markup, to keep passwords in password fields that are cleared as soon as they are answered (kept only while the authenticator code is asked for), to take a setup link or a token link once and remove it from the address, to keep the
session credential in this tab or, only when asked, in this browser, and to show a new authenticator key once.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests.script_rules import page_script
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.test_status_pages import SHELL_DOM


class StructureTests(unittest.TestCase):
    def test_each_remember_box_sits_in_the_info_line_row_that_centres_it_on_its_label(self) -> None:
        html = (TEMPLATES / "sign-in.html").read_text(encoding="utf-8")
        for box in ("sign-in-remember", "setup-remember"):
            self.assertRegex(html, r'<div class="info-line"><input id="%s" type="checkbox"> <label for="%s">' % (box, box))
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn(".info-line{display:flex;flex-wrap:wrap;align-items:center;", css)

    def test_the_sign_in_page_is_a_static_shell_with_labelled_password_fields(self) -> None:
        html, collector = parse("sign-in.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("password-form", "sign-in-name", "sign-in-password", "sign-in-code", "sign-in-remember", "sign-in-error", "setup-form", "setup-code", "setup-password", "setup-again",
                       "token-form", "token-input", "method-password", "method-setup", "method-token", "method-oidc"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["/assets/theme.js", "/assets/sign-in.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertEqual(["Sign in", "Sign in with your identity provider", "Sign in with your password", "Set up with a code", "Use an access token instead"], collector.headings)
        for needed in ("oidc-panel", "oidc-start", "oidc-label", "oidc-error"):                                  # Stage 17a.5: present, and hidden until the controller says a provider is set up
            self.assertIn(needed, ids, needed)
        self.assertRegex(html, r'<section id="oidc-panel"[^>]*\bhidden\b')
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
        self.assertNotIn("<style", html.lower())
        for tag, attrs in collector.tags:
            self.assertNotIn("style", attrs, tag)
            self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for tag, attrs in collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label"), attrs)
            if tag == "button":
                self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        for field in ("sign-in-password", "setup-password", "setup-again", "token-input"):
            self.assertRegex(html, rf'<input id="{field}"[^>]*type="password"')
        self.assertRegex(html, r'<input id="sign-in-name"[^>]*autocomplete="username"')
        self.assertRegex(html, r'<input id="sign-in-password"[^>]*autocomplete="current-password"')
        self.assertRegex(html, r'<input id="setup-password"[^>]*autocomplete="new-password"')
        self.assertRegex(html, r'autocomplete="one-time-code"')
        self.assertIn("Remember this device for 30 days", html)
        self.assertIn("12 hours", html)
        self.assertIn("2 hours", html)
        self.assertNotIn("forgecommand account", html)                      # no operator command is needed to sign in

    def test_the_account_page_has_the_same_header_and_safety_bar_and_a_sign_out(self) -> None:
        html, collector = parse("account.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("safety-bar", "bar-state", "bar-health", "bar-sheet", "updated-note", "refresh", "tab-work", "tab-status", "tab-admin", "tab-account", "menu-button", "nav-user-name", "nav-sign-out", "sign-out",
                       "pw-form", "pw-current", "pw-new", "pw-again", "auth-start-form", "auth-pending", "auth-confirm-form", "auth-off-form", "sessions", "sessions-others", "token-form"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/account.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertRegex(html, r'<a id="tab-account" href="/account" aria-current="page">.*?<span class="label">Account</span></a>')   # (FC-31.0: the sidebar link carries an icon)
        self.assertEqual(["Your account", "Sign in needed", "Your user account", "Change your password", "Authenticator app code", "Your sessions", "Work preferences"], collector.headings)   # FC-31.1: the Enter choice for Work
        for field in ("pw-current", "pw-new", "pw-again", "auth-start-password", "auth-off-password"):
            self.assertRegex(html, rf'<input id="{field}"[^>]*type="password"')
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for tag, attrs in collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label") or attrs.get("aria-labelledby"), attrs)

    def test_every_page_links_to_the_account_page(self) -> None:
        for page in ("dashboard.html", "status.html", "review.html", "admin.html", "account.html", "skills.html", "agent-map.html"):
            html, _collector = parse(page)
            self.assertRegex(html, r'<a id="tab-account" href="/account"[^>]*>.*?<span class="label">Account</span></a>', page)      # (FC-31.0: the sidebar links carry an icon)
            self.assertRegex(html, r'<a id="tab-admin" href="/admin"[^>]*>.*?<span class="label">Admin</span></a>', page)

    def test_the_scripts_build_nothing_from_markup_and_use_browser_storage_only_for_the_one_credential(self) -> None:
        for name, writes in (("sign-in.js", True), ("account.js", False), ("shell.js", False), ("sidebar.js", False), ("admin.js", False)):
            js = (TEMPLATES / name).read_text()
            for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie", "importScripts", "WebSocket",
                              "EventSource", "XMLHttpRequest"):
                self.assertNotIn(forbidden, page_script(js, writes=writes), f"{name}: {forbidden}")
            self.assertNotRegex(js, r"[?&]token=")
            self.assertNotRegex(js, r"https?://(?!chainfirelabs)")
        sign_in = (TEMPLATES / "sign-in.js").read_text()
        self.assertEqual(1, len(re.findall(r"localStorage\.setItem", sign_in)))                         # only the sign-in page writes the remembered credential
        for name in ("account.js", "shell.js", "sidebar.js", "admin.js", "review.js", "status.js"):
            self.assertNotIn("localStorage.setItem", (TEMPLATES / name).read_text(), name)
        # ECO-D-617: the unsent request is kept in this browser by design (issue 195).  The Work page may write exactly the one draft key and nothing else.
        dashboard = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual(["DRAFT_KEY", "DRAFT_KEY"], re.findall(r"localStorage\.setItem\(([^,)]*)", dashboard))
        self.assertNotIn("password", " ".join(re.findall(r"console\.\w+\([^)]*\)", sign_in)))

    def test_the_credential_goes_in_the_authorization_header_and_never_a_cookie_or_an_address(self) -> None:
        for name in ("sign-in.js", "account.js"):
            js = (TEMPLATES / name).read_text()
            self.assertIn("credentials:'omit'", js)
            self.assertNotIn("document.cookie", js)
        account = (TEMPLATES / "account.js").read_text()
        self.assertIn("Authorization", account)
        self.assertIn("'/api/v1/sign-out'", account)
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"'(/api/v1/intents)", (TEMPLATES / "shell.js").read_text()))))

    def test_the_shell_sends_people_without_a_credential_to_the_sign_in_page(self) -> None:
        js = (TEMPLATES / "shell.js").read_text()
        self.assertIn("goToSignIn", js)
        self.assertIn("/sign-in?next=", js)
        self.assertIn("indexOf('fcs1.')", js)                                               # only a password sign-in is dropped; a device token keeps the token form


def node(case: unittest.TestCase, script: str, page: str) -> dict:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    done = subprocess.run([binary, "-e", script, str(TEMPLATES / page)], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


PAGE_NODE = FAKE_DOM + r"""
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
const session={},local={};const assigned=[];const replaced=[];const calls=[];
function makeWindow(opts){
  opts=opts||{};
  const w={sessionStorage:{getItem:k=>session[k]??null,setItem:(k,v)=>{session[k]=String(v);},removeItem:k=>{delete session[k];}},
    localStorage:{getItem:k=>local[k]??null,setItem:(k,v)=>{local[k]=String(v);},removeItem:k=>{delete local[k];}},
    crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=i+1;return a;}},
    location:{pathname:opts.pathname||'/sign-in',search:opts.search||'',hash:opts.hash||'',origin:opts.origin||'https://forge.example.test',assign:u=>assigned.push(u),replace:u=>replaced.push(u)},
    history:{replaceState:(a,b,url)=>{w.location.hash='';w.replaced=url;}}};
  return w;
}
function boot(file,w,routes,shell){
  Object.values(ids).forEach(n=>{n.listeners={};});   // (a new page load has new listeners)
  const fetchImpl=async(url,options)=>{
    const method=(options&&options.method)||'GET';const body=options&&options.body?JSON.parse(options.body):null;
    calls.push({url,method,headers:(options&&options.headers)||{},body});
    const key=Object.keys(routes).find(k=>url===k||(url.startsWith(k)&&!(url.indexOf('/oidc/')>=0&&k.indexOf('/oidc/')<0)));   // (the provider routes are separate from the sign-in POST)
    if(!key)return response(404,{message:'no route '+url});
    const value=routes[key];const result=typeof value==='function'?value(url,method,body):value;
    return result&&result.status&&result.json?result:response(200,result);};
  if(shell)w.ForgeShell=shell;
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(file,'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
}
const E=id=>doc.getElementById(id);
const submit=id=>(E(id).listeners.submit||[]).forEach(f=>f({preventDefault(){}}));
const SESSION_CRED='fcs1.0123456789abcdef.'+'ab'.repeat(32);
const OK=(over)=>response(200,Object.assign({session:SESSION_CRED,expires_at:'2026-10-10T20:00:00+00:00',idle_limit_seconds:7200,remembered:false,method:'password',account:{name:'Alex',role:'admin'},device:'Firefox on Linux',message:'Signed in as Alex.'},over||{}));
"""

SIGN_IN_SCENARIOS = PAGE_NODE + r"""
(async()=>{
  const out={};
  // 1. a setup link: the code is read once, filled in, and removed from the address; nothing is stored
  let w=makeWindow({hash:'#setup=ABCD-EFGH-JKLM-NPQR-STUV'});boot(process.argv[1],w,{});
  out.setup={filled:E('setup-code').value,hashAfter:w.location.hash,address:w.replaced,session:Object.keys(session),local:Object.keys(local),state:E('state').textContent};
  E('setup-code').value='';
  // 2. a token link: stored like a pasted token (this tab), and removed
  w=makeWindow({hash:'#token=fct'+'1.0123456789abcdef.'+'cd'.repeat(32)});boot(process.argv[1],w,{});
  out.token={stored:Object.keys(session).concat(Object.keys(local)),hashAfter:w.location.hash,filled:E('token-input').value,shown:!E('token-panel').hidden,state:E('state').textContent};E('token-input').value='';
  // 3. anything else after the # is removed and stored nowhere
  w=makeWindow({hash:'#token=not-a-token'});boot(process.argv[1],w,{});
  out.junk={stored:Object.keys(session),hashAfter:w.location.hash,filled:E('setup-code').value};
  w=makeWindow({hash:'#setup=<script>alert(1)</script>'});boot(process.argv[1],w,{});
  out.junkSetup={filled:E('setup-code').value,hashAfter:w.location.hash};
  // 4. a password sign-in: the payload, the credential in this tab only, the password field cleared, then the dashboard
  E('setup-code').value='';
  w=makeWindow({search:'?next=/status'});let seen=null;
  boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{seen=b;return OK();}});
  E('sign-in-name').value=' Alex ';E('sign-in-password').value='purple harbor lantern 47';E('sign-in-remember').checked=false;
  submit('password-form');await sleep(40);
  out.password={sent:seen,session:session['forgecommand.token'],local:Object.keys(local),field:E('sign-in-password').value,assigned:assigned.slice(),state:E('state').textContent,
    method:calls.filter(c=>c.url==='/api/v1/sign-in')[0].method,headers:Object.keys(calls.filter(c=>c.url==='/api/v1/sign-in')[0].headers).sort()};
  // 5. remembered: kept in this browser, not in the tab
  for(const k of Object.keys(session))delete session[k];assigned.length=0;
  w=makeWindow({search:'?next=//evil.example'});boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{seen=b;return OK({remembered:true});}});
  E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';E('sign-in-remember').checked=true;
  submit('password-form');await sleep(40);
  out.remembered={sent:seen,session:Object.keys(session),local:local['forgecommand.token'],assigned:assigned.slice()};
  // 5b. R24-TASK-POLISH: the Agent Map's #task= comes through sign-in only for /agent-map and only for a task id; nothing else in a fragment is carried
  out.taskKept={};
  for(const [key,search,hash] of [['kept','?next=%2Fagent-map','#task=T-a'],['encoded','?next=%2Fagent-map','#task=T%3Aa.1'],['otherPath','?next=/status','#task=T-a'],['scripted','?next=%2Fagent-map','#task=%3Cscript%3E'],['slashes','?next=%2Fagent-map','#task=a//evil.example'],['other','?next=%2Fagent-map','#section=x'],['none','?next=%2Fagent-map','']]){
    for(const k of Object.keys(session))delete session[k];for(const k of Object.keys(local))delete local[k];assigned.length=0;
    w=makeWindow({search:search,hash:hash});boot(process.argv[1],w,{'/api/v1/sign-in':()=>OK()});
    E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';submit('password-form');await sleep(40);
    out.taskKept[key]=assigned.slice();
  }
  // 6. wrong password: the controller's words are shown, the field is cleared, nothing is stored
  for(const k of Object.keys(local))delete local[k];assigned.length=0;E('sign-in-remember').checked=false;
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':()=>response(401,{error:'unauthenticated',message:'That name and password were not accepted. Check both, and try again.'})});
  E('sign-in-name').value='Alex';E('sign-in-password').value='wrong wrong wrong';submit('password-form');await sleep(40);
  out.wrong={error:E('sign-in-error').textContent,hidden:E('sign-in-error').hidden,field:E('sign-in-password').value,stored:Object.keys(session).concat(Object.keys(local)),assigned:assigned.slice()};
  // 7. an authenticator: the code field appears, and the second submit carries the code
  const sent=[];
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{sent.push(b);return b.code?OK({method:'password+authenticator'}):response(401,{error:'authenticator_required',message:'Enter the 6-digit code from your authenticator app, then sign in again.'});}});
  let focused='';E('sign-in-code').focus=()=>{focused='sign-in-code';};E('sign-in-password').focus=()=>{focused='sign-in-password';};
  E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';submit('password-form');await sleep(40);
  out.codeShown={hidden:E('code-wrap').hidden,error:E('sign-in-error').textContent,errorHidden:E('sign-in-error').hidden,notice:E('sign-in-message').textContent,password:E('sign-in-password').value,focused:focused};
  E('sign-in-code').value='123456';submit('password-form');await sleep(40);
  out.codeSent={sent:sent.slice(),stored:session['forgecommand.token']};
  // 8. the first password by setup code: two different passwords never leave the page; the right pair does
  for(const k of Object.keys(session))delete session[k];sent.length=0;assigned.length=0;
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{sent.push(b);return OK();}});
  E('setup-remember').checked=false;E('setup-code').value='ABCD-EFGH-JKLM-NPQR-STUV';E('setup-password').value='purple harbor lantern 47';E('setup-again').value='purple harbor lantern 48';submit('setup-form');await sleep(40);
  out.mismatch={error:E('setup-error').textContent,sent:sent.length};
  E('setup-again').value='purple harbor lantern 47';submit('setup-form');await sleep(40);
  out.setupDone={sent:sent.slice(),stored:!!session['forgecommand.token'],fields:[E('setup-password').value,E('setup-again').value,E('setup-code').value],assigned:assigned.slice()};
  // 8b. too many attempts: the controller's own words when it sends them, plain words when a proxy in front answers with a page (N4)
  for(const k of Object.keys(session))delete session[k];assigned.length=0;
  const html429={status:429,ok:false,headers:{get:()=>null},json:async()=>{throw new Error('<html>429 Too Many Requests</html>');}};
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':()=>html429});
  E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';submit('password-form');await sleep(40);
  out.proxy429={error:E('sign-in-error').textContent,stored:Object.keys(session).concat(Object.keys(local))};
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':()=>response(429,{error:'rate_limited',message:'Too many sign-in attempts failed in a row, so no attempt is checked for the next 10 seconds.'})});
  E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';submit('password-form');await sleep(40);
  out.controller429=E('sign-in-error').textContent;
  w=makeWindow();boot(process.argv[1],w,{'/api/v1/sign-in':()=>html429});
  E('setup-code').value='ABCD-EFGH-JKLM-NPQR-STUV';E('setup-password').value='purple harbor lantern 47';E('setup-again').value='purple harbor lantern 47';submit('setup-form');await sleep(40);
  out.setup429=E('setup-error').textContent;
  // 9. the token form: kept in this tab, then back to the dashboard
  for(const k of Object.keys(session))delete session[k];assigned.length=0;
  w=makeWindow();boot(process.argv[1],w,{});
  E('token-input').value='fct'+'1.0123456789abcdef.'+'ef'.repeat(32);submit('token-form');
  out.tokenForm={stored:session['forgecommand.token'],field:E('token-input').value,assigned:assigned.slice()};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class EmergencyLinkTests(unittest.TestCase):      # FC-31.9d (D6); P2-04: the steps are on the page, not behind sign-in
    def test_the_markup_has_the_steps_and_both_commands_on_the_page_under_the_sign_in_card(self) -> None:
        html = (TEMPLATES / "sign-in.html").read_text(encoding="utf-8")
        self.assertIn('<p id="emergency-line" class="emergency-line quiet" hidden><a id="emergency-link" href="/admin">Emergency sign-in</a></p>', html)
        start = html.index('<details id="emergency-help"')
        block = html[start:html.index("</details>", start)]
        self.assertIn("<summary>Emergency sign-in</summary>", block)
        for command in ("forgecommand admin emergency status", "forgecommand admin emergency init --no-qr --yes", "forgecommand admin emergency rotate --no-qr --yes"):
            self.assertIn(f"<code>{command}</code>", block)
        self.assertIn("only in a browser on the machine that runs ForgeCommand", block)
        self.assertNotIn("/docs", html)                     # the guide is behind sign-in: a link to it bounces a locked-out person back here
        self.assertLess(html.index('id="token-panel"'), html.index('id="emergency-line"'))
        self.assertLess(html.index('id="emergency-line"'), html.index('id="emergency-help"'))
        self.assertNotIn("page-note", html)                 # issue row 75: no footer note
        # the commands on the page are the ones the guide gives (Lane C anchor: guide sign-in, section emergency)
        guide = (TEMPLATES.parents[3] / "docs" / "guides" / "sign-in.md")
        if guide.exists() and "## Emergency sign-in" in (text := guide.read_text(encoding="utf-8")):
            self.assertIn("## Emergency sign-in\n", text)
            for command in ("forgecommand admin emergency status", "forgecommand admin emergency init --no-qr --yes", "forgecommand admin emergency rotate --no-qr --yes"):
                self.assertIn(command, text)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_loopback_address_shows_the_link_to_the_emergency_panel_and_any_other_address_shows_the_steps(self) -> None:
        source = (TEMPLATES / "sign-in.js").read_text(encoding="utf-8")
        start = source.index("(function emergencyLink(){")
        block = source[start:source.index("})();", start) + 5]
        script = r"""
const run=host=>{const line={hidden:true},help={hidden:false};
  const $=id=>id==='emergency-line'?line:help;const window={location:{hostname:host}};
  (new Function('$','window',process.argv[1]))($,window);return [line.hidden,help.hidden];};
console.log(JSON.stringify(['127.0.0.1','localhost','LocalHost','[::1]','::1','forge.example.test','192.0.2.7','127.0.0.1.example.test'].map(run)));
"""
        out = subprocess.run(["node", "-e", script, block], capture_output=True, text=True, timeout=30, check=True).stdout
        self.assertEqual([[False, True]] * 5 + [[True, False]] * 3, json.loads(out))


class SignInPageScenarioTests(unittest.TestCase):
    def test_the_page_scenarios(self) -> None:
        seen = node(self, SIGN_IN_SCENARIOS, "sign-in.js")
        # 1-3. links
        self.assertEqual({"filled": "ABCD-EFGH-JKLM-NPQR-STUV", "hashAfter": "", "address": "/sign-in", "session": [], "local": []}, {key: seen["setup"][key] for key in ("filled", "hashAfter", "address", "session", "local")})
        self.assertIn("Choose your password", seen["setup"]["state"])
        # a device-token link is never used without the person: it fills the token form and stores nothing until "Use this token" is pressed
        self.assertEqual(([], "", "fct" + "1.0123456789abcdef." + "cd" * 32, True), (seen["token"]["stored"], seen["token"]["hashAfter"], seen["token"]["filled"], seen["token"]["shown"]))
        self.assertIn("only if you asked for it", seen["token"]["state"])
        self.assertEqual(([], "", ""), (seen["junk"]["stored"], seen["junk"]["hashAfter"], seen["junk"]["filled"]))
        self.assertEqual(("", ""), (seen["junkSetup"]["filled"], seen["junkSetup"]["hashAfter"]))
        # 4. password sign-in
        self.assertEqual({"name": "Alex", "password": "purple harbor lantern 47", "remember": False}, seen["password"]["sent"])
        self.assertEqual("fcs1.0123456789abcdef." + "ab" * 32, seen["password"]["session"])
        self.assertEqual([[], "", ["/status"]], [seen["password"]["local"], seen["password"]["field"], seen["password"]["assigned"]])
        self.assertEqual(["Content-Type"], seen["password"]["headers"])                    # no Authorization and no cookie on the sign-in itself
        self.assertEqual("POST", seen["password"]["method"])
        # 5. remembered, and an off-site "next" is ignored
        self.assertTrue(seen["remembered"]["sent"]["remember"])
        self.assertEqual(([], "fcs1.0123456789abcdef." + "ab" * 32, ["/work"]), (seen["remembered"]["session"], seen["remembered"]["local"], seen["remembered"]["assigned"]))
        self.assertEqual({"kept": ["/agent-map#task=T-a"], "encoded": ["/agent-map#task=T%3Aa.1"], "otherPath": ["/status"], "scripted": ["/agent-map"], "slashes": ["/agent-map"], "other": ["/agent-map"], "none": ["/agent-map"]},
                         seen["taskKept"])
        # 6. wrong password
        self.assertIn("name and password were not accepted", seen["wrong"]["error"])
        self.assertEqual((False, "", [], []), (seen["wrong"]["hidden"], seen["wrong"]["field"], seen["wrong"]["stored"], seen["wrong"]["assigned"]))
        # 7. authenticator
        self.assertFalse(seen["codeShown"]["hidden"])
        # P3-04: the password is kept (the second submit below types only the code), the request is a notice and not an error, and the cursor is in the code field
        self.assertEqual(("", True), (seen["codeShown"]["error"], seen["codeShown"]["errorHidden"]))
        self.assertIn("6-digit code", seen["codeShown"]["notice"])
        self.assertEqual(("purple harbor lantern 47", "sign-in-code"), (seen["codeShown"]["password"], seen["codeShown"]["focused"]))
        self.assertEqual([{"name": "Alex", "password": "purple harbor lantern 47", "remember": False}, {"name": "Alex", "password": "purple harbor lantern 47", "remember": False, "code": "123456"}],
                         seen["codeSent"]["sent"])
        self.assertTrue(seen["codeSent"]["stored"])
        # 8. first password
        self.assertIn("two passwords are different", seen["mismatch"]["error"])
        self.assertEqual(0, seen["mismatch"]["sent"])
        self.assertEqual([{"setup_code": "ABCD-EFGH-JKLM-NPQR-STUV", "password": "purple harbor lantern 47", "remember": False}], seen["setupDone"]["sent"])
        self.assertEqual((True, ["", "", ""], ["/work"]), (seen["setupDone"]["stored"], seen["setupDone"]["fields"], seen["setupDone"]["assigned"]))
        # 8b. 429
        self.assertEqual("Too many sign-in attempts from here; wait a few minutes and try again. The failed attempts may not have been yours, and your password is unchanged.", seen["proxy429"]["error"])
        self.assertEqual([], seen["proxy429"]["stored"])
        self.assertEqual("Too many sign-in attempts failed in a row, so no attempt is checked for the next 10 seconds.", seen["controller429"])
        self.assertEqual("Too many sign-in attempts from here; wait a few minutes and try again. The failed attempts may not have been yours, and your password is unchanged.", seen["setup429"])
        # 9. token form
        self.assertEqual(("fct" + "1.0123456789abcdef." + "ef" * 32, "", ["/work"]), (seen["tokenForm"]["stored"], seen["tokenForm"]["field"], seen["tokenForm"]["assigned"]))


OIDC_SCENARIOS = PAGE_NODE + r"""
const START='/api/v1/sign-in/oidc/start';
(async()=>{
  const out={};
  // 1. nothing is configured: the controller says so (or does not know the route), and nothing about a provider is shown
  E('oidc-panel').hidden=true;   // (the page's markup hides it; this fake page does not read the markup)
  let w=makeWindow();boot(process.argv[1],w,{[START]:{schema_version:'1.0',configured:false,label:null}});await sleep(30);
  out.off={hidden:E('oidc-panel').hidden,calls:calls.map(c=>c.method+' '+c.url)};
  calls.length=0;
  w=makeWindow();boot(process.argv[1],w,{});await sleep(30);
  out.unknownRoute={hidden:E('oidc-panel').hidden};
  // 2. configured: the button appears with the provider's label, set as text
  calls.length=0;
  w=makeWindow({search:'?next=/status'});let started=0;
  boot(process.argv[1],w,{[START+'?check=true']:{schema_version:'1.0',configured:true,label:'<b>Example ID</b>'},[START]:(u)=>{started+=1;return {schema_version:'1.0',configured:true,label:'x',authorization_url:'https://id.example.test/authorize?state=abc&nonce=def',expires_in_seconds:600};}});
  await sleep(30);
  out.on={hidden:E('oidc-panel').hidden,label:E('oidc-label').textContent};
  // 3. the button: remember is kept for the trip back, and the browser is sent to the provider's address
  E('oidc-start').click();await sleep(30);
  out.start={assigned:assigned.slice(),pending:session['forgecommand.oidc'],method:calls[calls.length-1].method,headers:Object.keys(calls[calls.length-1].headers).sort(),started:started,local:Object.keys(local)};
  assigned.length=0;
  // 4. a refused start shows the controller's words and goes nowhere
  w=makeWindow();boot(process.argv[1],w,{[START+'?check=true']:{configured:true,label:'Example ID'},[START]:()=>response(503,{error:'unavailable',message:'The identity provider could not be reached.'})});
  await sleep(30);E('oidc-start').click();await sleep(30);
  out.startRefused={error:E('oidc-error').textContent,hidden:E('oidc-error').hidden,assigned:assigned.slice(),pending:session['forgecommand.oidc']||null};
  // 5. the way back: code and state are removed from the address at once, posted to the existing sign-in, and the credential kept as for a password
  for(const k of Object.keys(session))delete session[k];
  session['forgecommand.oidc']=JSON.stringify({binding:'b'.repeat(48),next:'/status'});
  w=makeWindow({search:'?code=abc.def&state='+'s'.repeat(43)+'&iss=https%3A%2F%2Fid.example.test&session_state=zz'});let seen=null;
  boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{seen=b;return OK({method:'oidc'});}});
  out.callbackAddress=w.replaced;
  await sleep(40);
  out.callback={sent:seen,session:session['forgecommand.token'],pending:session['forgecommand.oidc']||null,local:Object.keys(local),assigned:assigned.slice(),post:calls.filter(c=>c.url==='/api/v1/sign-in').length,
    headers:Object.keys(calls.filter(c=>c.url==='/api/v1/sign-in')[0].headers).sort()};
  assigned.length=0;
  // 6. a provider sign-in is never remembered (the credential stays in this tab), and a pending next that is not a local path is ignored
  for(const k of Object.keys(session))delete session[k];
  session['forgecommand.oidc']=JSON.stringify({binding:'c'.repeat(48),next:'//evil.example'});
  w=makeWindow({search:'?code=abc&state='+'t'.repeat(43)});boot(process.argv[1],w,{'/api/v1/sign-in':(u,m,b)=>{seen=b;return OK({method:'oidc'});}});await sleep(40);
  out.remembered={sent:seen,session:Object.keys(session),local:local['forgecommand.token']||null,assigned:assigned.slice()};
  assigned.length=0;for(const k of Object.keys(local))delete local[k];
  // 6a. R24-TASK-POLISH: the trip to the provider keeps the Agent Map task and the way back opens it; a pending next with anything else after the path is ignored
  out.taskTrip={};
  for(const k of Object.keys(session))delete session[k];calls.length=0;
  w=makeWindow({search:'?next=%2Fagent-map',hash:'#task=T-a'});
  boot(process.argv[1],w,{[START+'?check=true']:{configured:true,label:'Example ID'},[START]:()=>({schema_version:'1.0',configured:true,label:'x',authorization_url:'https://id.example.test/authorize?state=abc'})});
  await sleep(30);E('oidc-start').click();await sleep(30);out.taskTrip.pending=JSON.parse(session['forgecommand.oidc']).next;
  for(const [key,next] of [['kept','/agent-map#task=T-a'],['bad','/agent-map#task=%3Cscript%3E'],['otherPath','/status#task=T-a'],['query','/agent-map?x=1#task=T-a']]){
    for(const k of Object.keys(session))delete session[k];assigned.length=0;
    session['forgecommand.oidc']=JSON.stringify({binding:'e'.repeat(48),next:next});
    w=makeWindow({search:'?code=abc&state='+'v'.repeat(43)});boot(process.argv[1],w,{'/api/v1/sign-in':()=>OK({method:'oidc'})});await sleep(40);
    out.taskTrip[key]=assigned.slice();
  }
  assigned.length=0;for(const k of Object.keys(local))delete local[k];
  // 6b. a way back that this tab did not start (no pending value) is not even sent
  for(const k of Object.keys(session))delete session[k];calls.length=0;
  w=makeWindow({search:'?code=abc&state='+'t'.repeat(43)});boot(process.argv[1],w,{[START+'?check=true']:{configured:true,label:'Example ID'},'/api/v1/sign-in':()=>OK({method:'oidc'})});await sleep(60);
  out.otherTab={error:E('oidc-error').textContent,posts:calls.filter(c=>c.method==='POST').length,stored:Object.keys(session).concat(Object.keys(local))};
  for(const k of Object.keys(session))delete session[k];
  // 7. the controller refuses the sign-in: its words are shown, nothing is stored, and the button is offered again
  for(const k of Object.keys(session))delete session[k];
  session['forgecommand.oidc']=JSON.stringify({binding:'d'.repeat(48),next:'/work'});
  w=makeWindow({search:'?code=abc&state='+'u'.repeat(43)});
  boot(process.argv[1],w,{[START+'?check=true']:{configured:true,label:'Example ID'},'/api/v1/sign-in':()=>response(401,{error:'unauthenticated',message:'You signed in with Example ID, but your account there is not in a group that may use ForgeCommand.'})});
  await sleep(60);
  out.refused={error:E('oidc-error').textContent,stored:Object.keys(session).concat(Object.keys(local)),assigned:assigned.slice(),panel:E('oidc-panel').hidden};
  // 8. the provider itself reports a problem (?error=...): nothing is posted and its text is not shown
  calls.length=0;
  w=makeWindow({search:'?error=access_denied&error_description=%3Cscript%3E&state='+'v'.repeat(43)});boot(process.argv[1],w,{[START+'?check=true']:{configured:true,label:'Example ID'}});await sleep(60);
  out.providerError={error:E('oidc-error').textContent,posts:calls.filter(c=>c.method==='POST').length,address:w.replaced};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class OidcPageScenarioTests(unittest.TestCase):
    def test_the_button_the_trip_to_the_provider_and_the_way_back(self) -> None:
        seen = node(self, OIDC_SCENARIOS, "sign-in.js")
        self.assertEqual((True, ["GET /api/v1/sign-in/oidc/start?check=true"]), (seen["off"]["hidden"], seen["off"]["calls"]))       # one question, no state is made by a page load
        self.assertTrue(seen["unknownRoute"]["hidden"])
        self.assertEqual((False, "<b>Example ID</b>"), (seen["on"]["hidden"], seen["on"]["label"]))                                  # shown as text, never as markup
        self.assertEqual(["https://id.example.test/authorize?state=abc&nonce=def"], seen["start"]["assigned"])
        pending = json.loads(seen["start"]["pending"])
        self.assertEqual(("/status", True), (pending["next"], bool(re.fullmatch(r"[0-9a-f]{48}", pending["binding"]))))               # a random value for this tab, kept for the way back
        self.assertEqual(("GET", ["X-ForgeCommand-Dashboard", "X-ForgeCommand-Sign-In-Binding"], 1, []),
                         (seen["start"]["method"], seen["start"]["headers"], seen["start"]["started"], seen["start"]["local"]))   # no credential, no cookie; the value and where the page is travel in headers, not in the address
        self.assertEqual({"pending": "/agent-map#task=T-a", "kept": ["/agent-map#task=T-a"], "bad": ["/work"], "otherPath": ["/work"], "query": ["/work"]}, seen["taskTrip"])
        self.assertIn("could not be reached", seen["startRefused"]["error"])
        self.assertEqual(([], None), (seen["startRefused"]["assigned"], seen["startRefused"]["pending"]))
        self.assertEqual("/sign-in", seen["callbackAddress"])                                                                          # code and state are gone from the address at once
        self.assertEqual({"oidc": {"code": "abc.def", "state": "s" * 43, "binding": "b" * 48, "iss": "https://id.example.test"}}, seen["callback"]["sent"])         # no `remember`: not offered
        self.assertEqual(("fcs1.0123456789abcdef." + "ab" * 32, None, [], ["/status"], 1, ["Content-Type"]),
                         (seen["callback"]["session"], seen["callback"]["pending"], seen["callback"]["local"], seen["callback"]["assigned"], seen["callback"]["post"], seen["callback"]["headers"]))
        self.assertEqual(({"oidc": {"code": "abc", "state": "t" * 43, "binding": "c" * 48}}, ["forgecommand.token"], None, ["/work"]),
                         (seen["remembered"]["sent"], seen["remembered"]["session"], seen["remembered"]["local"], seen["remembered"]["assigned"]))        # kept in this tab only
        self.assertIn("not started in this browser tab", seen["otherTab"]["error"])
        self.assertEqual((0, []), (seen["otherTab"]["posts"], seen["otherTab"]["stored"]))
        self.assertIn("not in a group", seen["refused"]["error"])
        self.assertEqual(([], [], False), (seen["refused"]["stored"], seen["refused"]["assigned"], seen["refused"]["panel"]))
        self.assertIn("did not complete the sign-in", seen["providerError"]["error"])
        self.assertNotIn("script", seen["providerError"]["error"])
        self.assertEqual((0, "/sign-in"), (seen["providerError"]["posts"], seen["providerError"]["address"]))


ACCOUNT_VIEW = r"""
const VIEW=(over)=>Object.assign({schema_version:'1.0',account:{name:'Alex',role:'admin',state:'active'},
  sign_in:{kind:'password',session_id:'0123456789abcdef',device:'Firefox on Linux',method:'password',remembered:false,expires_at:'2026-10-10T20:00:00+00:00',idle_limit_seconds:7200},
  password:{set:true,set_at:'2026-10-10T12:00:00+00:00'},authenticator:'none',
  sessions:[{session_id:'0123456789abcdef',device:'Firefox on Linux',address:'192.168.1.20',method:'password',remembered:false,signed_in_at:'2026-10-10T12:00:00+00:00',last_seen_at:'2026-10-10T12:30:00+00:00',expires_at:'2026-10-11T00:00:00+00:00',idle_limit_seconds:7200,this_one:true},
            {session_id:'fedcba9876543210',device:'Chrome on Android',address:'192.168.1.31',method:'password+authenticator',remembered:true,signed_in_at:'2026-10-09T12:00:00+00:00',last_seen_at:'2026-10-10T08:00:00+00:00',expires_at:'2026-11-08T00:00:00+00:00',idle_limit_seconds:2592000,this_one:false}],
  rules:{password_min:12,password_max:256}},over||{});
const intents=[];
/* FC-31.6e3b (D-125): the page draws its pills through the REAL helper, cut from shell.js, so the stand-in cannot drift from it */
const realPill=(()=>{const text=fs.readFileSync('__SHELL_JS__','utf8');const found=/const PILL_GLYPH[\s\S]*?\n  return target;\n}/.exec(text);if(!found)throw new Error('the pill helper was not found in shell.js');return new Function('document',found[0]+';return pill;')(doc);})();
const SHELL={pill:realPill,act:{buildEnvelope:(intent,target,params,digest,key)=>({intent_type:intent,target:target,params:params,precondition_digest:digest,idempotency_key:key}),randomKey:()=>'ui-key',
  sendIntent:async(envelope)=>{intents.push(envelope);const f=answers[envelope.intent_type];return f?f(envelope):{status:200,body:{outcome:'SUCCEEDED',result:{}}};}},
  markUpdated(){},refreshNow(){},onTick(){}};
let answers={};
const routes=over=>({'/api/v1/account':()=>response(200,over||VIEW()),'/api/v1/intents/precondition':()=>response(200,{precondition_digest:'f'.repeat(64),facts:{}}),'/api/v1/sign-out':()=>response(200,{signed_out:true})});
"""

ACCOUNT_VIEW = ACCOUNT_VIEW.replace("__SHELL_JS__", str(TEMPLATES / "shell.js"))

ACCOUNT_PILLS = PAGE_NODE + ACCOUNT_VIEW + r"""
(async()=>{
  const out={states:[]};
  session['forgecommand.token']=SESSION_CRED;
  const seenPill=()=>{const n=E('auth-pill');return {hidden:n.hidden,cls:n.className,glyph:n.kids[0]?n.kids[0].textContent:null,word:n.kids[1]?n.kids[1].textContent:null,status:E('auth-status').textContent};};
  for(const value of ['active','none','pending','odd','ACTIVE','',null,7]){
    boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({authenticator:value})),SHELL);await sleep(40);
    out.states.push(Object.assign({value:value},seenPill()));
  }
  // an account without a password, and one with the code panel open, keep the pill
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({password:{set:false,set_at:null}})),SHELL);await sleep(40);out.noPassword=seenPill();
  // an identity-provider account: the second factor is managed there, so no pill says Off
  const provider=VIEW({provider:true,authenticator:'none',password:{set:false,set_at:null},sign_in:{kind:'oidc',session_id:'0123456789abcdef',device:'Firefox on Linux',method:'oidc',remembered:false,expires_at:'2026-10-10T20:00:00+00:00',idle_limit_seconds:7200}});
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(provider),SHELL);await sleep(40);out.provider=seenPill();
  // then an account that reads on after a provider one is shown again (the pill returns, never stale)
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({authenticator:'active'})),SHELL);await sleep(40);out.after=seenPill();
  // no account at all: no pill
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({account:null,sign_in:{kind:'token'},password:null,authenticator:null,sessions:[]})),SHELL);await sleep(40);out.noAccount=seenPill();
  // sessions: only an entry whose this_one is exactly true carries the pill
  const mk=(id,device,flag)=>({session_id:id,device:device,address:'192.168.1.20',method:'password',remembered:false,signed_in_at:'2026-10-10T12:00:00+00:00',last_seen_at:'2026-10-10T12:30:00+00:00',expires_at:'2026-10-11T00:00:00+00:00',idle_limit_seconds:7200,this_one:flag});
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({sessions:[mk('a1','Here',true),mk('b2','There',false),mk('c3','Truthy',1),mk('d4','Text','true'),mk('e5','Unset',undefined)]})),SHELL);await sleep(40);
  out.sessions=E('sessions').kids.map(item=>{const head=all(item,n=>n.className==='pill-head')[0];const marks=all(item,n=>/(^| )pill( |$)/.test(n.className));
    return {h3:all(item,n=>n.tag==='h3')[0].textContent,head:!!head,headParent:head?head.parent===item:null,pills:marks.map(m=>[m.className,m.kids[0].textContent,m.kids[1].textContent]),text:item.textContent};});
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

OIDC_ACCOUNT_SCENARIO = PAGE_NODE + ACCOUNT_VIEW + r"""
(async()=>{
  const out={};
  session['forgecommand.token']=SESSION_CRED;
  const provider=VIEW({provider:true,password:{set:false,set_at:null},sign_in:{kind:'oidc',session_id:'0123456789abcdef',device:'Firefox on Linux',method:'oidc',remembered:false,expires_at:'2026-10-10T20:00:00+00:00',idle_limit_seconds:7200},
    sessions:[{session_id:'0123456789abcdef',device:'Firefox on Linux',address:'192.168.1.20',method:'oidc',remembered:false,signed_in_at:'2026-10-10T12:00:00+00:00',last_seen_at:'2026-10-10T12:30:00+00:00',expires_at:'2026-10-11T00:00:00+00:00',idle_limit_seconds:7200,this_one:true}]});
  const w=makeWindow({pathname:'/account'});boot(process.argv[1],w,routes(provider),SHELL);await sleep(60);
  out.view={who:E('who').textContent,signOut:E('sign-out').hidden,pw:E('pw-status').textContent,pwForm:E('pw-form').hidden,authStart:E('auth-start-form').hidden,authOff:E('auth-off-form').hidden,
    auth:E('auth-status').textContent,sessions:E('sessions').textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class OidcAccountPageTests(unittest.TestCase):
    def test_a_provider_account_is_told_it_has_no_password_and_can_sign_out(self) -> None:
        seen = node(self, OIDC_ACCOUNT_SCENARIO, "account.js")["view"]
        self.assertIn("Signed in through the identity provider on Firefox on Linux.", seen["who"])
        self.assertIn("Your role comes from your groups at the provider every time you sign in.", seen["who"])
        self.assertFalse(seen["signOut"])
        self.assertIn("signs in through the identity provider, so it has no password here", seen["pw"])
        self.assertEqual((True, True, True), (seen["pwForm"], seen["authStart"], seen["authOff"]))     # no password form, no authenticator form: both belong to the provider
        self.assertIn("managed at the identity provider", seen["auth"])
        self.assertIn("Identity provider · not remembered", seen["sessions"])


ACCOUNT_SCENARIOS = PAGE_NODE + ACCOUNT_VIEW + r"""
(async()=>{
  const out={};
  session['forgecommand.token']=SESSION_CRED;
  // 1. the page says who is signed in, offers the sessions, and the forms that apply
  let w=makeWindow({pathname:'/account'});boot(process.argv[1],w,routes(),SHELL);await sleep(60);
  out.view={who:E('who').textContent,signOut:E('sign-out').hidden,pw:E('pw-status').textContent,pwForm:E('pw-form').hidden,authStart:E('auth-start-form').hidden,authOff:E('auth-off-form').hidden,
    sessions:E('sessions').textContent,labels:buttons(E('sessions')).map(b=>b.textContent),others:E('sessions-others').hidden,state:E('state').textContent,sections:E('account-sections').hidden};
  out.headers=calls.filter(c=>c.url==='/api/v1/account').map(c=>c.headers.Authorization);
  // 2. changing the password: a typing slip stops on the page; a real change reads the state, sends the intent, and clears every field
  E('pw-current').value='purple harbor lantern 47';E('pw-new').value='tidal river copper window';E('pw-again').value='tidal river copper windoo';submit('pw-form');await sleep(40);
  out.slip={error:E('pw-error').textContent,intents:intents.length};
  answers['account.password.change']=()=>({status:200,body:{outcome:'SUCCEEDED',result:{other_sessions_ended:1}}});
  E('pw-again').value='tidal river copper window';submit('pw-form');await sleep(60);
  out.changed={intent:intents[0],fields:[E('pw-current').value,E('pw-new').value,E('pw-again').value],said:E('account-message').textContent,
    read:calls.filter(c=>c.url.startsWith('/api/v1/intents/precondition')).map(c=>c.url)};
  // 3. a refusal is shown in the controller's words
  answers['account.password.change']=()=>({status:422,body:{outcome:'FAILED',error:{message:'The current password was not accepted. Check it and try again.'}}});
  E('pw-current').value='nope';E('pw-new').value='tidal river copper window';E('pw-again').value='tidal river copper window';submit('pw-form');await sleep(60);
  out.refused=E('pw-error').textContent;
  // 4. the authenticator: shown once with its key and picture; cancelling removes them; confirming sends the code
  intents.length=0;
  answers['account.authenticator.begin']=()=>({status:200,body:{outcome:'SUCCEEDED',result:{},once:{authenticator_key:'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567',authenticator_uri:'otpauth://x',qr_svg:'<svg xmlns="http://www.w3.org/2000/svg"></svg>',qr_note:null}}});
  E('auth-start-password').value='purple harbor lantern 47';submit('auth-start-form');await sleep(60);
  out.begun={sent:intents[0],pending:E('auth-pending').hidden,key:E('auth-key').textContent,qr:E('auth-qr').src.slice(0,26),qrHidden:E('auth-qr').hidden,startHidden:E('auth-start-form').hidden,field:E('auth-start-password').value};
  E('auth-cancel').click();
  out.cancelled={pending:E('auth-pending').hidden,key:E('auth-key').textContent,qrHidden:E('auth-qr').hidden};
  E('auth-start-password').value='purple harbor lantern 47';submit('auth-start-form');await sleep(60);
  answers['account.authenticator.confirm']=()=>({status:200,body:{outcome:'SUCCEEDED',result:{authenticator:'active'}}});
  E('auth-code').value='123456';submit('auth-confirm-form');await sleep(60);
  out.confirmed={intent:intents.filter(i=>i.intent_type==='account.authenticator.confirm')[0],pending:E('auth-pending').hidden,key:E('auth-key').textContent,said:E('account-message').textContent};
  // 5. ending another sign-in, and all the others
  intents.length=0;
  buttons(E('sessions')).find(b=>b.textContent==='End this sign-in').click();await sleep(60);
  out.endOne=intents[0];
  E('sessions-others').click();await sleep(60);
  out.endOthersAsked={sheetShown:E('end-sheet').hidden===false,intents:intents.length,count:E('end-count').textContent};      // FC-37.1 (U7): the button only opens the confirmation; nothing is sent yet
  E('end-confirm').click();await sleep(60);
  out.endOthers=intents[1];
  // 6. ending the one in use signs out: the credential is forgotten and the person is sent to the sign-in page
  assigned.length=0;
  buttons(E('sessions')).find(b=>b.textContent==='Sign out of this one').click();await sleep(60);
  out.endThis={intent:intents[2],stored:session['forgecommand.token']||null,assigned:assigned.slice()};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

ACCOUNT_OTHER = PAGE_NODE + ACCOUNT_VIEW + r"""
(async()=>{
  const out={};
  // a device token with no account
  session['forgecommand.token']='fct'+'1.0123456789abcdef.'+'cd'.repeat(32);
  let w=makeWindow({pathname:'/account'});
  boot(process.argv[1],w,routes(VIEW({account:null,sign_in:{kind:'token'},password:null,authenticator:null,sessions:[]})),SHELL);await sleep(60);
  out.noAccount={who:E('who').textContent,pw:E('password-section').hidden,auth:E('auth-section').hidden,state:E('state').textContent};
  // signed in with a device token and an account: no sign-out, the token note
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({sign_in:{kind:'token'},sessions:[]})),SHELL);await sleep(60);
  out.token={who:E('who').textContent,signOut:E('sign-out').hidden};
  // an account without a password cannot start an authenticator and says why
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({password:{set:false,set_at:null}})),SHELL);await sleep(60);
  out.noPassword={pw:E('pw-status').textContent,pwForm:E('pw-form').hidden,authStart:E('auth-start-form').hidden,auth:E('auth-status').textContent};
  // the authenticator is on: it can be turned off with the password
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(VIEW({authenticator:'active'})),SHELL);await sleep(60);
  out.active={authStart:E('auth-start-form').hidden,authOff:E('auth-off-form').hidden,auth:E('auth-status').textContent};
  // the controller no longer accepts the sign-in
  boot(process.argv[1],makeWindow({pathname:'/account'}),{'/api/v1/account':()=>response(401,{error:'session_ended',message:'This sign-in has ended. Sign in again.'})},SHELL);await sleep(60);
  out.ended={token:E('token-panel').hidden,sections:E('account-sections').hidden,state:E('state').textContent};
  // FC-31.6e2a: a later full read empties the line again
  boot(process.argv[1],makeWindow({pathname:'/account'}),routes(),SHELL);await sleep(60);
  out.later=E('state').textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

SHELL_REDIRECT = SHELL_DOM + r"""
(async()=>{
  const out={};
  const session={},local={};const replaced=[];
  function boot2(pathname,token,where,hash){
    for(const k of Object.keys(session))delete session[k];for(const k of Object.keys(local))delete local[k];replaced.length=0;
    if(token)(where==='local'?local:session)['forgecommand.token']=token;
    const w=win(pathname);
    w.sessionStorage={getItem:k=>session[k]??null,setItem:(k,v)=>{session[k]=v;},removeItem:k=>{delete session[k];}};
    w.localStorage={getItem:k=>local[k]??null,setItem:(k,v)=>{local[k]=v;},removeItem:k=>{delete local[k];}};
    w.location={pathname:pathname,search:'?x=1',hash:hash||'',replace:u=>replaced.push(u)};
    const fetchImpl=async(url,options)=>{
      out.sent=out.sent||{};out.sent[url]=(options&&options.headers&&options.headers.Authorization)||null;
      return response(401,{error:'unauthenticated',message:'x'});};
    new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,fakeSetTimeout,fakeClearTimeout);
  }
  boot2('/work',null);await sleep(40);out.none=replaced.slice();
  boot2('/status','fcs1.0123456789abcdef.'+'ab'.repeat(32),'session');await sleep(40);out.endedSession={replaced:replaced.slice(),session:Object.keys(session)};
  boot2('/admin','fcs1.0123456789abcdef.'+'ab'.repeat(32),'local');await sleep(40);out.endedRemembered={replaced:replaced.slice(),local:Object.keys(local),header:out.sent['/api/v1/session']};
  boot2('/work','fct'+'1.0123456789abcdef.'+'cd'.repeat(32),'session');await sleep(40);out.deviceToken={replaced:replaced.slice(),session:Object.keys(session)};
  boot2('/sign-in',null);await sleep(40);out.onSignIn=replaced.slice();
  out.taskLink={};      /* R24-TASK-POLISH: the Agent Map's #task= rides along as a fragment of the sign-in address; no other page and no other fragment does */
  for(const [key,path,hash] of [['kept','/agent-map','#task=T-a'],['encoded','/agent-map','#task=T%3Aa.1'],['scripted','/agent-map','#task=%3Cscript%3E'],['slashes','/agent-map','#task=a//evil.example'],['badEncoding','/agent-map','#task=%E0%A4%A'],['otherPage','/work','#task=T-a'],['otherFragment','/agent-map','#map-note']]){
    boot2(path,'fcs1.0123456789abcdef.'+'ab'.repeat(32),'session',hash);await sleep(40);out.taskLink[key]=replaced.slice();
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class AccountPageScenarioTests(unittest.TestCase):
    def test_the_authenticator_state_is_a_pill_by_exact_match_and_a_provider_account_has_none(self) -> None:      # FC-31.6e3b (D-125)
        seen = node(self, ACCOUNT_PILLS, "account.js")
        ok, neutral = ("pill ok", "\u2713"), ("pill", "")
        expected = [ok + ("On",), neutral + ("Off",), neutral + ("Setup not finished",)] + [neutral + ("State not recognized",)] * 5
        self.assertEqual(expected, [(row["cls"], row["glyph"], row["word"]) for row in seen["states"]])
        for row in seen["states"]:
            self.assertFalse(row["hidden"], row["value"])
            self.assertNotIn("An authenticator is on", row["status"])
            self.assertFalse(row["status"].startswith("Off"), row["status"])
        by = {row["value"]: row["status"] for row in seen["states"]}
        self.assertEqual("Signing in with your password also needs the 6-digit code from your app. If you lose the app, an administrator can clear it.", by["active"])
        self.assertEqual("You can add an authenticator app: signing in then needs your password and a 6-digit code.", by["none"])
        self.assertEqual("An authenticator adds a code to your password, so it needs a password first. Choose one on the sign-in page with a one-time setup code from an administrator, then come back here.", seen["noPassword"]["status"])
        self.assertEqual("Off", seen["noPassword"]["word"])
        self.assertTrue(seen["provider"]["hidden"])
        self.assertEqual("Second-factor sign-in is managed at the identity provider for this account.", seen["provider"]["status"])
        self.assertEqual((False, "On"), (seen["after"]["hidden"], seen["after"]["word"]))
        self.assertTrue(seen["noAccount"]["hidden"])
        html = (TEMPLATES / "account.html").read_text()
        self.assertRegex(html, r'<span id="auth-pill" class="pill" hidden></span>')
        self.assertRegex(html, r'<h2 id="auth-heading">Authenticator app code</h2></div><span id="auth-pill"')

    def test_only_this_sign_in_has_a_pill_and_no_other_row_gets_one(self) -> None:      # FC-31.6e3b (D-125)
        seen = node(self, ACCOUNT_PILLS, "account.js")
        rows = seen["sessions"]
        self.assertEqual(["Here", "There", "Truthy", "Text", "Unset"], [row["h3"] for row in rows])
        self.assertEqual([True, False, False, False, False], [row["head"] for row in rows])
        self.assertTrue(rows[0]["headParent"])
        self.assertEqual([[["pill ok", "\u2713", "This sign-in"]], [], [], [], []], [row["pills"] for row in rows])
        for row in rows:
            self.assertNotIn("this one", row["text"].replace("Sign out of this one", ""))
        self.assertIn("Sign out of this one", rows[0]["text"])

    def test_the_account_page_shows_the_signed_in_person_and_acts_only_through_intents(self) -> None:
        seen = node(self, ACCOUNT_SCENARIOS, "account.js")
        view = seen["view"]
        self.assertIn("Alex · Admin", view["who"])
        self.assertIn("Signed in with a password on Firefox on Linux", view["who"])
        self.assertIn("Not remembered", view["who"])
        self.assertEqual((False, False), (view["pwForm"], view["authStart"]))                        # both forms are offered: the password is set and no authenticator is on
        self.assertEqual((False, True), (view["signOut"], view["authOff"]))
        self.assertEqual("", view["state"])      # FC-31.6e2a (D-122): a read with an account leaves the status line empty
        self.assertIn("Firefox on Linux", view["sessions"])
        self.assertNotIn("this one", view["sessions"].replace("Sign out of this one", ""))       # FC-31.6e3b: the words became a pill
        self.assertIn("Chrome on Android", view["sessions"])
        self.assertIn("Password and authenticator · remembered · from 192.168.1.31", view["sessions"])
        self.assertEqual(["Sign out of this one", "End this sign-in"], view["labels"])
        self.assertFalse(view["others"])
        self.assertEqual(["Bearer fcs1.0123456789abcdef." + "ab" * 32] * len(seen["headers"]), seen["headers"])
        self.assertEqual(0, seen["slip"]["intents"])
        self.assertIn("two new passwords are different", seen["slip"]["error"])
        self.assertEqual({"intent_type": "account.password.change", "target": "password", "params": {"current_password": "purple harbor lantern 47", "new_password": "tidal river copper window"},
                          "precondition_digest": "f" * 64, "idempotency_key": "ui-key"}, seen["changed"]["intent"])
        self.assertEqual(["", "", ""], seen["changed"]["fields"])
        self.assertIn("1 other sign-in was ended", seen["changed"]["said"])
        self.assertEqual(["/api/v1/intents/precondition?type=account.password.change&target=password"], seen["changed"]["read"])
        self.assertIn("current password was not accepted", seen["refused"])
        self.assertEqual({"intent_type": "account.authenticator.begin", "target": "authenticator", "params": {"password": "purple harbor lantern 47"}, "precondition_digest": "f" * 64,
                          "idempotency_key": "ui-key"}, seen["begun"]["sent"])
        self.assertEqual((False, True, False), (seen["begun"]["pending"], seen["begun"]["startHidden"], seen["begun"]["qrHidden"]))   # the panel with the key and the picture is shown
        self.assertEqual("ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567", seen["begun"]["key"])
        self.assertEqual("data:image/svg+xml;charset", seen["begun"]["qr"])
        self.assertEqual(("", True, True), (seen["begun"]["field"], seen["cancelled"]["pending"], seen["cancelled"]["qrHidden"]))
        self.assertEqual("", seen["cancelled"]["key"])                                     # the key is shown once and removed with the panel
        self.assertEqual({"code": "123456"}, seen["confirmed"]["intent"]["params"])
        self.assertEqual(("", True), (seen["confirmed"]["key"], seen["confirmed"]["pending"]))
        self.assertEqual(("account.session.end", "fedcba9876543210", {}), (seen["endOne"]["intent_type"], seen["endOne"]["target"], seen["endOne"]["params"]))
        self.assertEqual((True, 1), (seen["endOthersAsked"]["sheetShown"], seen["endOthersAsked"]["intents"]))      # FC-37.1 (U7): the confirmation is open and only the single sign-in ended before it was sent
        self.assertIn("This will end 1 other sign-in", seen["endOthersAsked"]["count"])
        self.assertEqual(("account.sessions.end_others", "others"), (seen["endOthers"]["intent_type"], seen["endOthers"]["target"]))
        self.assertEqual(("account.session.end", "0123456789abcdef", None, ["/sign-in"]), (seen["endThis"]["intent"]["intent_type"], seen["endThis"]["intent"]["target"],
                                                                                     seen["endThis"]["stored"], seen["endThis"]["assigned"]))

    def test_other_ways_of_arriving(self) -> None:
        seen = node(self, ACCOUNT_OTHER, "account.js")
        self.assertIn("does not belong to a person's account", seen["noAccount"]["who"])
        self.assertEqual((True, True), (seen["noAccount"]["pw"], seen["noAccount"]["auth"]))
        self.assertIn("access token", seen["token"]["who"])
        self.assertTrue(seen["token"]["signOut"])
        self.assertIn("no password yet", seen["noPassword"]["pw"])
        self.assertIn("Use it on the sign-in page to choose a password", seen["noPassword"]["pw"])
        self.assertTrue(seen["noPassword"]["pwForm"])
        self.assertTrue(seen["noPassword"]["authStart"])
        self.assertIn("needs a password first", seen["noPassword"]["auth"])
        self.assertEqual((True, False), (seen["active"]["authStart"], seen["active"]["authOff"]))
        self.assertTrue(seen["active"]["auth"].startswith("Signing in with your password also needs"), seen["active"]["auth"])      # FC-31.6e3b: the pill says On
        self.assertEqual((False, True), (seen["ended"]["token"], seen["ended"]["sections"]))
        self.assertEqual("This device has no account.", seen["noAccount"]["state"])      # FC-31.6e2a (D-122): the one sentence about the account that stays
        self.assertNotEqual("", seen["ended"]["state"])                                     # a failure keeps its words
        self.assertEqual("", seen["later"])                                                 # and a later full read empties the line


class ShellRedirectTests(unittest.TestCase):
    def test_a_visit_without_a_credential_or_with_an_ended_sign_in_leads_to_the_sign_in_page(self) -> None:
        seen = node(self, SHELL_REDIRECT, "shell.js")
        self.assertEqual(["/sign-in?next=%2Fwork"], seen["none"])
        self.assertEqual((["/sign-in?next=%2Fstatus"], []), (seen["endedSession"]["replaced"], seen["endedSession"]["session"]))       # an ended password sign-in is forgotten
        self.assertEqual((["/sign-in?next=%2Fadmin"], []), (seen["endedRemembered"]["replaced"], seen["endedRemembered"]["local"]))
        self.assertEqual("Bearer fcs1.0123456789abcdef." + "ab" * 32, seen["endedRemembered"]["header"])                              # (a remembered credential is sent like any other)
        self.assertEqual(([], ["forgecommand.token"]), (seen["deviceToken"]["replaced"], seen["deviceToken"]["session"]))               # a device token keeps the token form on the page
        self.assertEqual([], seen["onSignIn"])
        self.assertEqual({"kept": ["/sign-in?next=%2Fagent-map#task=T-a"], "encoded": ["/sign-in?next=%2Fagent-map#task=T%3Aa.1"], "scripted": ["/sign-in?next=%2Fagent-map"], "slashes": ["/sign-in?next=%2Fagent-map"],
                          "badEncoding": ["/sign-in?next=%2Fagent-map"], "otherPage": ["/sign-in?next=%2Fwork"], "otherFragment": ["/sign-in?next=%2Fagent-map"]}, seen["taskLink"])


if __name__ == "__main__":
    unittest.main()
