"""FC-25.2 (D-086): the Skills page for operators.

The page decides nothing (the controller refuses what is not allowed; see test_registry_operator_rights and test_step_up).  These tests check that it is a static shell under the strict policy, that
only operators and administrators get its data, that approving a script runs preview, then the step-up dialog, then the intent with the proof, that a wrong password (a 401) leaves the page signed in,
that no password, code or proof is put in an address, in browser storage or in a message, that enabling a skill can make it installation-wide, and that the key picker shows names and hosts only.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from forgecommand.service import CONTENT_SECURITY_POLICY
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StructureTests(unittest.TestCase):
    def test_the_page_is_a_static_shell_with_the_same_header_as_the_others(self) -> None:
        html, collector = parse("skills.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("safety-bar", "bar-state", "tab-work", "tab-skills", "menu-button", "nav-user-name", "offers", "skills", "approvals", "connections", "connections-list", "approve-form", "connection-form", "conn-key",
                       "confirm-sheet", "stepup-form", "stepup-password", "stepup-code", "confirm-go", "confirm-cancel", "denied-panel", "token-panel"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/skills.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertRegex(html, r'<section id="connections" class="panel" aria-labelledby="connections-heading">')      # a link to /skills#connections lands on the section (issue row 82)
        self.assertEqual(1, html.count('id="connections"'))
        self.assertEqual(1, html.count("<main"))
        self.assertIn('lang="en"', html)
        self.assertRegex(html, r'<a id="tab-skills" href="/skills" aria-current="page" hidden>.*?<span class="label">Skills and Tools</span></a>')   # (FC-31.0: the sidebar link carries an icon; shell.js shows the link of the page you are on)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
        self.assertNotIn("<style", html.lower())
        self.assertNotIn("javascript:", html.lower())
        for tag, attrs in collector.tags:
            self.assertNotIn("style", attrs, tag)
            self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)

    def test_every_control_is_labelled_and_the_secrets_are_password_fields(self) -> None:
        html, collector = parse("skills.html")
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for tag, attrs in collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") not in {"hidden", "checkbox"}:
                self.assertIn(attrs.get("id"), labels, attrs)
            if tag == "button":
                self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        self.assertRegex(html, r'<input id="stepup-password"[^>]*type="password"[^>]*autocomplete="current-password"')
        self.assertRegex(html, r'<input id="stepup-code"[^>]*autocomplete="one-time-code"')

    def test_the_script_builds_nothing_from_markup_and_keeps_no_secret(self) -> None:
        source = (TEMPLATES / "skills.js").read_text()
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "console.", ".setItem(", "location.assign", "location.href", "location.search", "location.hash"):
            self.assertNotIn(forbidden, source, forbidden)
        for line in source.splitlines():
            if re.search(r"\b(get|fetch|preview)\(", line):
                self.assertNotRegex(line, r"password|stepup-code|\.step_up|proof", line)          # (a password, a code or a proof is never part of an address)
        self.assertEqual(1, source.count("'/api/v1/step-up'"))

    def test_the_page_is_listed_to_package_and_the_admin_and_dashboard_link_to_it(self) -> None:
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        self.assertIn("templates/skills.html", (root / "pyproject.toml").read_text())
        self.assertIn("templates/skills.js", (root / "pyproject.toml").read_text())
        self.assertIn("templates/sidebar.js", (root / "pyproject.toml").read_text())
        for page in ("dashboard.html", "status.html", "review.html", "agent-map.html", "admin.html", "account.html"):      # (FC-31.0: the same sidebar on every page, so Skills is offered on all of them)
            self.assertRegex(page_text(page), r'<a id="tab-skills" href="/skills" hidden>.*?<span class="label">Skills and Tools</span></a>', page)
        admin = (TEMPLATES / "admin.js").read_text()
        self.assertIn("link.href='/skills'", admin)
        self.assertNotIn("It is made and revoked at the workstation command line", admin)


class ServedAndAllowedTests(AdminWorld):
    def test_the_shell_is_served_with_the_strict_policy_and_the_data_goes_only_to_operators_and_administrators(self) -> None:
        for path, kind in (("/skills", "text/html"), ("/assets/skills.js", "application/javascript")):
            status, headers, body = self.get(path, "")
            self.assertEqual(200, status, path)
            self.assertTrue(headers["content-type"].startswith(kind), headers)
            self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
            self.assertEqual("nosniff", headers["x-content-type-options"])
        robot = self.token_principal("robot-page", "automation", "read", "work:submit")[0]
        for route in ("/api/v1/skills/registry", "/api/v1/skills/offers", "/api/v1/keys/names"):
            for device in ("team-phone", "alex-phone"):
                status, _headers, body = self.get(route, self.people[device])
                self.assertEqual(200, status, (route, device, body))
            for token, label in ((self.people["stray-phone"], "no account"), (robot, "automation")):
                self.assertEqual(403, self.get(route, token)[0], (route, label))
            self.assertEqual(401, self.get(route, "")[0], route)

    def test_the_registry_read_shows_names_hosts_and_approvals_but_no_address_key_or_package(self) -> None:
        body = self.get("/api/v1/skills/registry", self.people["team-phone"])[2]
        self.assertTrue(body["readable"])
        self.assertIsInstance(body["version"], int)
        recorded = json.dumps(body)
        for forbidden in ("https://", "auth_key", "ciphertext"):
            self.assertNotIn(forbidden, recorded)

    def test_the_session_says_who_is_offered_the_tab(self) -> None:
        for device, expected in (("team-phone", True), ("alex-phone", True), ("stray-phone", False), ("alex-reader", True)):
            session = self.get("/api/v1/session", self.people[device])[2]
            self.assertEqual(expected, session["skills_page"]["available"], device)


SCENARIO = FAKE_DOM + r"""
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};      /* (the shared shell script, loaded first, uses it) */
store['forgecommand.token']='fcs1.0123456789abcdef.'+'ab'.repeat(32);
const writes=[],removed=[],replaced=[],logged=[],urls=[];
const storage={getItem:k=>store[k]??null,setItem:(k,v)=>{writes.push([k,v]);store[k]=v;},removeItem:k=>{removed.push(k);delete store[k];}};
const theWindow={sessionStorage:storage,localStorage:storage,crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=i+1;return a;}},location:{pathname:'/skills',replace:u=>{replaced.push(u);}}};
const theConsole={log:(...a)=>logged.push(a.join(' ')),warn:(...a)=>logged.push(a.join(' ')),error:(...a)=>logged.push(a.join(' '))};
const PASSWORD='purple harbor lantern 47',CODE='123456',PROOF='proofproofproofproof99';
function reply(status,body,retry){return {status,ok:status>=200&&status<300,headers:{get:name=>name==='Retry-After'?retry||null:null},json:async()=>body};}
function launch(options){
  const o=Object.assign({admin:false,registry:200,account:{password:{set:true},authenticator:'none'},stepUp:200,intents:200,offers:null,skills:null,connections:null,approvals:null},options);
  const registry={schema_version:'1.0',version:7,readable:true,skills:o.skills||[{id:'script-skill',name:'Script skill',status:'enabled',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'abc123abc123',check:null,assignments:[]}],
    connections:o.connections||[{id:'dep-tools',name:'Dep tools',status:'registered',scope:'deployment',scope_words:'the whole installation',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:false,assignments:[]}],
    command_approvals:o.approvals||[{id:'0123456789abcdef',skill:'script-skill',asset:'scripts/summarize.py',status:'active',arguments:['{path}'],approved_by:'ac-1'}]};
  const offers={offers:o.offers||[{id:'drafted',name:'Drafted',scope:'project:acme/app',status:'registered',installation_wide:false,package:'def456def456',validation:{state:'passed',checks:[]},evidence:{state:'passing',runs:[{fixture:'f1',adapter_kind:'k',result:'PASS',when:'t',current:true,evidence_verifies:true}]},can_enable:true,words:'A current fixture run passed.'},
    {id:'waiting',name:'Waiting',scope:'project:acme/app',status:'registered',installation_wide:false,package:'0',validation:{state:'passed',checks:[]},evidence:{state:'none',runs:[]},can_enable:false,words:'No fixture has been run.'}],words:null};
  const keys={keys:[{name:'tools-key',hosts:['tools.example.test','alt.example.test'],state:'ok'}]};
  const routes={'/api/v1/skills/registry':()=>reply(o.registry,o.registry===200?registry:{error:'forbidden',message:'no'}),'/api/v1/skills/offers':()=>reply(200,offers),'/api/v1/repositories':()=>reply(200,{data:[{repository_id:'acme/app'},{repository_id:'acme/site'}]}),'/api/v1/health-summary':()=>reply(200,{data:{level:'ok',state:'HEALTHY',headline:'Everything is healthy.',switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[]},meta:{}}),'/api/v1/session':()=>reply(200,{principal_id:'ac-1',scopes:['read'],actions:[],admin_page:{available:o.admin}}),'/api/v1/keys/names':()=>reply(200,keys),'/api/v1/account':()=>reply(200,o.account),
    '/api/v1/admin/preview':url=>reply(200,{precondition_digest:'d'.repeat(64),preview:{title:'t',changes:['A line'],warnings:[],blocked:null,step_up:url.includes('approve_command')?{required:true}:undefined}})};
  const fetchImpl=async(url,options)=>{
    urls.push(url);
    if(options&&options.method==='POST'){
      const body=JSON.parse(options.body);posts.push({url,body,headers:options.headers});
      if(url==='/api/v1/step-up'){return o.stepUp===200?reply(200,{step_up:{proof:PROOF,method:'password'}}):o.stepUp===429?reply(429,{error:'rate_limited',message:'Too many sign-in attempts failed, so no attempt is checked for the next 5 seconds.'},'5'):reply(401,{error:'unauthenticated',message:'x'});}
      return reply(o.intents,{outcome:o.intents===200?'SUCCEEDED':'FAILED',result:{}});}
    const key=Object.keys(routes).find(k=>url.startsWith(k));
    return key?routes[key](url):reply(404,{});};
  const source=fs.readFileSync(process.argv[1],'utf8');
  /* FC-37.1: the page signs and sends through the shared shell script (shell.js), which every real page loads first, so the harness loads it first too */
  new Function('document','window','fetch','setTimeout','clearTimeout','console',fs.readFileSync(process.argv[2],'utf8'))(doc,theWindow,fetchImpl,setTimeout,clearTimeout,theConsole);
  new Function('document','window','fetch','setTimeout','clearTimeout','console',source)(doc,theWindow,fetchImpl,setTimeout,clearTimeout,theConsole);
}
function fill(id,value){doc.getElementById(id).value=value;}
async function fillApprove(){
  fill('approve-skill','script-skill');fill('approve-asset','scripts/summarize.py');fill('approve-arguments','{path}\n--quick {path}');
  ids['approve-form'].listeners.submit[0]({preventDefault(){}});await sleep(60);
}
const report=(extra)=>JSON.stringify(Object.assign({writes,removed,replaced,logged,urls},extra));
"""

APPROVE_OK = SCENARIO + r"""
(async()=>{
  launch({});await sleep(80);
  const sheetBefore=doc.getElementById('confirm-sheet').hidden;
  await fillApprove();
  const out={approveWords:doc.getElementById('approve-factor-words').textContent,sheetOpen:!doc.getElementById('confirm-sheet').hidden,stepUpShown:!doc.getElementById('stepup-form').hidden,passwordShown:!doc.getElementById('stepup-password').hidden,
    codeShown:!doc.getElementById('stepup-code').hidden,changes:all(ids['confirm-changes'],n=>n.tag==='li').map(n=>n.textContent)};
  fill('stepup-password',PASSWORD);ids['confirm-go'].click();await sleep(80);
  const intent=posts.find(p=>p.url==='/api/v1/intents'),step=posts.find(p=>p.url==='/api/v1/step-up');
  out.order=posts.map(p=>p.url);out.stepBody=step&&step.body;out.intentParams=intent&&intent.body.params;out.intentDigest=intent&&intent.body.precondition_digest;out.intentType=intent&&intent.body.intent_type;
  out.passwordAfter=doc.getElementById('stepup-password').value;out.sheetClosed=doc.getElementById('confirm-sheet').hidden;out.message=doc.getElementById('skills-message').textContent;
  out.previewUrls=urls.filter(u=>u.startsWith('/api/v1/admin/preview'));
  console.log(report(out));process.exit(0);
})();
"""

WRONG = SCENARIO + r"""
(async()=>{
  launch({stepUp:401});await sleep(80);
  await fillApprove();
  fill('stepup-password','wrong horse battery staple');ids['confirm-go'].click();await sleep(80);
  const out={order:posts.map(p=>p.url),error:doc.getElementById('confirm-error').textContent,errorShown:!doc.getElementById('confirm-error').hidden,sheetOpen:!doc.getElementById('confirm-sheet').hidden,
    passwordAfter:doc.getElementById('stepup-password').value,deniedShown:!doc.getElementById('denied-panel').hidden,tokenShown:!doc.getElementById('token-panel').hidden,tokenStill:!!store['forgecommand.token'],state:doc.getElementById('state').textContent};
  fill('stepup-password',PASSWORD);ids['confirm-go'].click();await sleep(80);          // a second try with the right one goes through on the same open sheet
  out.afterRetry=posts.map(p=>p.url);
  console.log(report(out));process.exit(0);
})();
"""

WAIT = SCENARIO + r"""
(async()=>{
  launch({stepUp:429});await sleep(80);
  await fillApprove();
  fill('stepup-password',PASSWORD);ids['confirm-go'].click();await sleep(80);
  console.log(report({order:posts.map(p=>p.url),error:doc.getElementById('confirm-error').textContent}));process.exit(0);
})();
"""

WRAP_PASSWORD = r"""
function wrapPassword(){const wrap=new Node_('span');wrap.className='pw';const field=doc.getElementById('stepup-password');wrap.append(field);field.parentNode=wrap;return wrap;}      /* (the page puts the field and its show/hide button in one span.pw) */
"""

CODE_ONLY = SCENARIO + WRAP_PASSWORD + r"""
(async()=>{
  const wrap=wrapPassword();
  launch({account:{password:{set:false},authenticator:'active'}});await sleep(80);
  await fillApprove();
  const out={passwordShown:!doc.getElementById('stepup-password').hidden,codeShown:!doc.getElementById('stepup-code').hidden,wrapperShown:!wrap.hidden,approveWords:doc.getElementById('approve-factor-words').textContent};
  fill('stepup-code',CODE);ids['confirm-go'].click();await sleep(80);
  out.stepBody=(posts.find(p=>p.url==='/api/v1/step-up')||{}).body;
  console.log(report(out));process.exit(0);
})();
"""

BOTH = SCENARIO + WRAP_PASSWORD + r"""
(async()=>{
  const wrap=wrapPassword();
  launch({account:{password:{set:true},authenticator:'active'}});await sleep(80);
  await fillApprove();
  fill('stepup-password',PASSWORD);fill('stepup-code',CODE);ids['confirm-go'].click();await sleep(80);
  console.log(report({approveWords:doc.getElementById('approve-factor-words').textContent,wrapperShown:!wrap.hidden,stepBody:(posts.find(p=>p.url==='/api/v1/step-up')||{}).body}));process.exit(0);
})();
"""

NO_FACTOR = SCENARIO + r"""
(async()=>{
  launch({account:{password:{set:false},authenticator:'none'}});await sleep(80);
  await fillApprove();
  console.log(report({error:doc.getElementById('confirm-error').textContent,disabled:doc.getElementById('confirm-go').disabled}));process.exit(0);
})();
"""

ENABLE = SCENARIO + r"""
(async()=>{
  launch({});await sleep(80);
  const enable=labelled(ids.offers,'Enable');
  const buttonsState=buttons(ids.offers).filter(b=>b.textContent==='Enable').map(b=>b.disabled);
  enable.click();await sleep(60);
  const out={buttonsState,wideShown:!doc.getElementById('confirm-wide-wrap').hidden,stepUpShown:!doc.getElementById('stepup-form').hidden};
  doc.getElementById('confirm-wide').checked=true;ids['confirm-go'].click();await sleep(80);
  const intent=posts.find(p=>p.url==='/api/v1/intents');
  out.order=posts.map(p=>p.url);out.type=intent.body.intent_type;out.target=intent.body.target;out.params=intent.body.params;out.digest=intent.body.precondition_digest;
  console.log(report(out));process.exit(0);
})();
"""

ENABLE_PLAIN = SCENARIO + r"""
(async()=>{
  launch({});await sleep(80);
  labelled(ids.offers,'Enable').click();await sleep(60);
  doc.getElementById('confirm-wide').checked=false;ids['confirm-go'].click();await sleep(80);
  console.log(report({params:posts.find(p=>p.url==='/api/v1/intents').body.params}));process.exit(0);
})();
"""

REVOKE = SCENARIO + r"""
(async()=>{
  launch({});await sleep(80);
  labelled(ids.approvals,'Revoke').click();await sleep(60);
  const out={stepUpShown:!doc.getElementById('stepup-form').hidden};
  ids['confirm-go'].click();await sleep(80);
  const intent=posts.find(p=>p.url==='/api/v1/intents');
  out.order=posts.map(p=>p.url);out.type=intent.body.intent_type;out.params=intent.body.params;
  console.log(report(out));process.exit(0);
})();
"""

KEYS = SCENARIO + r"""
(async()=>{
  launch({});await sleep(80);
  const options=all(ids['conn-key'],n=>n.tag==='option').map(n=>({label:n.textContent,value:n.value}));
  fill('conn-id','new-tools');fill('conn-name','New tools');fill('conn-url','https://tools.example.test/mcp');fill('conn-key','tools-key');
  ids['connection-form'].listeners.submit[0]({preventDefault(){}});await sleep(60);
  ids['confirm-go'].click();await sleep(80);
  const intent=posts.find(p=>p.url==='/api/v1/intents');
  console.log(report({options,note:doc.getElementById('conn-key-note').textContent,noteLinks:all(ids['conn-key-note'],n=>n.tag==='a').map(n=>[n.attrs.href,n.textContent]),type:intent.body.intent_type,target:intent.body.target,params:intent.body.params,stepUpShown:!doc.getElementById('stepup-form').hidden}));process.exit(0);
})();
"""

KEYS_ADMIN = KEYS.replace("launch({})", "launch({admin:true})", 1)

DENIED = SCENARIO + r"""
(async()=>{
  launch({registry:403});await sleep(80);
  console.log(report({denied:!doc.getElementById('denied-panel').hidden,sections:doc.getElementById('skills-sections').hidden,state:doc.getElementById('state').textContent,offers:all(doc.getElementById('offers'),n=>n.tag==='h3').length}));process.exit(0);
})();
"""

SIGNED_OUT = SCENARIO + r"""
(async()=>{
  launch({registry:401});await sleep(80);
  console.log(report({token:!doc.getElementById('token-panel').hidden,sections:doc.getElementById('skills-sections').hidden}));process.exit(0);
})();
"""


STARTER = SCENARIO + r"""
(async()=>{
  const starter=(can)=>({kind:'starter',id:'careful-change',name:'Careful change',description:'Makes small, reviewable changes.',version:1,package:'p',status:'off',can_enable:can,
    words:'Written by the ForgeCommand team. Off until an administrator turns it on. Turning it on gives it to the agent tasks you choose (the whole installation or one project); it grants no permission.'});
  const view=(can)=>({texts:all(ids.offers,n=>n.tag==='p').map(n=>n.textContent),heads:all(ids.offers,n=>n.tag==='h3').map(n=>n.textContent),
    buttons:buttons(ids.offers).map(b=>[b.textContent,b.disabled]),selects:all(ids.offers,n=>n.tag==='select').map(n=>[n.id,n.value,all(n,o=>o.tag==='option').map(o=>o.textContent)])});
  launch({admin:true,offers:[starter(true)]});await sleep(80);
  const out={admin:view(true)};
  const byId=id=>all(ids.offers,n=>n.id===id)[0],who=byId('starter-who-careful-change'),project=byId('starter-project-careful-change'),turn=labelled(ids.offers,'Turn on');
  out.projectHiddenAtFirst=project.hidden;
  who.value='project';who.listeners.change[0]();out.afterProjectPick=labelled(ids.offers,'Turn on').disabled;
  project.value='acme/site';project.listeners.change[0]();out.afterRepoPick=turn.disabled;
  turn.click();await sleep(60);
  out.sheetTitle=doc.getElementById('confirm-title').textContent;out.previewUrl=urls.find(u=>u.startsWith('/api/v1/admin/preview'));
  ids['confirm-go'].click();await sleep(80);
  const intent=posts.find(p=>p.url==='/api/v1/intents');
  out.type=intent.body.intent_type;out.target=intent.body.target;out.params=intent.body.params;
  out.repositoriesRead=urls.includes('/api/v1/repositories?limit=50');
  who.value='deployment';who.listeners.change[0]();out.deploymentReady=!turn.disabled;
  console.log(report(out));process.exit(0);
})();
"""

STARTER_OPERATOR = STARTER.replace("launch({admin:true,offers:[starter(true)]})", "launch({offers:[starter(false)]})", 1).replace(
    "  const byId=", "  console.log(report({operator:out.admin}));process.exit(0);\n  const byId=", 1)


def run(case: unittest.TestCase, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / "skills.js"), str(TEMPLATES / "shell.js")], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


PASSWORD, CODE, PROOF = "purple harbor lantern 47", "123456", "proofproofproofproof99"


PILLS = SCENARIO + r"""
(async()=>{
  const skill=(id,status)=>({id:id,name:id,status:status,scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'abc123abc123',check:null,assignments:[]});
  const connection=(id,status)=>({id:id,name:id,status:status,scope:'deployment',scope_words:'the whole installation',kind:'external-http',kind_words:'reached at a web address',host:null,has_key:false,assignments:[]});
  const approval=(id,status)=>({id:id,skill:'s-'+id,asset:'a-'+id,status:status,arguments:['{path}'],approved_by:'ac-1'});
  const offer=(id,state,status)=>({id:id,name:id,scope:'project:acme/app',status:status||'registered',installation_wide:false,package:'p',validation:{state:'passed',checks:[]},evidence:{state:state,runs:[]},can_enable:false,words:'Words '+id});
  const levels=['enabled','validated','registered','disabled','odd','','ENABLED',undefined];
  launch({
    offers:[offer('o-pass','passing'),offer('o-none','none'),offer('o-not','not_passing'),offer('o-odd','mystery'),offer('o-blank',''),offer('o-missing',undefined)],
    skills:levels.map((status,i)=>skill('k'+i,status)),connections:levels.map((status,i)=>connection('c'+i,status)),
    approvals:[approval('a1','active'),approval('a2','stale: the package changed'),approval('a3','stale: the skill is not registered'),approval('a4','revoked'),approval('a5','Active'),approval('a6','')]});
  await sleep(80);
  const rows=id=>all(ids[id],n=>n.className==='item'&&all(n,x=>x.className==='pill-head').length>0).map(item=>{
    const head=all(item,n=>n.className==='pill-head')[0];const mark=all(head,n=>/(^| )pill( |$)/.test(n.className))[0];const quiet=all(item,n=>n.className==='quiet')[0];
    return {title:all(head,n=>n.tag==='h3')[0].textContent,cls:mark.className,glyph:mark.kids[0].textContent,word:mark.kids[1].textContent,quiet:quiet.textContent,parent:mark.parent===head};});
  console.log(report({offers:rows('offers'),skills:rows('skills'),connections:rows('connections-list'),approvals:rows('approvals')}));process.exit(0);
})();
"""

STATE_LINE = SCENARIO + r"""
(async()=>{
  const out={};
  launch({});await sleep(80);out.first=doc.getElementById('state').textContent;
  launch({registry:500});await sleep(80);out.failed=doc.getElementById('state').textContent;
  launch({});await sleep(80);out.later=doc.getElementById('state').textContent;
  console.log(report(out));process.exit(0);
})();
"""


class FlowTests(unittest.TestCase):
    def test_the_status_line_is_empty_after_a_full_read_words_a_failure_and_empties_again(self) -> None:      # FC-31.6e2a (D-122)
        seen = run(self, STATE_LINE)
        self.assertEqual("", seen["first"])
        self.assertEqual("no", seen["failed"])
        self.assertEqual("", seen["later"])

    def secrets_nowhere(self, seen: dict, *secrets: str) -> None:
        """No password, code or proof in an address, in browser storage, in a message of the page or in anything logged."""
        for secret in secrets:
            for place in ("urls", "writes", "logged", "removed", "replaced"):
                self.assertNotIn(secret, json.dumps(seen[place]), (secret, place))
            for key in ("message", "error", "state"):
                self.assertNotIn(secret, json.dumps(seen.get(key, "")), (secret, key))

    def test_state_pills_come_from_exact_values_and_the_state_word_leaves_the_quiet_line(self) -> None:      # FC-31.6e3a (D-124)
        seen = run(self, PILLS)
        tone = lambda row: (row["cls"], row["glyph"], row["word"])                           # noqa: E731
        ok, warn, info, neutral = ("pill ok", "\u2713"), ("pill warn", "\u26a0"), ("pill info", ""), ("pill", "")
        self.assertEqual([ok + ("Fixtures passed",), warn + ("Needs a fixture run",), warn + ("No current fixture pass",), neutral + ("State not recognized",), neutral + ("State not recognized",),
                          neutral + ("State not recognized",)], [tone(row) for row in seen["offers"]])
        for row in seen["offers"]:
            self.assertTrue(row["quiet"].endswith(" · registered, not enabled"), row["quiet"])       # the offer's own status answers another question and stays; the package moved to Technical details (FC-31.6f2)
        expected = [ok + ("Enabled",), info + ("Validated",), neutral + ("Not enabled",), neutral + ("Disabled",)] + [neutral + ("State not recognized",)] * 4
        self.assertEqual(expected, [tone(row) for row in seen["skills"]])
        self.assertEqual(expected, [tone(row) for row in seen["connections"]])
        for row in seen["skills"] + seen["connections"]:
            self.assertTrue(row["parent"])
            for word in ("registered, not enabled", "enabled", "validated", "disabled", "odd"):
                self.assertNotIn(" " + word, row["quiet"].replace("the whole installation", ""))                      # the status word is not said twice
        self.assertEqual([ok + ("Active",), warn + ("Package changed",), warn + ("Skill not registered",), neutral + ("State not recognized",), neutral + ("State not recognized",),
                          neutral + ("State not recognized",)], [tone(row) for row in seen["approvals"]])
        for row in seen["approvals"]:
            self.assertEqual("Approved by ac-1", row["quiet"])              # no status word leads the line; the approval id moved to Technical details (FC-31.6f2)

    def test_approving_runs_preview_then_the_step_up_dialog_then_the_intent_with_the_proof(self) -> None:
        seen = run(self, APPROVE_OK)
        self.assertTrue(seen["sheetOpen"])
        self.assertTrue(seen["stepUpShown"] and seen["passwordShown"])
        self.assertFalse(seen["codeShown"])          # (the account has no authenticator, so no code is asked for)
        self.assertEqual("your password", seen["approveWords"])
        self.assertEqual(["A line"], seen["changes"])
        self.assertEqual(["/api/v1/step-up", "/api/v1/intents"], seen["order"])
        self.assertEqual({"purpose": "skills.approve_command", "target": "script-skill", "password": PASSWORD}, seen["stepBody"])
        self.assertEqual(PROOF, seen["intentParams"]["step_up"])
        self.assertEqual({"based_on": 7, "asset": "scripts/summarize.py", "arguments": [["{path}"], ["--quick", "{path}"]], "step_up": PROOF}, seen["intentParams"])
        self.assertEqual(("skills.approve_command", "d" * 64), (seen["intentType"], seen["intentDigest"]))
        self.assertEqual("", seen["passwordAfter"])
        self.assertTrue(seen["sheetClosed"])
        self.assertEqual("The script was approved.", seen["message"])
        self.assertEqual(1, len(seen["previewUrls"]))          # (the preview is read once, with no secret and no proof in its address)
        self.secrets_nowhere(seen, PASSWORD, PROOF)

    def test_a_wrong_password_is_a_wrong_answer_and_the_page_stays_signed_in(self) -> None:
        seen = run(self, WRONG)
        self.assertEqual(["/api/v1/step-up"], seen["order"])          # (nothing was approved: no intent was sent)
        self.assertTrue(seen["errorShown"])
        self.assertIn("still signed in", seen["error"])
        self.assertTrue(seen["sheetOpen"])
        self.assertEqual("", seen["passwordAfter"])
        self.assertFalse(seen["deniedShown"] or seen["tokenShown"])
        self.assertTrue(seen["tokenStill"])
        self.assertEqual([], seen["removed"])          # (the saved sign-in is untouched)
        self.assertEqual([], seen["replaced"])          # (no redirect to the sign-in page)
        self.assertEqual(["/api/v1/step-up", "/api/v1/step-up"], seen["afterRetry"][:2])
        self.secrets_nowhere(seen, "wrong horse battery staple", PASSWORD)

    def test_a_wait_after_too_many_wrong_answers_is_shown_in_the_controllers_words(self) -> None:
        seen = run(self, WAIT)
        self.assertEqual(["/api/v1/step-up"], seen["order"])
        self.assertIn("Too many sign-in attempts failed", seen["error"])

    def test_the_fields_follow_the_accounts_factors(self) -> None:
        only_code = run(self, CODE_ONLY)
        self.assertEqual((False, True), (only_code["passwordShown"], only_code["codeShown"]))
        self.assertFalse(only_code["wrapperShown"], "the show/hide button's wrapper stays visible with no password field")
        self.assertEqual("your authenticator code", only_code["approveWords"])
        self.assertEqual({"purpose": "skills.approve_command", "target": "script-skill", "code": CODE}, only_code["stepBody"])
        self.secrets_nowhere(only_code, CODE)
        both = run(self, BOTH)
        self.assertTrue(both["wrapperShown"])
        self.assertEqual("your password or authenticator code", both["approveWords"])
        self.assertEqual({"purpose": "skills.approve_command", "target": "script-skill", "password": PASSWORD, "code": CODE}, both["stepBody"])
        self.secrets_nowhere(both, PASSWORD, CODE, PROOF)
        none = run(self, NO_FACTOR)
        self.assertIn("workstation command line", none["error"])
        self.assertTrue(none["disabled"])

    def test_a_starter_skill_is_an_offer_with_a_required_choice_and_the_same_confirm_flow(self) -> None:
        seen = run(self, STARTER)
        shown = seen["admin"]
        self.assertEqual(["Careful change"], shown["heads"])
        self.assertIn("Starter skill \u00b7 from ForgeCommand", shown["texts"])
        self.assertEqual([["Turn on", True]], shown["buttons"])          # (no Dismiss; disabled until a choice is made)
        self.assertEqual([["starter-who-careful-change", "", ["Choose\u2026", "The whole installation", "One project"]],
                          ["starter-project-careful-change", "", ["Choose a project\u2026", "acme/app", "acme/site"]]], shown["selects"])          # (nothing preselected)
        self.assertTrue(seen["projectHiddenAtFirst"])
        self.assertTrue(seen["afterProjectPick"])          # (one project, none named: still off)
        self.assertFalse(seen["afterRepoPick"])
        self.assertTrue(seen["repositoriesRead"])
        self.assertEqual("Turn on Careful change", seen["sheetTitle"])
        self.assertIn("type=skills.add_starter&target=careful-change", seen["previewUrl"])
        self.assertEqual(("skills.add_starter", "careful-change", {"based_on": 7, "target": "project:acme/site"}), (seen["type"], seen["target"], seen["params"]))
        self.assertTrue(seen["deploymentReady"])

    def test_an_operator_sees_a_starter_without_any_button_and_is_told_who_can_turn_it_on(self) -> None:
        shown = run(self, STARTER_OPERATOR)["operator"]
        self.assertEqual([], shown["buttons"])
        self.assertEqual([], shown["selects"])
        self.assertIn("An administrator can turn this on.", shown["texts"])

    def test_enabling_an_offer_can_make_it_installation_wide_in_the_same_change(self) -> None:
        seen = run(self, ENABLE)
        self.assertEqual([False, True], seen["buttonsState"])          # (only the offer with passing evidence can be enabled)
        self.assertTrue(seen["wideShown"])
        self.assertFalse(seen["stepUpShown"])          # (enabling needs no step-up)
        self.assertEqual(["/api/v1/intents"], seen["order"])
        self.assertEqual(("skills.change", "drafted"), (seen["type"], seen["target"]))
        self.assertEqual({"based_on": 7, "status": "enabled", "scope": "deployment"}, seen["params"])
        plain = run(self, ENABLE_PLAIN)
        self.assertEqual({"based_on": 7, "status": "enabled"}, plain["params"])

    def test_revoking_needs_no_step_up(self) -> None:
        seen = run(self, REVOKE)
        self.assertFalse(seen["stepUpShown"])
        self.assertEqual(["/api/v1/intents"], seen["order"])
        self.assertEqual(("skills.revoke_command", {"based_on": 7, "approval": "0123456789abcdef"}), (seen["type"], seen["params"]))

    def test_the_key_picker_shows_names_and_hosts_only(self) -> None:
        seen = run(self, KEYS)
        self.assertEqual([{"label": "No key", "value": ""}, {"label": "tools-key: allowed for tools.example.test, alt.example.test", "value": "tools-key"}], seen["options"])
        self.assertIn("never shown", seen["note"])
        self.assertEqual(("mcp.add", "new-tools"), (seen["type"], seen["target"]))
        self.assertEqual({"based_on": 7, "name": "New tools", "kind": "external-http", "url": "https://tools.example.test/mcp", "scope": "deployment", "auth_key": "tools-key"}, seen["params"])
        self.assertFalse(seen["stepUpShown"])

    def test_the_key_note_points_an_admin_to_the_stored_keys_card_and_others_keep_the_plain_words(self) -> None:      # FC-31.6n
        admin = run(self, KEYS_ADMIN)
        self.assertEqual([["/admin#card-keys", "Store one on the Admin page"]], admin["noteLinks"])
        self.assertIn("An administrator stores keys.", admin["note"])
        plain = run(self, KEYS)
        self.assertEqual([], plain["noteLinks"])
        self.assertNotIn("Store one on the Admin page", plain["note"])

    def test_the_whole_installation_checkbox_sits_level_with_its_words_and_stays_hidden_until_asked(self) -> None:
        _html, collector = parse("skills.html")
        label = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "confirm-wide-wrap")
        self.assertIn("qualify-choice", label["class"].split())
        self.assertIn("hidden", label)
        css = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn(".qualify-choice{display:flex;align-items:center;gap:.6rem", css)
        self.assertIn("[hidden]{display:none!important}", css)      # (display:flex does not undo the hidden attribute)

    def test_the_address_field_has_the_shared_input_style_and_focus_ring(self) -> None:      # FC-31.6n
        css = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn("input[type=email],input[type=url]{inline-size:100%", css)
        self.assertIn("input[type=url]:focus-visible", css)

    def test_someone_who_is_not_an_operator_sees_the_not_allowed_panel_and_no_data(self) -> None:
        seen = run(self, DENIED)
        self.assertTrue(seen["denied"])
        self.assertTrue(seen["sections"])
        self.assertEqual(0, seen["offers"])
        self.assertEqual([], seen["removed"])

    def test_a_visit_with_no_sign_in_shows_the_sign_in_link(self) -> None:
        seen = run(self, SIGNED_OUT)
        self.assertTrue(seen["token"])
        self.assertTrue(seen["sections"])


if __name__ == "__main__":
    unittest.main()
