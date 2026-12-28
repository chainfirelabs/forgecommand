"""FC-31.6f2 (D-127): Technical details on Skills and Account, and the compact lines.  FC-31.6f3 (D-128): and on Admin (the AdminDetailsTests below).

Skills: the headings read the name alone, the ids and packages sit behind Technical details (last in the item), a failed or not-current fixture run stays visible, "Approved by" stays visible.
Account: a session's id sits behind Technical details; address, method and times stay visible.  The real ``shell.js`` helper draws the details; a redraw keeps the disclosure open and keyboard focus
on its summary.  The compact rule is read from the real stylesheet.
"""
from __future__ import annotations

import json
import re
import unittest

from tests import fast_fixtures
from tests.modal_world import TEMPLATES, run_scenario
from tests.test_modal_sheets import BASE
from tests.test_skills_page import SCENARIO, run


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


COMMON = r"""
const rules=item=>all(item,n=>n.className==='tech-rule');
const lines=rule=>rule.children[0].children.slice(1).map(c=>[c.children[0].textContent,c.children[1].textContent]);
const visible=item=>item.children.filter(c=>c.className!=='tech-rule').map(c=>c.textContent).join(' | ');
const describe=item=>({heading:all(item,n=>n.tag==='h3')[0].textContent,visible:visible(item),rules:rules(item).length,last:item.children[item.children.length-1].className,
  summary:rules(item).map(r=>r.children[0].children[0].textContent),tag:rules(item).map(r=>r.children[0].tag),lines:rules(item).map(lines)});
const rowsOf=id=>all(ids[id],n=>n.className==='item'&&all(n,x=>x.className==='pill-head').length>0).map(describe);
"""

DETAILS = SCENARIO + COMMON + r"""
(async()=>{
  const run=(fixture,result,current,adapter,when)=>({fixture:fixture,adapter_kind:adapter,result:result,when:when,current:current,evidence_verifies:true});
  launch({
    offers:[{id:'off-zz91',name:'Named offer',scope:'project:acme/app',status:'registered',installation_wide:false,package:'pkgoffer1234',validation:{state:'passed',checks:[]},
      evidence:{state:'passing',runs:[run('f-pass','PASS',true,'adapter-a','yesterday'),run('f-fail','FAIL',true,'adapter-b','today'),run('f-old','PASS',false,'adapter-c','last week')]},can_enable:true,words:'A current fixture run passed.'},
      {id:'off-nameless',name:null,scope:'project:acme/app',status:'registered',installation_wide:false,package:undefined,validation:{state:'passed',checks:[]},evidence:{state:'none',runs:[]},can_enable:false,words:'No fixture.'}],
    skills:[{id:'sk-zz92',name:'Named skill',status:'enabled',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'pkgskill5678',check:null,assignments:[]},
      {id:'sk-nameless',name:'',status:'registered',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'',check:null,assignments:[]}],
    connections:[{id:'cn-zz93',name:'Named connection',status:'registered',scope:'deployment',scope_words:'the whole installation',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:true,assignments:[]},
      {id:'cn-nameless',name:null,status:'registered',scope:'deployment',scope_words:'the whole installation',kind:'external-http',kind_words:'reached at a web address',host:null,has_key:false,assignments:[]}],
    approvals:[{id:'ap0123456789abcd',skill:'sk-zz92',asset:'scripts/run.py',status:'active',arguments:['{path}'],approved_by:'ac-approver'}]});
  await sleep(80);
  const out={offers:rowsOf('offers'),skills:rowsOf('skills'),connections:rowsOf('connections-list'),approvals:rowsOf('approvals')};
  const select=ids['approve-skill'];out.selectOptions=all(select,n=>n.tag==='option').map(n=>n.textContent);
  /* the sheets still say the id */
  labelled(ids.offers,'Enable').click();await sleep(60);out.offerSheet=ids['confirm-title'].textContent;
  console.log(report(out));process.exit(0);
})();
"""


class SkillsDetailsTests(unittest.TestCase):
    def read(self) -> dict:
        return run(self, DETAILS)

    def test_headings_read_the_name_alone_and_a_nameless_item_reads_its_id(self) -> None:
        seen = self.read()
        self.assertEqual(["Named offer", "off-nameless"], [row["heading"] for row in seen["offers"]])
        self.assertEqual(["Named skill", "sk-nameless"], [row["heading"] for row in seen["skills"]])
        self.assertEqual(["Named connection", "cn-nameless"], [row["heading"] for row in seen["connections"]])

    def test_each_id_and_package_is_behind_the_details_last_in_the_item_and_not_in_the_visible_text(self) -> None:
        seen = self.read()
        for kind in ("offers", "skills", "connections", "approvals"):
            for row in seen[kind]:
                self.assertEqual((1, "tech-rule", ["Technical details"], ["details"]), (row["rules"], row["last"], row["summary"], row["tag"]), (kind, row))
        offer, skill, connection, approval = seen["offers"][0], seen["skills"][0], seen["connections"][0], seen["approvals"][0]
        self.assertEqual([["Skill id", "off-zz91"], ["Package", "pkgoffer1234"], ["Fixture f-pass", "adapter-a · yesterday"]], offer["lines"][0])
        self.assertEqual([["Skill id", "sk-zz92"], ["Package", "pkgskill5678"]], skill["lines"][0])
        self.assertEqual([["Connection id", "cn-zz93"]], connection["lines"][0])
        self.assertEqual([["Approval id", "ap0123456789abcd"]], approval["lines"][0])
        for row, hidden in ((offer, ("off-zz91", "pkgoffer1234", "adapter-a", "f-pass", "yesterday")), (skill, ("sk-zz92", "pkgskill5678")), (connection, ("cn-zz93",)), (approval, ("ap0123456789abcd",))):
            for word in hidden:
                self.assertNotIn(word, row["visible"], word)
                self.assertNotIn("package", row["visible"].lower().replace("not for this package", ""))
        self.assertIn("the whole installation", skill["visible"])                      # scope and origin stay visible
        self.assertIn("imported-file", skill["visible"])
        self.assertIn("tools.example.test", connection["visible"])                     # host and stored-key words stay visible
        self.assertIn("uses a stored key", connection["visible"])

    def test_a_failed_run_and_a_run_that_is_not_current_stay_visible_and_a_passing_current_run_is_behind(self) -> None:
        offer = self.read()["offers"][0]
        self.assertIn("Fixture f-fail · adapter-b · FAIL · today", offer["visible"])
        self.assertIn("Fixture f-old · adapter-c · PASS · last week · not for this package", offer["visible"])
        self.assertNotIn("f-pass", offer["visible"])
        self.assertEqual(["Fixture f-pass"], [pair[0] for pair in offer["lines"][0] if pair[0].startswith("Fixture")])      # only the run that is both PASS and current

    def test_approved_by_stays_visible_and_a_missing_package_reads_not_recorded_never_undefined(self) -> None:
        seen = self.read()
        self.assertIn("Approved by ac-approver", seen["approvals"][0]["visible"])
        self.assertEqual([["Skill id", "off-nameless"], ["Package", "Not recorded"]], seen["offers"][1]["lines"][0])
        self.assertEqual([["Skill id", "sk-nameless"], ["Package", "Not recorded"]], seen["skills"][1]["lines"][0])
        self.assertNotIn("undefined", json.dumps(seen))

    def test_sheet_titles_and_the_approval_picker_keep_the_ids(self) -> None:
        seen = self.read()
        self.assertEqual("Enable off-zz91", seen["offerSheet"])
        self.assertEqual(["sk-zz92", "sk-nameless"], seen["selectOptions"])


# ---------------------------------------------------------------------------------------------------------------- Account, in the real page
SESS = r"""
const SESS=(n,extra)=>Object.assign({session_id:'sess-'+n,this_one:n===1,device:'Device '+n,method:'password',remembered:false,address:'192.0.2.'+n,signed_in_at:'2026-10-26T08:00:00+00:00',last_seen_at:'2026-10-26T09:00:00+00:00',expires_at:'2026-10-27T08:00:00+00:00',idle_limit_seconds:7200},extra||{});
const VIEW={account:{name:'Ada',role:'operator',state:'active',username:'ada'},sign_in:{kind:'password',method:'password',device:'This',remembered:false,expires_at:'2026-10-27T08:00:00+00:00',idle_limit_seconds:7200},sessions:[SESS(1),SESS(2)]};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/account'))return [200,JSON.parse(JSON.stringify(VIEW))];
  if(url.startsWith('/api/v1/preferences'))return [200,{preferences:{'work.submit_default':'queue'}}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','account.js']);await sleep(400);
const tick=async()=>{await win.ForgeShell.refreshNow();await sleep(60);};
const items=()=>Array.from($('sessions').children);
const tech=item=>select(item,'details')[0];
const sum=item=>select(item,'summary')[0];
"""

ACCOUNT_DETAILS = SESS + r"""
const first=items()[1];
out.count=items().length;
out.visible=first.children.filter(c=>c.className!=='tech-rule').map(c=>c.textContent).join(' | ');
out.last=first.children[first.children.length-1].className;
out.lines=select(first,'details')[0].children.filter(c=>c.tag!=='summary').map(c=>[c.children[0].textContent,c.children[1].textContent]);
out.summary=sum(first).textContent;
out.whoDetails=select($('who'),'details').length;
out.headings=select(first,'h3').map(h=>h.textContent);
"""

ACCOUNT_STAYS = SESS + r"""
const d=tech(items()[1]);d.setAttribute('open','');out.openBefore=d.hasAttribute('open');
VIEW.sessions[1]=SESS(2,{device:'Renamed device'});await tick();
const now=items()[1];out.redrawn=now.textContent.indexOf('Renamed device')>=0;out.sameDetails=tech(now)===d;out.openAfter=tech(now).hasAttribute('open');
const s=sum(now);s.focus();out.focusOn=doc.activeElement===s;
VIEW.sessions[1]=SESS(2,{device:'Renamed again'});await tick();
const again=items()[1];out.redrawnAgain=again.textContent.indexOf('Renamed again')>=0;out.focusKept=doc.activeElement===sum(again)&&sum(again).isConnected;
"""

SKILLS_STAYS = BASE + r"""
const REG={version:3,skills:[{id:'sk-1',name:'Skill one',status:'enabled',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'pkg1',check:null,assignments:[]}],connections:[],command_approvals:[]};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/skills/registry'))return [200,JSON.parse(JSON.stringify(REG))];
  if(url.startsWith('/api/v1/skills/offers'))return [200,{offers:[{id:'of-1',name:'Offer one',scope:'project:acme/app',status:'registered',installation_wide:false,package:'pkgo',validation:{state:'passed',checks:[]},evidence:{state:'none',runs:[]},can_enable:false,words:'No fixture.'}]}];
  if(url.startsWith('/api/v1/keys/names'))return [200,{keys:[]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','skills.js']);await sleep(400);
const reads=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/skills/registry')).length;
const tick=async()=>{const n=reads();$('refresh').click();await sleep(80);if(reads()!==n+1)throw new Error('the page did not read again');};      /* (the page's own Refresh button) */
for(const [box,label] of [['skills','skill'],['offers','offer']]){
  const rows=()=>Array.from($(box).children).filter(n=>n.className==='item');
  const d=select(rows()[0],'details')[0];d.setAttribute('open','');
  await tick();
  const now=select(rows()[0],'details')[0];
  out[label+'Same']=now===d;out[label+'Open']=now.hasAttribute('open');
  const s=select(rows()[0],'summary')[0];s.focus();const before=doc.activeElement===s;
  REG.version+=1;await tick();
  const after=select(rows()[0],'summary')[0];
  out[label+'Focus']=[before,doc.activeElement===after,after.isConnected];
}
"""


class AccountDetailsTests(unittest.TestCase):
    def test_a_session_shows_its_id_only_in_the_details_and_keeps_address_and_method_visible(self) -> None:
        seen = run_scenario(self, "account.html", "/account", ACCOUNT_DETAILS)
        self.assertEqual(2, seen["count"])
        self.assertNotIn("sess-2", seen["visible"])
        self.assertIn("192.0.2.2", seen["visible"])
        self.assertIn("Password", seen["visible"])
        self.assertIn("Signed in", seen["visible"])
        self.assertEqual(("tech-rule", "Technical details", [["Sign-in id", "sess-2"]]), (seen["last"], seen["summary"], seen["lines"]))
        self.assertEqual(["Device 2"], seen["headings"])
        self.assertEqual(0, seen["whoDetails"])                                       # "Your user account" has no id and gets none

    def test_a_redraw_keeps_the_disclosure_open_and_keyboard_focus_on_the_summary(self) -> None:
        seen = run_scenario(self, "account.html", "/account", ACCOUNT_STAYS)
        self.assertEqual((True, True, True, True), (seen["openBefore"], seen["redrawn"], seen["sameDetails"], seen["openAfter"]))
        self.assertEqual((True, True, True), (seen["focusOn"], seen["redrawnAgain"], seen["focusKept"]))


class SkillsRedrawTests(unittest.TestCase):
    def test_a_redraw_keeps_the_disclosure_open_and_keyboard_focus_on_the_summary(self) -> None:
        seen = run_scenario(self, "skills.html", "/skills", SKILLS_STAYS)
        for label in ("skill", "offer"):
            self.assertEqual((True, True), (seen[label + "Same"], seen[label + "Open"]), label)
            self.assertEqual([True, True, True], seen[label + "Focus"], label)


# ---------------------------------------------------------------------------------------------------------------- Admin (FC-31.6f3, D-128), in the real page
# The real admin.html with theme.js (the cards), shell.js (Technical details, holdFocus) and admin.js run on the parsed page; only the overview is made up.
def ssh_row(machine_id: str, ready: bool) -> str:
    return ("{machine_id:'%s',kind:'SSH',state:'APPROVED',host:'ssh.example.test',port:22,user:'forgecommand-worker',key:'key-%s',host_key_type:'ssh-ed25519',host_key_fingerprint:'SHA256:fp-%s',"
            "configuration_version:2,last_check:{outcome:'PASSED',checked_at:'2026-10-14T10:00:00+00:00'},last_test:null,ready:%s,not_ready_because:%s,session:null,steps_running:0,steps_waiting:0,limit:null}"
            % (machine_id, machine_id, machine_id, "true" if ready else "false", "[]" if ready else "['A different host key was shown.']"))


PROVIDER_ON = ("{configured:true,readable:true,version:3,people:2,config:{issuer:'https://id.example.test',client_id:'client-zz77',client_secret_source:'systemd:secret-zz88',ca_file:null,scopes:['openid'],"
               "groups_claim:'groups',admin_groups:['a'],operator_groups:['o'],label:'Example ID',extra_hosts:[]},redirect_address:'https://forge.example.test/sign-in',command:'forgecommand sign-in oidc configure'}")
PROVIDER_OFF = "{configured:false,readable:true,version:3,people:0,config:null,redirect_address:'https://forge.example.test/sign-in',command:'forgecommand sign-in oidc configure'}"
SSH_ROWS = "[" + ssh_row("ssh-aa11", True) + "," + ssh_row("ssh-bb22", False) + ",{machine_id:'ssh-cc33',unreadable:true,problem:'The configuration is not readable.'}]"

ADMIN_REAL = r"""
const SK=(id,name)=>({id:id,name:name,status:'enabled',scope:'deployment',scope_words:'the whole installation',origin:'imported-file',package:'pkg-'+id,version:null,assignments:[],
  check:{state:'failed',words:'1 problem found',verdicts:[{adapter_kind:'agent-a',verdict:'FAIL',stale:false,checked_at:'2026-10-14T10:00:00+00:00',warning_count:0,failures:['The file is missing.'],failure_count:1}]}});
const CN=(id,name)=>({id:id,name:name,status:'enabled',scope:'deployment',scope_words:'the whole installation',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:false,assignments:[],health:{state:'ok',words:'reachable'}});
const MODEL=(id,label)=>({id:id,label:label,kind:'local-model',description:'A local model.',used_by:[],program_set:false});
const GROUP=(id,label)=>({group_id:id,label:label,members:['example/one'],pools:[],assignments:[],actions:[],created_at:'t',created_by:'a',changed_at:'t'});
const OVERVIEW={session:{kind:'device'},
  models:{readable:true,version:3,connections:[MODEL('mdl-aa11','Shared name'),MODEL('mdl-bb22','Shared name'),MODEL('mdl-cc33','')],executable_words:'x'},
  groups:{readable:true,words:'A group names repositories.',can_apply:false,groups:[GROUP('grp-aa11','Shared name'),GROUP('grp-bb22','Shared name'),GROUP('grp-cc33','')]},
  capabilities:{readable:true,version:2,skills:[SK('sk-aa11','Named skill'),SK('sk-bb22','')],connections:[CN('cn-aa11','Named connection'),CN('cn-bb22','')],
    assignments:[{kind:'skill',id:'sk-aa11',words:'allowed for the whole deployment'},{kind:'skill',id:'sk-gone99',words:'allowed for the whole deployment'},{kind:'tool-connection',id:'cn-aa11',words:'denied for one project'}],
    command_approvals:[{id:'ap0123456789abcd',skill:'sk-aa11',asset:'scripts/run.py',status:'stale: the package changed',arguments:['{path}']}],workstation:{}},
  sign_in_provider:PROVIDER,
  machines:{readable:true,problem:null,repositories:[],trust_zones:[],trust_words:{},codes:[],machines:[],ssh_machines:SSHROWS}};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/session'))return [200,Object.assign(SESSION(ACTIONS),{admin_page:{available:true,session:{active:true}}})];
  if(url.startsWith('/api/v1/admin/overview'))return [200,JSON.parse(JSON.stringify(OVERVIEW))];
  return common(url,method,body);};
boot(['theme.js','shell.js','sidebar.js','admin.js']);await sleep(500);
['models','groups','capabilities','provider','machines'].forEach(key=>win.ForgeCards.get(key).set(true));      /* (a person has opened the panels: a closed one cannot take focus or a click) */
const cards=id=>Array.from($(id).children).filter(n=>n.className.indexOf('card')>=0);
const titleOf=c=>select(c,'.card-title')[0].textContent;
const bodyOf=c=>select(c,'.card-body')[0];
const rulesOf=c=>select(bodyOf(c),'.tech-rule');
const linesOf=r=>select(r,'.item').map(n=>[n.children[0].textContent,n.children[1].textContent]);
const visible=c=>bodyOf(c).children.filter(n=>n.className!=='tech-rule').map(n=>n.textContent).join(' | ');
const lastOf=c=>{const k=bodyOf(c).children;return k.length?k[k.length-1].className:null;};
const describe=c=>({title:titleOf(c),visible:visible(c),rules:rulesOf(c).length,last:lastOf(c),lines:rulesOf(c).map(linesOf),summary:rulesOf(c).map(r=>select(r,'summary')[0].textContent)});
const named=(id,title)=>cards(id).filter(c=>titleOf(c)===title).map(describe);
const tick=async()=>{const was=cards('models')[1];$('refresh').click();await sleep(150);out.redrawn=cards('models')[1]!==was;};      /* the page's own Refresh button: every card is built again */
"""


def run_admin(case: unittest.TestCase, body: str, provider: str = PROVIDER_ON, ssh: str = SSH_ROWS) -> dict:
    return run_scenario(case, "admin.html", "/admin", BASE + "const PROVIDER=" + provider + ";const SSHROWS=" + ssh + ";\n" + ADMIN_REAL + body)


KINDS = r"""
out.models=cards('models').map(describe).filter(c=>c.title!=='What are these?');
out.groups=cards('groups').map(describe).filter(c=>c.title!=='What are these?');
out.skills=cards('capabilities').map(describe).filter(c=>c.lines.length&&c.lines[0][0][0]==='Skill id');
out.conns=cards('capabilities').map(describe).filter(c=>c.lines.length&&c.lines[0][0][0]==='Connection id');
out.all=cards('capabilities').map(describe).filter(c=>c.title==='All assignments')[0];
out.approvals=cards('capabilities').map(describe).filter(c=>c.title==='Approved skill scripts')[0];
"""


class AdminDetailsTests(unittest.TestCase):
    def read(self) -> dict:
        return run_admin(self, KINDS)

    def test_headings_read_the_name_alone_and_a_nameless_item_reads_its_id(self) -> None:
        seen = self.read()
        # issue row 92: a model connection's heading carries its id, the thing commands take, also when the name is the id
        self.assertEqual(["Shared name (mdl-aa11)", "Shared name (mdl-bb22)", "mdl-cc33 (mdl-cc33)"], [c["title"] for c in seen["models"]])
        self.assertEqual([0, 0, 0], [c["rules"] for c in seen["models"]])
        self.assertEqual(["Shared name", "Shared name", "grp-cc33"], [c["title"] for c in seen["groups"]])
        self.assertEqual(["Named skill", "sk-bb22"], [c["title"] for c in seen["skills"]])
        self.assertEqual(["Named connection", "cn-bb22"], [c["title"] for c in seen["conns"]])

    def test_each_moved_value_is_in_its_details_last_in_the_card_and_not_in_the_visible_text(self) -> None:
        seen = self.read()
        expected = [(seen["groups"][0], [["Group id", "grp-aa11"]], ("grp-aa11",)),
                    (seen["skills"][0], [["Skill id", "sk-aa11"], ["Package", "pkg-sk-aa11"]], ("sk-aa11", "pkg-sk-aa11", "package")), (seen["conns"][0], [["Connection id", "cn-aa11"]], ("cn-aa11",))]
        for card, lines, hidden in expected:
            self.assertEqual((1, "tech-rule", ["Technical details"], [lines]), (card["rules"], card["last"], card["summary"], card["lines"]), card["title"])
            for word in hidden:
                self.assertNotIn(word, card["visible"], word)
        self.assertEqual([["Skill id", "sk-bb22"], ["Package", "pkg-sk-bb22"]], seen["skills"][1]["lines"][0])

    def test_a_connection_card_tells_in_use_from_fallback_and_counts_them_the_same_way(self) -> None:
        # issue row 91
        seen = run_admin(self, r"""
          const use=(a,f,n)=>({in_use:a,fallback:f,first_not_usable:n});
          OVERVIEW.models.connections=[Object.assign(MODEL('mdl-aa11','Local one'),{used_by:['x'],job_use:use(['Answerer'],[{after:'cloud-tool',jobs:['Planner','Reviewer']},{after:'other',jobs:['Approval advice']}],[])}),
            Object.assign(MODEL('mdl-bb22','Two'),{used_by:['x'],job_use:use(['Planner','Reviewer'],[],['Answerer'])}),
            Object.assign(MODEL('mdl-cc33','Three'),{used_by:[],job_use:use([],[],[])}),
            Object.assign(MODEL('mdl-dd44','Four'),{used_by:['Planner'],job_use:null})];
          $('refresh').click();await sleep(150);
          out.cards=cards('models').filter(c=>titleOf(c)!=='What are these?').map(c=>({visible:visible(c),summary:select(c,'.card-summary')[0].textContent}));
          out.fold=cards('models').filter(c=>titleOf(c)==='What are these?').map(c=>({visible:visible(c),toggles:select(c,'.info-toggle').length}))[0];
        """)
        first, second, third, fourth = seen["cards"]
        self.assertIn("In use for: Answerer. | Fallback for: Planner, Reviewer (after cloud-tool); Approval advice (after other).", first["visible"])
        self.assertEqual("in use for 1 job · fallback for 3 jobs", first["summary"])
        self.assertIn("In use for: Planner, Reviewer. | First on the list for: Answerer, but it cannot be used for it now.", second["visible"])
        self.assertNotIn("Fallback for", second["visible"])
        self.assertEqual("in use for 2 jobs · first for 1 job, not usable now", second["summary"])
        self.assertIn("No job uses it yet.", third["visible"])
        self.assertEqual("no job uses it yet", third["summary"])
        self.assertIn("On the list for: Planner. Which job uses it now could not be checked.", fourth["visible"])
        self.assertEqual("on the list for 1 job", fourth["summary"])
        for card in seen["cards"]:
            self.assertNotIn("Used by", card["visible"])
        # issue row 90: the fold itself says what a connection is, and carries no information button and no command-line note
        self.assertIn("A model connection is a local model (a model endpoint of the Fleet), an agent command-line tool (a cloud route) or a hosted API", seen["fold"]["visible"])
        self.assertEqual(0, seen["fold"]["toggles"])
        self.assertNotIn("command line (", seen["fold"]["visible"])

    def test_a_connection_card_does_not_repeat_its_heading_at_the_start_of_the_line_below_it(self) -> None:
        # issue row 100
        seen = run_admin(self, r"""
          OVERVIEW.models.connections=[Object.assign(MODEL('mdl-aa11','Local one'),{description:'Local one (mdl-aa11): a local model, Fleet endpoint endpoint-1'}),
            Object.assign(MODEL('mdl-bb22','Two'),{description:'Another line (mdl-bb22): kept as it is'})];
          $('refresh').click();await sleep(150);
          out.cards=cards('models').filter(c=>titleOf(c)!=='What are these?').map(c=>bodyOf(c).children[0].textContent);
        """)
        self.assertEqual(["A local model, Fleet endpoint endpoint-1", "Another line (mdl-bb22): kept as it is"], seen["cards"])

    def test_a_sign_in_line_names_browser_and_address_and_keeps_the_session_id_in_technical_details(self) -> None:
        # issue row 98
        seen = run_admin(self, r"""
          OVERVIEW.sign_in_activity=[{audit_id:9,at:'2026-10-09T10:00:00+00:00',result:'signed in',what:'A person signed in with a password',account:'demo-admin',device:'Chrome on Linux',address:'192.0.2.5',can_block:false,technical:[['Session id','session:0123456789abcdef']]},
            {audit_id:8,at:'2026-10-09T09:00:00+00:00',result:'signed in',what:'A device signed in',account:'demo-admin',device:'demo-laptop',address:'192.0.2.7',can_block:false}];
          win.ForgeCards.get('signins').set(true);$('refresh').click();await sleep(150);
          out.rows=Array.from($('signins').children).map(n=>({line:n.children[0].textContent,lines:select(n,'.tech-rule').map(linesOf),all:n.textContent}));
        """)
        first, second = seen["rows"]
        self.assertIn("demo-admin from Chrome on Linux at 192.0.2.5", first["line"])
        self.assertNotIn("session:", first["line"])
        self.assertEqual([[["Session id", "session:0123456789abcdef"]]], first["lines"])
        self.assertIn("Technical details", first["all"])
        self.assertEqual([], second["lines"])

    def test_no_about_fold_hides_its_explanation_behind_an_information_button(self) -> None:
        # issue row 90
        seen = run_admin(self, r"""
          out.folds=['models','groups','capabilities','machines'].flatMap(id=>cards(id).filter(c=>titleOf(c)==='What are these?'||titleOf(c).indexOf('About ')===0).map(c=>({id:id,title:titleOf(c),visible:visible(c),toggles:select(c,'.info-toggle').length})));
        """)
        self.assertEqual(["models", "groups", "capabilities", "machines"], [fold["id"] for fold in seen["folds"]])
        self.assertEqual("About Skills and Tools", seen["folds"][2]["title"])
        for fold in seen["folds"]:
            self.assertEqual(0, fold["toggles"], fold)
        self.assertIn("A skill is a folder of instructions that a step may be given to read.", seen["folds"][2]["visible"])
        self.assertIn("A group names repositories.", seen["folds"][1]["visible"])

    def test_a_failed_check_and_its_problem_stay_visible_on_the_skill_card(self) -> None:
        skill = self.read()["skills"][0]
        self.assertIn("Checks: 1 problem found", skill["visible"])
        self.assertIn("For the agent tool agent-a: failed", skill["visible"])
        self.assertIn("Problem: The file is missing.", skill["visible"])

    def test_each_approval_has_its_own_details_and_status_skill_script_and_arguments_stay_visible(self) -> None:
        card = self.read()["approvals"]
        self.assertEqual((1, "tech-rule", [[["Approval id", "ap0123456789abcd"]]]), (card["rules"], card["last"], card["lines"]))
        self.assertIn("sk-aa11: scripts/run.py, stale: the package changed · arguments an agent may give it: {path}", card["visible"])
        self.assertNotIn("ap0123456789abcd", card["visible"])

    def test_the_assignment_line_reads_the_name_and_the_id_when_none_is_found(self) -> None:
        text = self.read()["all"]["visible"]
        self.assertIn("Skill Named skill: allowed for the whole deployment", text)
        self.assertIn("Skill sk-gone99: allowed for the whole deployment", text)
        self.assertIn("Tool connection Named connection: denied for one project", text)
        self.assertNotIn("sk-aa11", text)
        self.assertNotIn("cn-aa11", text)

    def test_the_provider_line_keeps_the_issuer_and_the_details_hold_the_client_id_and_source(self) -> None:
        seen = run_admin(self, "out.card=cards('provider').map(describe)[0];")
        card = seen["card"]
        self.assertIn("Provider: https://id.example.test · the client secret is never stored or shown", card["visible"])
        self.assertNotIn("client-zz77", card["visible"])
        self.assertNotIn("secret-zz88", card["visible"])
        self.assertIn("Sign in with Example ID", card["visible"])
        self.assertEqual((1, "tech-rule", [[["Client id", "client-zz77"], ["Client secret read from", "systemd:secret-zz88"]]]), (card["rules"], card["last"], card["lines"]))

    def test_an_unconfigured_provider_has_no_details(self) -> None:
        seen = run_admin(self, "out.card=cards('provider').map(describe)[0];", provider=PROVIDER_OFF)
        self.assertEqual(0, seen["card"]["rules"])
        self.assertIn("Off. People sign in", seen["card"]["visible"])

    def test_an_ssh_machine_holds_its_key_and_fingerprint_in_details_and_an_unreadable_one_keeps_its_problem(self) -> None:
        seen = run_admin(self, "out.ssh=select($('machines'),'.card').filter(c=>titleOf(c).indexOf('ssh-')===0).map(c=>Object.assign(describe(c),{text:c.textContent}));")
        ready, unready, broken = seen["ssh"]
        for card, name in ((ready, "ssh-aa11"), (unready, "ssh-bb22")):
            self.assertEqual((1, "tech-rule", [[["Pinned host key", "ssh-ed25519 SHA256:fp-" + name], ["Sign-in key", "key-" + name]]]), (card["rules"], card["last"], card["lines"]), name)
            self.assertNotIn("SHA256", card["visible"])
            self.assertNotIn("Pinned host key", card["visible"])
            self.assertIn(name + " · approved", card["visible"])                     # the machine id is its only name and stays
        self.assertIn("Not ready: A different host key was shown.", unready["text"])      # (it sits under the collapsed header, outside the body, when the card is closed)
        self.assertEqual((0, True), (broken["rules"], "Configuration unreadable: The configuration is not readable." in broken["text"]))

    def test_unreadable_model_settings_are_warned_about_outside_the_fold(self) -> None:
        seen = run_admin(self, r"""
          OVERVIEW.models={readable:false,problem:'The stored model settings are damaged.',connections:[]};
          $('refresh').click();await sleep(150);
          out.outside=Array.from($('models').children).filter(n=>n.className==='warning').map(n=>n.textContent);
        """)
        self.assertEqual(["The stored model settings are damaged."], seen["outside"])

    def test_sheet_titles_still_state_the_ids(self) -> None:
        press = r"""const press=async(box,label)=>{$('atab-'+({groups:'projects'}[box]||box)).click();const card=cards(box)[1];select(card,'.card-toggle')[0].click();select(card,'button').find(b=>b.textContent===label).click();await sleep(120);out.title=$('admin-sheet-title').textContent;};"""
        self.assertEqual("Remove the connection mdl-aa11", run_admin(self, press + "await press('models','Remove');")["title"])
        self.assertEqual("Delete the group grp-aa11", run_admin(self, press + "await press('groups','Delete');")["title"])

    def test_two_cards_with_one_name_open_and_close_separately(self) -> None:
        seen = run_admin(self, r"""
          for(const box of ['models','groups']){
            $('atab-'+({groups:'projects'}[box]||box)).click();      // FC-31.9b: the card's tab is chosen first, as a person does
            const toggle=i=>select(cards(box)[i],'.card-toggle')[0];
            const open=i=>toggle(i).getAttribute('aria-expanded');
            const before=[open(1),open(2)];
            toggle(1).click();await tick();
            out[box]={before:before,after:[open(1),open(2)],third:open(3),redrawn:out.redrawn};
          }
        """)
        for box in ("models", "groups"):
            self.assertEqual({"before": ["false", "false"], "after": ["true", "false"], "third": "false", "redrawn": True}, seen[box], box)

    def test_a_redraw_with_the_same_key_keeps_the_disclosure_open(self) -> None:
        seen = run_admin(self, r"""
          const find=()=>cards('groups')[1];
          const d=select(bodyOf(find()),'details')[0];d.setAttribute('open','');
          await tick();
          const now=select(bodyOf(find()),'details')[0];
          out.same=now===d;out.open=now.hasAttribute('open');out.sibling=select(bodyOf(cards('groups')[2]),'details')[0].hasAttribute('open');
        """)
        self.assertEqual((True, True, True, False), (seen["redrawn"], seen["same"], seen["open"], seen["sibling"]))

    def test_keyboard_focus_on_a_summary_survives_a_redraw_of_the_whole_page(self) -> None:
        seen = run_admin(self, r"""
          const card=()=>cards('capabilities').filter(c=>titleOf(c)==='Named skill')[0];
          select(card(),'.card-toggle')[0].click();
          const sum=()=>select(bodyOf(card()),'summary')[0];
          const s=sum();s.focus();out.before=doc.activeElement===s;
          await tick();
          const after=sum();out.after=doc.activeElement===after&&after.isConnected;
        """)
        self.assertEqual((True, True, True), (seen["redrawn"], seen["before"], seen["after"]))


class CompactLineTests(unittest.TestCase):
    css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")

    def rule(self) -> str:
        found = re.search(r"details\.tech \.item\{([^}]*)\}", self.css)
        self.assertIsNotNone(found)
        return found.group(1)  # type: ignore[union-attr]

    def test_a_technical_details_line_is_compact_flat_and_borderless(self) -> None:
        body = self.rule()
        for needed in ("display:flex", "flex-wrap:wrap", "background:none", "border:0", "border-radius:0"):
            self.assertIn(needed, body, needed)
        self.assertRegex(body, r"padding:\.2rem 0\b")                                  # no block padding beyond a hair
        self.assertIn("min-inline-size:0", body)
        self.assertIn("overflow-wrap:anywhere", body)

    def test_the_high_contrast_rule_is_beaten_by_specificity_not_by_order(self) -> None:
        contrast = re.search(r"@media \(prefers-contrast:more\),\(forced-colors:active\)\{([^@]*)\}", self.css)
        self.assertIsNotNone(contrast)
        self.assertIn(".item{border:1px solid currentColor", contrast.group(1))  # type: ignore[union-attr]
        # `details.tech .item` (two classes' worth of weight) outranks `.item` whatever the order, and its own rule says border:0
        self.assertIn("border:0", self.rule())


if __name__ == "__main__":
    unittest.main()
