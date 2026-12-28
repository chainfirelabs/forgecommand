"""FC-20.6 (D-058): the Admin page's "Skills and tool connections" card, the Work page's project section and the "Skills given to this step" disclosure, run under node.

The page decides nothing: every action is the intent the command line already sends, previewed by the controller, confirmed here and judged again by the controller (see
test_capability_views for what the server refuses).  Here the pages are checked to say everything in words, to offer an action only when the controller says the reader may, to send each
action through preview, confirmation and the digest (a changed digest is reviewed again; a blocked preview cannot be confirmed), to leave adding a skill and setting a program to the
workstation, and never to build anything from markup.  Without node the scenarios skip.
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand.intents import IntentForbidden
from forgecommand.registry_intents import REGISTRY_INTENTS
from forgecommand.settings_store import MCP_CONNECTIONS, SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.account_world import SharingWorld
from tests.script_rules import page_script
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.intent_world import REPOSITORY
from tests.test_info_toggles import STATIC_NODE
from tests.test_registry_rights import OWNER, RightsWorld
from tests.test_request_pages import DASHBOARD_SCENARIO, FAKE_DOM, TEMPLATES, parse
from tests.test_skill_cli import SKILL_MD


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def read(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


# ======================================================================================================= the Admin card
CAPS_NODE = ADMIN_NODE + r"""
const POSTED=[];
const ASSIGN=(subject,kind,id,target,effect,words)=>({subject:subject,kind:kind,id:id,target:target,effect:effect,words:words});
const A1=ASSIGN('skill:dep-skill','skill','dep-skill','role:reviewer','allow','Allowed for the role reviewer');
const A2=ASSIGN('mcp:dep-tools','mcp','dep-tools','deployment','deny','Denied for the whole deployment');
const CAPS={schema_version:'1.0',version:7,readable:true,problem:null,max_items:64,max_assignments:400,
  skills:[
    {id:'dep-skill',name:'Dep',status:'enabled',scope:'deployment',scope_words:'the whole deployment',version:'1.0',package:'030c9bc6b902',adapter_kinds:['example-adapter'],declared_tools:['tool-a'],declared_executables:['prog-a'],origin:'imported-file',
     check:{state:'passed',words:'passed for 1 kind of agent tool',verdicts:[{adapter_kind:'example-adapter',verdict:'PASS',stale:false,checked_at:'2026-10-19T10:00:00+00:00',failure_count:0,failures:[],warning_count:1}]},assignments:[A1]},
    {id:'proj-skill',name:'Proj',status:'registered',scope:'project:example/forgecommand',scope_words:'the project example/forgecommand',version:'',package:'030c9bc6b902',adapter_kinds:[],declared_tools:[],declared_executables:[],origin:'imported-file',
     check:{state:'failed',words:'failed for 1 of 1 kind of agent tool: SKILL.md has no name line.',verdicts:[{adapter_kind:'example-adapter',verdict:'FAIL',stale:false,checked_at:'2026-10-19T10:00:00+00:00',failure_count:4,failures:['SKILL.md has no name line.','Second problem.','Third problem.'],warning_count:0}]},assignments:[]},
    {id:'new-skill',name:'New',status:'registered',scope:'deployment',scope_words:'the whole deployment',version:'',package:'030c9bc6b902',adapter_kinds:[],declared_tools:[],declared_executables:[],origin:'imported-file',
     check:{state:'not_checked',words:'not checked yet',verdicts:[]},assignments:[]}],
  connections:[
    {id:'dep-tools',name:'Dep tools',status:'enabled',scope:'deployment',scope_words:'the whole deployment',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:true,declared_count:0,
     health:{state:'ok',words:'reachable: it lists 3 tools; none are declared yet',checked_at:'2026-10-19T10:00:00+00:00',tool_count:3,declared_count:0,changed_since_declared:false},assignments:[A2]},
    {id:'down-tools',name:'Down tools',status:'registered',scope:'project:example/forgecommand',scope_words:'the project example/forgecommand',kind:'external-http',kind_words:'reached at a web address',host:'down.example.test:8443',has_key:false,declared_count:2,
     health:{state:'failed',words:'could not reach: the address did not answer',checked_at:'2026-10-19T10:00:00+00:00',tool_count:null,declared_count:2,changed_since_declared:false},assignments:[]},
    {id:'moved-tools',name:'Moved tools',status:'enabled',scope:'deployment',scope_words:'the whole deployment',kind:'external-http',kind_words:'reached at a web address',host:'moved.example.test',has_key:false,declared_count:2,
     health:{state:'changed',words:'tool list changed since it was declared: it now lists 3 tools and 2 were declared',checked_at:'2026-10-19T10:00:00+00:00',tool_count:3,declared_count:2,changed_since_declared:true},assignments:[]},
    {id:'started-tools',name:'Started',status:'registered',scope:'deployment',scope_words:'the whole deployment',kind:'managed-stdio',kind_words:'started by the controller',host:null,has_key:false,declared_count:0,
     health:{state:'not_checked',words:'not checked yet',checked_at:null,tool_count:null,declared_count:0,changed_since_declared:false},assignments:[]}],
  assignments:[A1,A2],
  workstation:{skill_words:'Adding a skill means handing the controller a folder of instruction files from this machine, so it is done at the workstation command line, not from this page. Add --plan to see what it would do first.',
    skill_command:'forgecommand skill add ./example-skill --id example-skill --name "Example skill" --plan',
    program_words:'The program a tool server runs decides what the controller starts, so it is set only at the workstation command line, with the program after --. From this page you can add a tool connection that is reached at a web address.',
    program_command:'forgecommand mcp add --id example-tools --name "Example tools" --kind managed-stdio --plan -- example-program --stdio'}};
const KEYS={entry:{available:false,note:'Keys are added at the workstation.'},keys:[{name:'tools-key',source:'encrypted',hosts:['tools.example.test'],status:'ok',status_words:'ok',users:[],version:'e1',expires_on:null}]};
const WITHCAPS=(caps,extra)=>Object.assign({},OVERVIEW,{capabilities:caps,keys:KEYS},extra||{});
let digestCounter=0;
const CAPROUTES=(overview,extra)=>Object.assign({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':()=>overview,
  '/api/v1/admin/preview':(url)=>{const d=decodeURIComponent(url);const type=d.match(/type=([^&]+)/)[1];return PREVIEW('Preview of '+type,['It would '+type],{});},
  '/api/v1/intents':(url,method,body)=>{POSTED.push(body);return response(200,{outcome:'SUCCEEDED',result:{}});}},extra||{});
const cardOf=title=>all(E('capabilities'),n=>n.className==='item'&&all(n,x=>x.tag==='h3').length>0&&all(n,x=>x.tag==='h3')[0].textContent===title)[0];      /* (FC-31.6f3: the heading is the name alone) */
const labelsOf=title=>buttons(cardOf(title)).map(b=>b.textContent);
const previews=()=>log.filter(c=>c.url.startsWith('/api/v1/admin/preview')).map(c=>{const d=decodeURIComponent(c.url);return {type:d.match(/type=([^&]+)/)[1],target:d.match(/target=([^&]+)/)[1],params:JSON.parse(d.slice(d.indexOf('params=')+7))};});
"""


class AdminCardTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, CAPS_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_card_lists_the_registry_its_checks_its_health_and_its_assignments_in_words(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          out.text=said_('capabilities');out.sections=E('admin-sections').hidden;out.add=E('capabilities-add-connection').hidden;
          out.dep=cardOf('Dep').textContent;out.proj=cardOf('Proj').textContent;out.fresh=cardOf('New').textContent;
          out.tools=cardOf('Dep tools').textContent;out.down=cardOf('Down tools').textContent;out.moved=cardOf('Moved tools').textContent;out.started=cardOf('Started').textContent;
          out.all=cardOf('All assignments').textContent;
        """)
        self.assertFalse(seen["sections"])
        self.assertFalse(seen["add"])
        self.assertIn("Skill · enabled · for the whole deployment · version 1.0", seen["dep"])
        self.assertNotIn("package 030c9bc6b902", seen["dep"])                                    # (FC-31.6f3: behind Technical details)
        self.assertIn("Skill iddep-skill", seen["dep"])
        self.assertIn("Package030c9bc6b902", seen["dep"])
        self.assertIn("for the agent tools: example-adapter · says it uses tools: tool-a · says it uses programs: prog-a (declarations only: they grant nothing)", seen["dep"])
        self.assertIn("Checks: passed for 1 kind of agent tool", seen["dep"])
        self.assertIn("For the agent tool example-adapter: passed", seen["dep"])
        self.assertIn("1 warning", seen["dep"])
        self.assertIn("Allowed for the role reviewer", seen["dep"])
        self.assertIn("Skill · registered, not enabled · for the project example/forgecommand", seen["proj"])
        self.assertIn("Checks: failed for 1 of 1 kind of agent tool: SKILL.md has no name line.", seen["proj"])
        self.assertIn("Problem: SKILL.md has no name line.", seen["proj"])
        self.assertIn("Problem: Third problem.", seen["proj"])
        self.assertIn("And 1 more.", seen["proj"])                                                # four failures, three shown
        self.assertIn("Not assigned to anyone yet, so no step is given it.", seen["proj"])
        self.assertIn("Checks: not checked yet", seen["fresh"])
        self.assertIn("Tool connection · enabled · reached at a web address at tools.example.test · for the whole deployment", seen["tools"])
        self.assertIn("It names a stored key (the key is never shown here).", seen["tools"])
        self.assertIn("Health: reachable: it lists 3 tools; none are declared yet", seen["tools"])
        self.assertIn("Denied for the whole deployment", seen["tools"])
        self.assertIn("at down.example.test:8443", seen["down"])
        self.assertIn("It names no stored key.", seen["down"])
        self.assertIn("Health: could not reach: the address did not answer", seen["down"])
        self.assertIn("2 tools are declared (names only; they grant nothing).", seen["down"])
        self.assertIn("Health: tool list changed since it was declared", seen["moved"])
        self.assertIn("started by the controller", seen["started"])
        self.assertIn("Health: not checked yet", seen["started"])
        self.assertNotIn(" at null", seen["started"])
        self.assertIn("Skill Dep: Allowed for the role reviewer", seen["all"])
        self.assertIn("Tool connection Dep tools: Denied for the whole deployment", seen["all"])
        self.assertNotIn("https://", seen["text"] + seen["dep"] + seen["tools"])

    def test_adding_a_skill_and_setting_a_program_are_left_to_the_workstation_and_the_card_shows_the_command(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          const where=cardOf('Adding a skill, and setting a program');
          out.where=where.textContent;out.buttons=buttons(where).map(b=>b.textContent);
          out.addButtons=buttons(E('card-capabilities-body')||E('capabilities')).map(b=>b.textContent).filter(t=>/skill/i.test(t)&&/add/i.test(t));
        """)
        self.assertIn("so it is done at the workstation command line, not from this page", seen["where"])
        self.assertIn("For example: forgecommand skill add ./example-skill --id example-skill --name \"Example skill\" --plan", seen["where"])
        self.assertIn("it is set only at the workstation command line, with the program after --", seen["where"])
        self.assertIn("For example: forgecommand mcp add --id example-tools --name \"Example tools\" --kind managed-stdio --plan -- example-program --stdio", seen["where"])
        self.assertEqual([], seen["buttons"])
        self.assertEqual([], seen["addButtons"])                                                  # there is no way to add a skill or set a program from the page

    def test_the_actions_offered_follow_the_status_the_kind_and_the_health(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          for(const [id,title] of [['dep','Dep'],['proj','Proj'],['depTools','Dep tools'],['down','Down tools'],['moved','Moved tools'],['started','Started']])out[id]=labelsOf(title);
        """)
        self.assertEqual(["Unassign", "Disable", "Check", "Assign", "Remove"], seen["dep"])
        self.assertEqual(["Enable", "Check", "Assign", "Remove"], seen["proj"])
        self.assertEqual(["Unassign", "Disable", "Probe", "Accept the tools", "Assign", "Remove"], seen["depTools"])    # a successful probe with nothing declared yet
        self.assertEqual(["Enable", "Probe", "Mark read-only tools", "Assign", "Remove"], seen["down"])                    # nothing to accept (the last probe failed); its 2 accepted tools can still be marked (PX-8a2)
        self.assertEqual(["Disable", "Probe", "Accept the tools", "Mark read-only tools", "Assign", "Remove"], seen["moved"])                    # the list changed since it was declared
        self.assertEqual(["Enable", "Probe", "Assign", "Remove"], seen["started"])                                       # a started program is probed in its sandbox, like an address

    def test_every_action_goes_through_the_preview_the_confirmation_and_the_digest(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          const steps=[['Dep','Disable'],['Proj','Enable'],['Dep','Check'],['Dep','Remove'],['Dep','Unassign'],
            ['Dep tools','Disable'],['Dep tools','Probe'],['Dep tools','Accept the tools'],['Dep tools','Remove'],['Dep tools','Unassign']];
          out.steps=[];
          for(const [title,label] of steps){
            const before=POSTED.length;
            labelled(cardOf(title),label).click();await sleep(70);
            const shown={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:E('admin-confirm').disabled};
            E('admin-confirm').click();await sleep(130);
            out.steps.push({title:title,label:label,shown:shown,posted:POSTED.length-before,message:said_('admin-message')});
          }
          out.previews=previews();out.posts=POSTED.map(p=>({intent:p.intent_type,target:p.target,params:p.params,digest:p.precondition_digest,key:p.idempotency_key}));
        """)
        wanted = [("skills.change", "dep-skill", {"status": "disabled"}), ("skills.change", "proj-skill", {"status": "enabled"}), ("skills.validate", "dep-skill", {}),
                  ("skills.remove", "dep-skill", {}), ("skills.unassign", "dep-skill", {"to": "role:reviewer"}), ("mcp.change", "dep-tools", {"status": "disabled"}),
                  ("mcp.probe", "dep-tools", {}), ("mcp.change", "dep-tools", {"accept_tools": True}), ("mcp.remove", "dep-tools", {}), ("mcp.unassign", "dep-tools", {"to": "deployment"})]
        self.assertEqual(len(wanted), len(seen["previews"]))
        self.assertEqual(len(wanted), len(seen["posts"]))
        for (intent, target, params), preview, post in zip(wanted, seen["previews"], seen["posts"]):
            with self.subTest(intent=intent, target=target, params=params):
                self.assertEqual((intent, target, {"based_on": 7, **params}), (preview["type"], preview["target"], preview["params"]))      # the preview asks about exactly what will be sent
                self.assertEqual((intent, target, {"based_on": 7, **params}, "f" * 64), (post["intent"], post["target"], post["params"], post["digest"]))
                self.assertTrue(post["key"].startswith("ui-key-"))
        for step in seen["steps"]:
            self.assertEqual((1, False), (step["posted"], step["shown"]["confirm"]), step)
            self.assertIn("Preview of ", step["shown"]["title"] + step["shown"]["body"])
        self.assertEqual(len({post["key"] for post in seen["posts"]}), len(seen["posts"]))                                                  # each action has its own idempotency key
        self.assertEqual("The assignment was taken away.", seen["steps"][-1]["message"])

    def test_assigning_asks_for_who_and_for_allow_or_deny_and_sends_the_target_in_the_controllers_form(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          labelled(cardOf('Proj'),'Assign').click();await sleep(40);
          out.fields=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select').map(n=>n.id);out.labelled=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.htmlFor);
          out.defaults=[field('admin-field-kind').value,field('admin-field-effect').value];
          field('admin-field-kind').value='role';field('admin-field-value').value='';
          E('admin-review').click();await sleep(60);
          out.missing={error:said_('admin-sheet-error'),previews:previews().length,disabled:E('admin-confirm').disabled};
          field('admin-field-value').value='reviewer';field('admin-field-effect').value='deny';
          E('admin-review').click();await sleep(80);
          E('admin-confirm').click();await sleep(130);
          out.sent=POSTED.map(p=>({intent:p.intent_type,target:p.target,params:p.params}));
          labelled(cardOf('Dep tools'),'Assign').click();await sleep(40);
          field('admin-field-kind').value='deployment';
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          out.whole=POSTED[POSTED.length-1];
        """)
        self.assertEqual(["admin-field-kind", "admin-field-value", "admin-field-effect"], seen["fields"])
        self.assertEqual(seen["fields"], seen["labelled"])
        self.assertEqual(["project", "allow"], seen["defaults"])                                      # a project's skill defaults to its own project; allow is the default
        self.assertIn("Say which role it is for.", seen["missing"]["error"])
        self.assertEqual((0, True), (seen["missing"]["previews"], seen["missing"]["disabled"]))
        self.assertEqual([{"intent": "skills.assign", "target": "proj-skill", "params": {"based_on": 7, "to": "role:reviewer", "effect": "deny"}}], seen["sent"])
        self.assertEqual(("mcp.assign", "dep-tools", {"based_on": 7, "to": "deployment", "effect": "allow"}), (seen["whole"]["intent_type"], seen["whole"]["target"], seen["whole"]["params"]))

    def test_a_projects_own_skill_is_assigned_to_its_own_project_without_typing_it(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          labelled(cardOf('Proj'),'Assign').click();await sleep(40);
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          out.sent=POSTED.map(p=>({intent:p.intent_type,target:p.target,params:p.params}));
          labelled(cardOf('Dep'),'Assign').click();await sleep(40);
          field('admin-field-kind').value='project';
          E('admin-review').click();await sleep(60);
          out.deployment={error:said_('admin-sheet-error'),posts:POSTED.length};
        """)
        self.assertEqual([{"intent": "skills.assign", "target": "proj-skill", "params": {"based_on": 7, "to": "project:example/forgecommand", "effect": "allow"}}], seen["sent"])
        self.assertIn("Say which project it is for.", seen["deployment"]["error"])           # a deployment-wide skill has no project of its own to default to
        self.assertEqual(1, seen["deployment"]["posts"])

    def test_a_change_that_moved_since_the_preview_is_reviewed_again_with_the_new_digest(self) -> None:
        seen = self.scenario("""
          let preview=0,sent=0;
          boot(CAPROUTES(WITHCAPS(CAPS),{
            '/api/v1/admin/preview':(url)=>{preview+=1;return Object.assign(PREVIEW('Disable Dep',['Status: enabled → disabled']),{precondition_digest:(preview===1?'a':'b').repeat(64)});},
            '/api/v1/intents':(url,method,body)=>{sent+=1;POSTED.push(body);return sent===1?response(412,{error:'precondition_failed',message:'changed since this request was prepared'}):response(200,{outcome:'SUCCEEDED',result:{}});}}));
          await sleep(150);
          labelled(cardOf('Dep'),'Disable').click();await sleep(70);
          E('admin-confirm').click();await sleep(250);
          out.afterRefusal={error:said_('admin-sheet-error'),open:!E('admin-sheet').hidden,confirmDisabled:E('admin-confirm').disabled,previews:preview,posts:POSTED.length};
          E('admin-confirm').click();await sleep(150);
          out.after={open:!E('admin-sheet').hidden,digests:POSTED.map(p=>p.precondition_digest),keys:POSTED.map(p=>p.idempotency_key),message:said_('admin-message')};
        """)
        self.assertIn("This changed since you looked; review it again.", seen["afterRefusal"]["error"])
        self.assertTrue(seen["afterRefusal"]["open"])
        self.assertFalse(seen["afterRefusal"]["confirmDisabled"])
        self.assertEqual((2, 1), (seen["afterRefusal"]["previews"], seen["afterRefusal"]["posts"]))        # it read the preview again, and sent nothing more yet
        self.assertEqual(["a" * 64, "b" * 64], seen["after"]["digests"])                                  # the second send is bound to the new preview
        self.assertNotEqual(seen["after"]["keys"][0], seen["after"]["keys"][1])
        self.assertFalse(seen["after"]["open"])
        self.assertEqual("The skill is disabled.", seen["after"]["message"])

    def test_a_blocked_preview_is_shown_and_cannot_be_confirmed(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS),{'/api/v1/admin/preview':()=>PREVIEW('Remove Dep',['Remove the skill'],{blocked:'It is still assigned: unassign it first (forgecommand skill unassign dep-skill --to role:reviewer).'})}));
          await sleep(150);
          labelled(cardOf('Dep'),'Remove').click();await sleep(80);
          out.body=said_('admin-sheet-body');out.disabled=E('admin-confirm').disabled;
          E('admin-confirm').click();await sleep(80);
          out.posts=POSTED.length;
        """)
        self.assertIn("This cannot be done: It is still assigned: unassign it first", seen["body"])
        self.assertTrue(seen["disabled"])
        self.assertEqual(0, seen["posts"])

    def test_a_refusal_from_the_controller_is_shown_in_its_words_and_nothing_is_sent(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS),{'/api/v1/admin/preview':()=>response(403,{error:'forbidden',message:'This skill or tool-server connection is for the whole deployment, or names a stored key, so only an administrator can change it.'})}));
          await sleep(150);
          labelled(cardOf('Dep'),'Disable').click();await sleep(80);
          out.error=said_('admin-sheet-error');out.disabled=E('admin-confirm').disabled;out.posts=POSTED.length;
        """)
        self.assertIn("only an administrator can change it", seen["error"])
        self.assertTrue(seen["disabled"])
        self.assertEqual(0, seen["posts"])

    def test_a_web_address_connection_is_added_through_the_same_flow_and_a_program_cannot_be(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
          E('capabilities-add-connection').click();await sleep(40);
          out.fields=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select').map(n=>n.id);out.labelled=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.htmlFor);
          out.scopes=all(E('admin-fields'),n=>n.tag==='option').map(n=>n.value);
          E('admin-review').click();await sleep(40);
          out.empty={error:said_('admin-sheet-error'),previews:previews().length};
          field('admin-field-id').value='new-tools';field('admin-field-name').value='New tools';field('admin-field-url').value='https://tools.example.test/new';
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          field('admin-field-id');
          E('capabilities-add-connection').click();await sleep(40);
          field('admin-field-id').value='keyed-tools';field('admin-field-name').value='Keyed tools';field('admin-field-url').value='https://tools.example.test/keyed';
          field('admin-field-scope').value='project:example/forgecommand';field('admin-field-auth_key').value='tools-key';
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          out.sent=POSTED.map(p=>({intent:p.intent_type,target:p.target,params:p.params}));out.message=said_('admin-message');
        """)
        self.assertEqual(["admin-field-id", "admin-field-name", "admin-field-url", "admin-field-scope", "admin-field-auth_key"], seen["fields"])
        self.assertEqual(seen["fields"], seen["labelled"])
        self.assertEqual(["deployment", "project:acme/second", "project:example/forgecommand", "", "tools-key"], seen["scopes"])
        self.assertIn("Give it a short name, a name people use and its web address.", seen["empty"]["error"])
        self.assertEqual(0, seen["empty"]["previews"])
        self.assertEqual([
            {"intent": "mcp.add", "target": "new-tools", "params": {"based_on": 7, "name": "New tools", "kind": "external-http", "url": "https://tools.example.test/new", "scope": "deployment"}},
            {"intent": "mcp.add", "target": "keyed-tools", "params": {"based_on": 7, "name": "Keyed tools", "kind": "external-http", "url": "https://tools.example.test/keyed",
                                                                       "scope": "project:example/forgecommand", "auth_key": "tools-key"}}], seen["sent"])
        for sent in seen["sent"]:
            self.assertNotIn("command", sent["params"])                                            # a program is never sent from the page
        self.assertEqual("The connection is added as registered, not enabled. Nothing was contacted.", seen["message"])

    def test_a_reader_without_an_admin_session_sees_why_and_none_of_the_card(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION({available:false,reason:'Only an administrator can use the admin page, and team-reviewer is an operator.',session:null}),
            '/api/v1/admin/overview':()=>WITHCAPS(CAPS)});
          await sleep(120);
          out.text=said_('session-text');out.sections=E('admin-sections').hidden;out.card=E('capabilities').textContent;out.asked=log.map(c=>c.url);
        """)
        self.assertIn("Only an administrator can use the admin page", seen["text"])
        self.assertTrue(seen["sections"])
        self.assertNotIn("Dep", seen["card"])
        self.assertFalse(any("/overview" in url for url in seen["asked"]))

    def test_the_emergency_administrator_sees_the_lists_but_is_offered_no_change(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':{schema_version:'1.0',emergency:{set_up:true,spent:false}},
            '/api/v1/admin/emergency/sign-in':response(200,{session:'S'.repeat(43),idle_limit_seconds:900}),'/api/v1/admin/overview':()=>WITHCAPS(CAPS,{mode:'emergency'})});
          await sleep(80);
          E('emergency-input').value='ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567';
          trigger(E('emergency-form'),'submit');await sleep(150);
          out.buttons=buttons(E('capabilities')).map(b=>b.textContent);out.add=E('capabilities-add-connection').hidden;out.text=said_('capabilities');
        """)
        self.assertEqual([], seen["buttons"])
        self.assertTrue(seen["add"])
        self.assertIn("Dep tools", seen["text"])
        self.assertIn("The emergency administrator cannot change skills or tool connections.", seen["text"])
        self.assertIn("forgecommand skill, forgecommand mcp", seen["text"])

    def test_settings_that_cannot_be_read_show_why_and_offer_nothing(self) -> None:
        seen = self.scenario("""
          const broken={schema_version:'1.0',version:0,readable:false,problem:'The stored settings are damaged.',skills:[],connections:[],assignments:[],workstation:CAPS.workstation};
          boot(CAPROUTES(WITHCAPS(broken)));await sleep(150);
          out.text=said_('capabilities');out.add=E('capabilities-add-connection').hidden;out.buttons=buttons(E('capabilities')).map(b=>b.textContent);
        """)
        self.assertIn("The stored settings are damaged.", seen["text"])
        self.assertIn("The stored settings could not be read.", seen["text"])
        self.assertTrue(seen["add"])
        self.assertEqual([], seen["buttons"])
        self.assertNotIn("There are no skills yet.", seen["text"])

    def test_an_overview_without_the_part_says_it_is_not_available(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(Object.assign({},OVERVIEW)));await sleep(150);
          out.text=said_('capabilities');out.add=E('capabilities-add-connection').hidden;
        """)
        self.assertIn("The skills and tool connections are not available.", seen["text"])
        self.assertTrue(seen["add"])

    def test_the_text_of_the_card_is_set_as_text_and_never_as_markup(self) -> None:
        seen = self.scenario("""
          const hostile=JSON.parse(JSON.stringify(CAPS));hostile.skills[0].name='<b>Bold</b> & <img src=x onerror=alert(1)>';hostile.connections[0].health.words='<script>alert(1)</script>';
          boot(CAPROUTES(WITHCAPS(hostile)));await sleep(150);
          out.text=said_('capabilities');out.tags=all(E('capabilities'),n=>['b','img','script'].includes(n.tag)).length;
        """)
        self.assertIn("<b>Bold</b> & <img src=x onerror=alert(1)>", seen["text"])
        self.assertIn("<script>alert(1)</script>", seen["text"])
        self.assertEqual(0, seen["tags"])


class AdminInfoToggleTests(unittest.TestCase):
    def test_the_explanation_of_the_card_is_in_its_about_fold_with_no_information_button(self) -> None:
        # issue row 90: the fold says what the things are
        marker = "new Function('document','window','fetch'"
        head, _, tail = CAPS_NODE.rpartition(marker)
        patched = head + "loadTheme(w);" + marker + tail
        self.assertNotEqual(CAPS_NODE, patched)
        scenario = "const THEME=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n" + patched + STATIC_NODE.split("const lookup", 1)[0].replace(FAKE_DOM, "") + """
          function loadTheme(window){new Function('document','window',fs.readFileSync(THEME,'utf8'))(doc,window);}
          (async()=>{const out={};
            boot(CAPROUTES(WITHCAPS(CAPS)));await sleep(150);
            out.count=all(E('capabilities'),n=>(' '+n.className+' ').includes(' info-toggle ')).length;
            out.text=E('capabilities').textContent;
            console.log(JSON.stringify(out));process.exit(0);
          })();
        """
        seen = run_node(self, scenario, "admin.js")
        self.assertEqual(0, seen["count"])
        self.assertIn("About Skills and Tools", seen["text"])
        self.assertIn("A skill is a folder of instructions that a step may be given to read.", seen["text"])
        self.assertIn("A tool connection is loaded for a step only when it lists a tool that can be called", seen["text"])


# ======================================================================================================= the Work page
WORK_PRELUDE = DASHBOARD_SCENARIO.split("(async()=>{")[0] + r"""
const calls=[];
function run2(file,pathname,routes,extra){
  const source=fs.readFileSync(file,'utf8');
  const fetchImpl=async(url,options)=>{
    const body=options&&options.body?JSON.parse(options.body):null;
    calls.push({url:url,method:(options&&options.method)||'GET',body:body});
    if(options&&options.method==='POST'){posts.push(body);const handler=routes['POST '+body.intent_type];const made=handler?handler(body):null;return made&&made.json?made:response(200,{outcome:'SUCCEEDED',result:{}});}
    const key=Object.keys(routes).find(k=>!k.startsWith('POST ')&&(url===k||url.startsWith(k)));
    if(!key)return response(404,{message:'no route '+url});
    const value=routes[key];const made=typeof value==='function'?value(url):value;
    return made&&made.json?made:response(200,made);};
  const w=win(pathname);if(extra)extra(w);
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,w,fetchImpl,setTimeout,clearTimeout);
}
const gather=ids_=>{const out={};ids_.forEach(id=>{out[id]=ids[id].textContent;});return out;};
const SKILL_P={id:'proj-skill',name:'Proj',status:'registered',scope:'project:example/forgecommand',scope_words:'the project example/forgecommand',version:'2',package:'030c9bc6b902',adapter_kinds:[],declared_tools:[],declared_executables:[],origin:'imported-file',
  check:{state:'failed',words:'failed for 1 of 1 kind of agent tool: SKILL.md has no name line.',verdicts:[{adapter_kind:'example-adapter',verdict:'FAIL',stale:false,checked_at:'t',failure_count:1,failures:['SKILL.md has no name line.'],warning_count:0}]},
  assignments:[{subject:'skill:proj-skill',kind:'skill',id:'proj-skill',target:'role:reviewer',effect:'allow',words:'Allowed for the role reviewer'}]};
const CONN_P={id:'proj-tools',name:'Proj tools',status:'enabled',scope:'project:example/forgecommand',scope_words:'the project example/forgecommand',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:false,declared_count:0,
  health:{state:'ok',words:'reachable: it lists 2 tools; none are declared yet',checked_at:'t',tool_count:2,declared_count:0,changed_since_declared:false},assignments:[]};
const CONN_K={id:'keyed-tools',name:'Keyed tools',status:'registered',scope:'project:example/forgecommand',scope_words:'the project example/forgecommand',kind:'external-http',kind_words:'reached at a web address',host:'keyed.example.test',has_key:true,declared_count:0,
  health:{state:'not_checked',words:'not checked yet',checked_at:null,tool_count:null,declared_count:0,changed_since_declared:false},assignments:[]};
const SKILL_S={id:'second-skill',name:'Second',status:'enabled',scope:'project:acme/second',scope_words:'the project acme/second',version:'',package:'030c9bc6b902',adapter_kinds:[],declared_tools:[],declared_executables:[],origin:'imported-file',
  check:{state:'passed',words:'passed for 1 kind of agent tool',verdicts:[]},assignments:[]};
const PROJECTS=(extra)=>Object.assign({schema_version:'1.0',version:7,readable:true,problem:null,projects:[
  {project:'example/forgecommand',editable:true,skills:[SKILL_P],connections:[CONN_P,CONN_K]},{project:'acme/second',editable:false,skills:[SKILL_S],connections:[]}]},extra||{});
const SESSION_ACT=(extra)=>Object.assign({principal_id:'phone',scopes:['read'],actions:['work.submit','work.confirm','work.discard','request.cancel','request.switch_kind','task.cancel','task.approve'],admin:false},extra||{});
const WORKROUTES=(extra)=>Object.assign({},routes,{'/api/v1/session':SESSION_ACT(),'/api/v1/capabilities/projects':PROJECTS(),
  '/api/v1/admin/preview':(url)=>{const d=decodeURIComponent(url);return {preview:{title:'Preview of '+d.match(/type=([^&]+)/)[1],changes:['It would change something.'],warnings:['Take note of this.'],blocked:null,confirm_label:'Confirm it'},precondition_digest:'d'.repeat(64)};}},extra||{});
const previewsOf=()=>calls.filter(c=>c.url.startsWith('/api/v1/admin/preview')).map(c=>{const d=decodeURIComponent(c.url);return {type:d.match(/type=([^&]+)/)[1],target:d.match(/target=([^&]+)/)[1],params:JSON.parse(d.slice(d.indexOf('params=')+7))};});
const itemOf=title=>all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.startsWith(title))[0];
const itemLabels=title=>buttons(itemOf(title)).map(b=>b.textContent);
const titleOf=()=>doc.getElementById('sheet-title').textContent;
const projectSelect=()=>all(ids['project-capability-list'],n=>n.tag==='select')[0];
"""


KEYED_WORDS = "It names a stored key. Changing it here needs an operator or administrator account with the edit level on this project."
SESSION_WORDS = "To change a skill, or a tool connection that names no stored key, start an admin session on the Admin page, then select Refresh."


def admin_session_read(active: bool, available: bool = True, reason: str | None = None) -> dict:
    """The parts of the controller's session read for an administrator account (the shape ``IntentService.session`` sends)."""
    live = {"active": True, "idle_seconds_left": 900, "idle_limit_seconds": 900, "account": "Alex"} if active else None
    return {"admin": True, "accounts_in_use": True, "account": {"name": "Alex", "role": "admin", "state": "active"}, "skills_page": {"available": True},
            "admin_page": {"available": available, "reason": reason, "needs_session": True, "session": live, "emergency": False}}


ADMIN_IN_SESSION, ADMIN_NO_SESSION = admin_session_read(True), admin_session_read(False)


DEVICE_WORDS = "You can see these but not change them: this device is read-only. To change them, use a full device of your account."


PROJECTS_KEYED_ONLY ="PROJECTS({projects:[{project:'example/forgecommand',editable:true,skills:[],connections:[CONN_K]}]})"


class WorkSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, WORK_PRELUDE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "dashboard.js")

    def test_an_editor_sees_the_projects_items_with_their_actions_and_a_reader_sees_them_without(self) -> None:
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES());await sleep(250);
          const section=ids['project-capabilities'];
          out.visible=!section.hidden;out.options=all(ids['project-capability-list'],n=>n.tag==='option').map(n=>n.textContent);out.selected=projectSelect().value;
          out.note=ids['project-capability-list'].textContent;
          out.skill=itemOf('Skill').textContent;out.skillLabels=buttons(itemOf('Skill')).map(b=>b.textContent);
          out.tool=itemOf('Tool connection').textContent;out.toolLabels=buttons(itemOf('Tool connection')).map(b=>b.textContent);
          const select=projectSelect();select.value='acme/second';(select.listeners.change||[]).forEach(f=>f());
          out.second={text:ids['project-capability-list'].textContent,buttons:buttons(ids['project-capability-list']).map(b=>b.textContent)};
          out.asked=calls.filter(c=>c.url.includes('capabilities')).map(c=>c.url);
        """)
        self.assertTrue(seen["visible"])
        self.assertEqual(["example/forgecommand: 3 items", "acme/second: 1 item (view only)"], seen["options"])
        self.assertEqual("example/forgecommand", seen["selected"])
        self.assertIn("You can change these: you have the edit level on example/forgecommand.", seen["note"])
        self.assertIn("Proj (proj-skill)", seen["skill"])
        self.assertIn("registered, not enabled · version 2", seen["skill"])
        self.assertIn("Checks: failed for 1 of 1 kind of agent tool: SKILL.md has no name line.", seen["skill"])
        self.assertIn("Problem: SKILL.md has no name line.", seen["skill"])
        self.assertIn("Allowed for the role reviewer", seen["skill"])
        self.assertEqual(["Unassign", "Enable", "Check", "Assign…", "Remove"], seen["skillLabels"])
        self.assertIn("reached at a web address at tools.example.test", seen["tool"])
        self.assertIn("Health: reachable: it lists 2 tools; none are declared yet", seen["tool"])
        self.assertIn("Not assigned to anyone yet, so no step is given it.", seen["tool"])
        self.assertEqual(["Disable", "Probe", "Accept the tools", "Assign…", "Remove"], seen["toolLabels"])
        self.assertIn("You can see these but not change them. Changing them needs the edit level on acme/second, or an administrator.", seen["second"]["text"])
        self.assertIn("Second (second-skill)", seen["second"]["text"])
        self.assertEqual([], seen["second"]["buttons"])
        self.assertEqual(["/api/v1/capabilities?limit=50", "/api/v1/capabilities/projects", "/api/v1/capabilities/deployment"], seen["asked"])      # HO-RUN-12: the Work page reads the model list once for its default risk. FC-31.5: each is read once (switching the project reads nothing more); the second is the registry the start view's + menu draws from, read as a project reads it

    def test_a_connection_that_names_a_stored_key_offers_its_actions_to_an_operator_or_administrator_account_with_edit(self) -> None:
        """D-086: a connection that names a stored key is any operator's, and a project's one also needs the edit level on that project.  The skills page flag of the session is how the page
        knows an operator or administrator account (the controller's own test of it is below, in KeyedButtonsAgainstTheControllerTests).  A connection with no key keeps its rule."""
        external = ["Unassign", "Enable", "Probe", "Accept the tools", "Assign…", "Remove"]
        started = ["Unassign", "Disable", "Assign…", "Remove"]          # (a program the controller starts is never probed from this page)
        unkeyed = ["Disable", "Probe", "Accept the tools", "Assign…", "Remove"]
        cases = (
            # who, what the session says, may they edit the project, keyed actions offered, actions on the connection with no key
            ("an operator account with edit", {"admin": False, "accounts_in_use": True, "skills_page": {"available": True}}, True, True, unkeyed),
            ("an administrator account with a live admin session", ADMIN_IN_SESSION, True, True, unkeyed),
            ("an administrator account with no admin session", ADMIN_NO_SESSION, True, True, []),
            ("an operator account without edit", {"admin": False, "accounts_in_use": True, "skills_page": {"available": True}}, False, False, []),
            ("a device with no account", {"admin": False, "accounts_in_use": True, "skills_page": {"available": False}}, True, False, unkeyed),
            ("a session that does not say", {"admin": False}, True, False, unkeyed),
            ("a device before the first account", {"admin": True, "accounts_in_use": False, "skills_page": {"available": False}}, True, False, unkeyed),
            ("the emergency administrator", {"admin": True, "accounts_in_use": True, "skills_page": {"available": False}}, False, False, []),
            ("a device that may not submit work", {"actions": ["request.cancel"], "admin": False, "accounts_in_use": True, "skills_page": {"available": True}}, True, False, []),
        )
        for who, session, editable, keyed, plain in cases:
            with self.subTest(who):
                seen = self.scenario(f"""
                  const health={{state:'ok',words:'reachable: it lists 2 tools; none are declared yet',checked_at:'t',tool_count:2,declared_count:0,changed_since_declared:false}};
                  const entry=id=>[{{subject:'mcp:'+id,kind:'mcp',id:id,target:'role:reviewer',effect:'allow',words:'Allowed for the role reviewer'}}];
                  const outside=Object.assign({{}},CONN_K,{{health:health,assignments:entry('keyed-tools')}});
                  const program=Object.assign({{}},CONN_K,{{id:'program-tools',name:'Program tools',status:'enabled',kind:'managed-stdio',kind_words:'started by the controller',host:null,health:health,assignments:entry('program-tools')}});
                  const plain=Object.assign({{}},CONN_P,{{health:health}});
                  const shown={{project:'example/forgecommand',editable:{json.dumps(editable)},skills:[],connections:[plain,outside,program]}};
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':SESSION_ACT({json.dumps(session)}),'/api/v1/capabilities/projects':PROJECTS({{projects:[shown]}})}}));await sleep(250);
                  const item=id=>all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.includes('('+id+')'))[0];
                  ['proj-tools','keyed-tools','program-tools'].forEach(id=>{{out[id]={{text:item(id).textContent,buttons:buttons(item(id)).map(b=>b.textContent)}};}});
                """)
                self.assertEqual(external if keyed else [], seen["keyed-tools"]["buttons"])
                self.assertEqual(started if keyed else [], seen["program-tools"]["buttons"])
                self.assertEqual(plain, seen["proj-tools"]["buttons"])
                for name in ("keyed-tools", "program-tools"):
                    self.assertIn(KEYED_WORDS, seen[name]["text"])
                    self.assertNotIn("only an administrator", seen[name]["text"])
                self.assertIn("It names no stored key.", seen["proj-tools"]["text"])

    def test_an_administrator_without_a_session_is_told_to_start_one_in_place_of_buttons_the_controller_would_refuse(self) -> None:
        """D-052: a project's item that names no stored key is changed by an administrator account only through a live admin session.  One sentence says so, where the page said "You can change these"."""
        seen = self.scenario(f"""
          run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':SESSION_ACT({json.dumps(ADMIN_NO_SESSION)})}}));await sleep(250);
          out.text=ids['project-capability-list'].textContent;out.skill=buttons(itemOf('Skill')).map(b=>b.textContent);out.tool=buttons(itemOf('Tool connection')).map(b=>b.textContent);
          out.keyed=buttons(all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.includes('(keyed-tools)'))[0]).map(b=>b.textContent);
          const select=projectSelect();select.value='acme/second';(select.listeners.change||[]).forEach(f=>f());out.viewOnly=ids['project-capability-list'].textContent;
        """)
        self.assertEqual([], seen["skill"])
        self.assertEqual([], seen["tool"])
        self.assertEqual(["Enable", "Probe", "Assign…", "Remove"], seen["keyed"])          # (a connection with a stored key needs no session: D-086)
        self.assertEqual(1, seen["text"].count(SESSION_WORDS))
        self.assertNotIn("You can change these", seen["text"])
        self.assertNotIn(SESSION_WORDS, seen["viewOnly"])          # (a project this reader may not edit keeps its own words)
        self.assertIn("You can see these but not change them.", seen["viewOnly"])

    def test_an_administrator_whose_own_rights_give_edit_gets_the_buttons_with_no_session_and_one_without_gets_the_sentence(self) -> None:
        """ECO-D-215: ``own_edit`` is the controller's word that the reader's own rights (owner, or a grant of edit or more) give edit on the project."""
        for own, sentence in ((True, False), (False, True)):
            with self.subTest(own_edit=own):
                seen = self.scenario(f"""
                  const shown={{project:'example/forgecommand',editable:true,own_edit:{json.dumps(own)},skills:[SKILL_P],connections:[CONN_P,CONN_K]}};
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':SESSION_ACT({json.dumps(ADMIN_NO_SESSION)}),'/api/v1/capabilities/projects':PROJECTS({{projects:[shown]}})}}));await sleep(250);
                  out.text=ids['project-capability-list'].textContent;out.skill=buttons(itemOf('Skill')).map(b=>b.textContent);
                  out.tool=buttons(all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.includes('(proj-tools)'))[0]).map(b=>b.textContent);
                  out.keyed=buttons(all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.includes('(keyed-tools)'))[0]).map(b=>b.textContent);
                """)
                self.assertEqual(sentence, SESSION_WORDS in seen["text"], seen["text"])
                self.assertEqual(not sentence, "You can change these: you have the edit level on example/forgecommand." in seen["text"], seen["text"])
                self.assertEqual(["Unassign", "Enable", "Check", "Assign…", "Remove"] if own else [], seen["skill"])
                self.assertEqual(bool(own), bool(seen["tool"]))
                self.assertEqual(["Enable", "Probe", "Assign…", "Remove"], seen["keyed"])          # (a connection with a stored key is unchanged either way: D-086)

    def test_the_sentence_appears_only_where_a_session_is_what_is_missing(self) -> None:
        cannot = "This device does not belong to a person's account, so it cannot use the admin page."
        keyed_only = PROJECTS_KEYED_ONLY
        cases = (
            # who, session, projects read, sentence shown, "You can change these" shown
            ("an administrator with a live session", ADMIN_IN_SESSION, "PROJECTS()", False, True),
            ("an operator", {"admin": False, "accounts_in_use": True, "account": {"name": "Bob", "role": "operator", "state": "active"}}, "PROJECTS()", False, True),
            ("a device before the first account", {"admin": True, "accounts_in_use": False, "account": None}, "PROJECTS()", False, True),
            ("the workstation", {"admin": True, "accounts_in_use": True, "account": None, "admin_page": {"available": True, "needs_session": False, "session": None}}, "PROJECTS()", False, True),
            ("an administrator without a session where every item names a stored key", ADMIN_NO_SESSION, keyed_only, False, True),
            ("an administrator whose device may not submit work", dict(ADMIN_NO_SESSION, actions=["request.cancel"]), "PROJECTS()", False, True),
            ("an administrator whose device cannot start a session", admin_session_read(False, available=False, reason=cannot), "PROJECTS()", False, False),
        )
        for who, session, projects, sentence, can in cases:
            with self.subTest(who):
                seen = self.scenario(f"""
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':SESSION_ACT({json.dumps(session)}),'/api/v1/capabilities/projects':{projects}}}));await sleep(250);
                  out.text=ids['project-capability-list'].textContent;
                """)
                self.assertEqual(sentence, SESSION_WORDS in seen["text"], seen["text"])
                self.assertEqual(can, "You can change these" in seen["text"], seen["text"])
                if who.endswith("cannot start a session"):
                    self.assertIn(cannot, seen["text"])          # (the controller's own reason, never an instruction that cannot be followed)

    def test_a_read_only_device_is_told_the_device_is_the_obstacle_and_not_a_missing_level(self) -> None:
        for role in ("admin", "operator"):
            session = {"scopes": ["read"], "actions": [], "admin": role == "admin", "account": {"name": "Alex", "role": role, "state": "active"}, "skills_page": {"available": True}}
            with self.subTest(role):
                seen = self.scenario(f"""
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':SESSION_ACT({json.dumps(session)}),'/api/v1/capabilities/projects':PROJECTS({{projects:[
                    {{project:'example/forgecommand',editable:false,skills:[SKILL_P],connections:[CONN_P,CONN_K]}}]}})}}));await sleep(250);
                  out.text=ids['project-capability-list'].textContent;out.buttons=[itemOf('Skill'),itemOf('Tool connection')].map(item=>buttons(item).length);
                """)
                self.assertIn(DEVICE_WORDS, seen["text"])
                self.assertNotIn("edit level", seen["text"])
                self.assertNotIn("or an administrator", seen["text"])
                self.assertIn("It names a stored key.", seen["text"])
                self.assertEqual([0, 0], seen["buttons"])

    def test_a_session_that_starts_or_ends_while_the_page_is_open_is_followed_at_the_next_read_of_the_session(self) -> None:
        seen = self.scenario(f"""
          let live=false;
          run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':()=>SESSION_ACT(live?{json.dumps(ADMIN_IN_SESSION)}:{json.dumps(ADMIN_NO_SESSION)})}}));await sleep(250);
          const state=()=>({{buttons:buttons(itemOf('Skill')).map(b=>b.textContent),told:ids['project-capability-list'].textContent.includes({json.dumps(SESSION_WORDS)})}});
          const refresh=async()=>{{(ids.refresh.listeners.click||[]).forEach(f=>f());await sleep(250);}};
          out.before=state();
          live=true;await refresh();out.started=state();
          live=false;await refresh();out.ended=state();
        """)
        self.assertEqual({"buttons": [], "told": True}, seen["before"])
        self.assertEqual({"buttons": ["Unassign", "Enable", "Check", "Assign…", "Remove"], "told": False}, seen["started"])
        self.assertEqual({"buttons": [], "told": True}, seen["ended"])

    def test_a_viewer_with_no_access_a_failure_or_no_acting_rights_gets_no_actions_and_nothing_about_the_project(self) -> None:
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/capabilities/projects':PROJECTS({projects:[]})}));await sleep(250);
          out.none={hidden:ids['project-capabilities'].hidden,text:ids['project-capability-list'].textContent};
        """)
        self.assertTrue(seen["none"]["hidden"])
        self.assertEqual("", seen["none"]["text"])
        for name, override in (("failed", "response(404,{message:'no'})"), ("refused", "response(403,{message:'no'})"), ("unreadable", "PROJECTS({readable:false,projects:[]})"),
                               ("garbled", "{projects:'x'}")):
            with self.subTest(name):
                seen = self.scenario(f"""
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/capabilities/projects':{override}}}));await sleep(250);
                  out.hidden=ids['project-capabilities'].hidden;out.text=ids['project-capability-list'].textContent;out.state=ids.state.textContent;
                """)
                self.assertTrue(seen["hidden"])
                self.assertEqual("", seen["text"])
                self.assertEqual("Work page loaded.", seen["state"])                                  # the rest of the page is unaffected
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/session':{principal_id:'phone',scopes:['read'],actions:[]}}));await sleep(250);
          out.visible=!ids['project-capabilities'].hidden;out.buttons=buttons(ids['project-capability-list']).map(b=>b.textContent);out.note=ids['project-capability-list'].textContent;
        """)
        self.assertTrue(seen["visible"])                                                              # a read-only device still sees the items
        self.assertEqual([], seen["buttons"])                                                         # even when the data says it may edit: the page needs the acting right too
        self.assertIn("You can change these", seen["note"])

    def test_each_action_is_previewed_confirmed_and_sent_with_the_digest_and_a_blocked_one_is_not(self) -> None:
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES());await sleep(250);
          const steps=[['Skill','Enable'],['Skill','Check'],['Skill','Remove'],['Skill','Unassign'],['Tool connection','Disable'],['Tool connection','Probe'],['Tool connection','Accept the tools'],['Tool connection','Remove']];
          out.sheets=[];
          for(const [kind,label] of steps){
            const item=all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.startsWith(kind)&&!n.textContent.includes('Keyed tools'))[0];
            labelled(item,label).click();await sleep(80);
            out.sheets.push({title:ids['sheet-title'].textContent,body:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,disabled:ids['sheet-confirm'].disabled});
            ids['sheet-confirm'].click();await sleep(250);
          }
          out.previews=previewsOf();out.posts=posts.filter(p=>p.intent_type.startsWith('skills.')||p.intent_type.startsWith('mcp.')).map(p=>({intent:p.intent_type,target:p.target,params:p.params,digest:p.precondition_digest,key:p.idempotency_key}));
          out.status=ids['action-status'].textContent;
        """)
        wanted = [("skills.change", "proj-skill", {"status": "enabled"}), ("skills.validate", "proj-skill", {}), ("skills.remove", "proj-skill", {}),
                  ("skills.unassign", "proj-skill", {"to": "role:reviewer"}), ("mcp.change", "proj-tools", {"status": "disabled"}), ("mcp.probe", "proj-tools", {}),
                  ("mcp.change", "proj-tools", {"accept_tools": True}), ("mcp.remove", "proj-tools", {})]
        self.assertEqual(len(wanted), len(seen["previews"]))
        self.assertEqual(len(wanted), len(seen["posts"]))
        for (intent, target, params), preview, post, sheet in zip(wanted, seen["previews"], seen["posts"], seen["sheets"]):
            with self.subTest(intent=intent, target=target):
                self.assertEqual((intent, target, {"based_on": 7, **params}), (preview["type"], preview["target"], preview["params"]))
                self.assertEqual((intent, target, {"based_on": 7, **params}, "d" * 64), (post["intent"], post["target"], post["params"], post["digest"]))
                self.assertIn("It would change something.", sheet["body"])
                self.assertIn("Take note of this.", sheet["body"])
                self.assertEqual(("Preview of " + intent, "Confirm it", False), (sheet["title"], sheet["confirm"], sheet["disabled"]))
        self.assertTrue(all(post["key"] for post in seen["posts"]))                                       # (each carries an idempotency key; the page's random source is faked here)
        self.assertEqual("The tool connection was removed from the registry.", seen["status"])

    def test_a_blocked_a_refused_and_a_stale_action_say_why_and_change_nothing(self) -> None:
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/admin/preview':(url)=>{
              const d=decodeURIComponent(url);
              if(d.includes('type=skills.remove'))return {preview:{title:'Remove',changes:[],warnings:[],blocked:'It is still assigned: unassign it first.'},precondition_digest:'d'.repeat(64)};
              if(d.includes('type=skills.validate'))return response(403,{error:'forbidden',message:'Changing a skill that is limited to a project needs the edit level on that project.'});
              return {preview:{title:'Enable',changes:['It would change.'],warnings:[],blocked:null},precondition_digest:'d'.repeat(64)};},
            'POST skills.change':()=>response(412,{error:'precondition_failed',message:'changed since this request was prepared'})}));
          await sleep(250);
          const skill=()=>all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.startsWith('Skill'))[0];
          labelled(skill(),'Remove').click();await sleep(80);
          out.blocked={status:ids['action-status'].textContent,sheetHidden:titleOf()===''};
          labelled(skill(),'Check').click();await sleep(80);
          out.refused={status:ids['action-status'].textContent,sheetHidden:titleOf()===''};
          labelled(skill(),'Enable').click();await sleep(80);
          ids['sheet-confirm'].click();await sleep(250);
          out.stale={status:ids['action-status'].textContent,sheetHidden:ids['action-sheet'].hidden};
          out.posted=posts.filter(p=>p.intent_type.startsWith('skills.')).map(p=>p.intent_type);
        """)
        self.assertEqual({"status": "It is still assigned: unassign it first.", "sheetHidden": True}, seen["blocked"])              # nothing to confirm
        self.assertEqual({"status": "Changing a skill that is limited to a project needs the edit level on that project.", "sheetHidden": True}, seen["refused"])
        self.assertTrue(seen["stale"]["sheetHidden"])
        self.assertIn("This changed while you were looking.", seen["stale"]["status"])
        self.assertEqual(["skills.change"], seen["posted"])

    def test_assigning_asks_for_who_and_checks_the_answer_before_asking_the_controller(self) -> None:
        seen = self.scenario("""
          run2(process.argv[1],'/work',WORKROUTES());await sleep(250);
          const skill=()=>all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.startsWith('Skill'))[0];
          labelled(skill(),'Assign…').click();
          out.controls=all(skill(),n=>n.tag==='select'||n.tag==='input').map(n=>n.id);out.labels=all(skill(),n=>n.tag==='label').map(n=>n.htmlFor);
          out.kinds=all(skill(),n=>n.tag==='option').map(n=>n.value);
          const kind=all(skill(),n=>n.id==='cap-assign-skill-proj-skill-kind')[0],value=all(skill(),n=>n.id==='cap-assign-skill-proj-skill-value')[0],effect=all(skill(),n=>n.id==='cap-assign-skill-proj-skill-effect')[0];
          kind.value='role';value.value='';
          labelled(skill(),'Review the assignment').click();await sleep(60);
          out.empty={status:ids['action-status'].textContent,previews:previewsOf().length};
          value.value='reviewer';effect.value='deny';
          labelled(skill(),'Review the assignment').click();await sleep(80);
          ids['sheet-confirm'].click();await sleep(250);
          kind.value='project';
          labelled(skill(),'Assign…').click();                                   // a second press closes the form
          out.closed=all(skill(),n=>n.tag==='select').length;
          out.posted=posts.filter(p=>p.intent_type==='skills.assign').map(p=>({target:p.target,params:p.params}));
        """)
        self.assertEqual(["cap-assign-skill-proj-skill-kind", "cap-assign-skill-proj-skill-value", "cap-assign-skill-proj-skill-effect"], seen["controls"])
        self.assertEqual(seen["controls"], seen["labels"])
        self.assertEqual(["project", "role", "account", "agent", "allow", "deny"], seen["kinds"])
        self.assertIn("Say which role it is for. Nothing was done.", seen["empty"]["status"])
        self.assertEqual(0, seen["empty"]["previews"])
        self.assertEqual([{"target": "proj-skill", "params": {"based_on": 7, "to": "role:reviewer", "effect": "deny"}}], seen["posted"])


class StepDisclosureTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, WORK_PRELUDE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "dashboard.js")

    OPEN = """
          const detailsOf=id=>all(ids.requests,n=>n.tag==='details'&&n.className==='step-skills').filter(n=>n.parent.textContent.includes({'T-1':'Add the feature','T-2':'Fix it'}[id]))[0];
          const open=async id=>{const d=detailsOf(id);d.open=true;(d.listeners.toggle||[]).forEach(f=>f());await sleep(120);return d;};
    """

    def test_the_disclosure_shows_skills_with_their_reasons_connections_as_not_loaded_and_the_unresolved_note(self) -> None:
        seen = self.scenario(self.OPEN + """
          const given={schema_version:'1.0',task_id:'T-1',attempt_number:2,status:'given',unresolved:null,
            skills:[{id:'proj-skill',name:'Proj',reason:'allowed for the project example/forgecommand'},{id:'dep-skill',name:'Dep',reason:'allowed for the role implementation'}],
            connections:[{id:'proj-tools',name:'Proj tools',reason:'allowed for the whole deployment',loaded:false,status:'not loaded'}]};
          const unresolved={schema_version:'1.0',task_id:'T-2',attempt_number:1,status:'unresolved',unresolved:'skills not resolved: the stored settings could not be read',skills:[],connections:[]};
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/tasks/T-1/capabilities':given,'/api/v1/tasks/T-2/capabilities':unresolved}));await sleep(250);
          out.before=calls.filter(c=>c.url.includes('/capabilities')&&c.url.includes('/tasks/')).length;
          out.summaries=all(ids.requests,n=>n.tag==='summary').map(n=>n.textContent);
          const first=await open('T-1');
          out.given=first.textContent;out.givenAsked=calls.filter(c=>c.url==='/api/v1/tasks/T-1/capabilities').length;
          const second=await open('T-2');
          out.unresolved=second.textContent;
        """)
        self.assertEqual(0, seen["before"])                                                           # nothing is read until a step's disclosure is opened
        self.assertEqual(["Skills given to this step", "Skills given to this step"], [s for s in seen["summaries"] if s != "Technical details"])   # the choice card now carries its own Technical details fold
        self.assertIn("Attempt 2.", seen["given"])
        self.assertIn("Proj (proj-skill): allowed for the project example/forgecommand", seen["given"])
        self.assertIn("Dep (dep-skill): allowed for the role implementation", seen["given"])
        self.assertIn("Skills (read-only reference files placed in the step's working copy)", seen["given"])
        self.assertIn("Proj tools (proj-tools): allowed for the whole deployment · not loaded", seen["given"])
        self.assertIn("A tool connection is loaded only when it lists a tool that can be called; the others were recorded as assigned, and none was started or reached for this step.", seen["given"])
        self.assertEqual(1, seen["givenAsked"])
        self.assertIn("skills not resolved: the stored settings could not be read. The step went on without any skills.", seen["unresolved"])
        # row 128: the list now draws the directories, so the sentence that left them out is gone
        for part in ("given", "unresolved"):
            self.assertNotIn("not access to folders", seen[part], part)

    def test_the_disclosure_draws_the_directories_a_step_was_given_and_does_not_say_nothing_was_given(self) -> None:
        for label, extra, skills in (("only", "", "[]"), ("with", "", "[{id:'proj-skill',name:'Proj',reason:'allowed for the project example/forgecommand'}]")):
            with self.subTest(label):
                seen = self.scenario(self.OPEN + """
                  const given={schema_version:'1.0',task_id:'T-1',attempt_number:2,status:'given',unresolved:null,skills:""" + skills + """,connections:[],
                    directory_grants:[{grant_id:'grant-example',path:'/srv/example-folder',mount:'/grants/1'}]};
                  run2(process.argv[1],'/work',WORKROUTES({'/api/v1/tasks/T-1/capabilities':given}));await sleep(250);
                  out.text=(await open('T-1')).textContent;
                """)
                self.assertIn("Directories (read-only, with everything under them)", seen["text"])
                self.assertIn("/srv/example-folder: read-only", seen["text"])
                self.assertNotIn("/grants/1", seen["text"])
                self.assertNotIn("No skills or tool connections were given to this step.", seen["text"])
                self.assertNotIn("not access to folders", seen["text"])

    def test_a_step_the_reader_cannot_read_with_no_attempt_or_with_nothing_given_says_so_in_plain_words(self) -> None:
        seen = self.scenario(self.OPEN + """
          const base={schema_version:'1.0',task_id:'T-1',unresolved:null,skills:[],connections:[]};
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/tasks/T-1/capabilities':Object.assign({},base,{attempt_number:null,status:'none_yet'}),
            '/api/v1/tasks/T-2/capabilities':response(404,{error:'not_found',message:'Task T-2 is not known.'})}));await sleep(250);
          out.none=(await open('T-1')).textContent;
          out.unknown=(await open('T-2')).textContent;
        """)
        self.assertIn("No attempt has started for this step yet, so nothing has been given to it.", seen["none"])
        self.assertIn("This step is not known to you, so nothing can be shown about it.", seen["unknown"])
        self.assertNotIn("Task T-2", seen["unknown"])
        self.assertNotIn("access to folders", seen["none"])
        self.assertNotIn("access to folders", seen["unknown"])
        for status, words in (("nothing", "No skills, tool connections or directories were given to this step."), ("unreadable", "What this step was given could not be read.")):
            with self.subTest(status):
                seen = self.scenario(self.OPEN + f"""
                  run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/tasks/T-1/capabilities':{{schema_version:'1.0',task_id:'T-1',attempt_number:3,status:'{status}',unresolved:null,skills:[],connections:[]}}}}));await sleep(250);
                  out.text=(await open('T-1')).textContent;
                """)
                self.assertIn(words, seen["text"])
                self.assertNotIn("access to folders", seen["text"])

    def test_a_failure_to_read_is_shown_in_words_and_the_text_is_set_as_text(self) -> None:
        seen = self.scenario(self.OPEN + """
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/tasks/T-1/capabilities':response(500,{}),
            '/api/v1/tasks/T-2/capabilities':{schema_version:'1.0',task_id:'T-2',attempt_number:1,status:'given',unresolved:null,skills:[{id:'x',name:'<img src=x onerror=alert(1)>',reason:'<b>r</b>'}],connections:[]}}));await sleep(250);
          out.failed=(await open('T-1')).textContent;
          const hostile=await open('T-2');out.hostile=hostile.textContent;out.tags=all(hostile,n=>['img','b'].includes(n.tag)).length;
        """)
        self.assertIn("could not be read just now", seen["failed"])
        self.assertIn("<img src=x onerror=alert(1)> (x): <b>r</b>", seen["hostile"])
        self.assertEqual(0, seen["tags"])

    def test_closing_and_opening_again_reads_it_again_and_an_open_disclosure_survives_a_redraw(self) -> None:
        seen = self.scenario(self.OPEN + """
          let version=1;
          run2(process.argv[1],'/work',WORKROUTES({'/api/v1/tasks/T-1/capabilities':()=>({schema_version:'1.0',task_id:'T-1',attempt_number:version,status:'nothing',unresolved:null,skills:[],connections:[]})}));await sleep(250);
          const d=await open('T-1');
          out.first=d.textContent;
          d.open=false;(d.listeners.toggle||[]).forEach(f=>f());version=2;
          await open('T-1');
          out.second=detailsOf('T-1').textContent;out.asked=calls.filter(c=>c.url==='/api/v1/tasks/T-1/capabilities').length;
        """)
        self.assertIn("Attempt 1.", seen["first"])
        self.assertIn("Attempt 2.", seen["second"])
        self.assertEqual(2, seen["asked"])

    def test_the_explanation_of_the_work_section_is_behind_an_information_button_that_opens_and_closes_it(self) -> None:
        extras = STATIC_NODE.replace(FAKE_DOM, "", 1)
        scenario = "const THEME=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n" + WORK_PRELUDE + extras + """
          function loadTheme(window){new Function('document','window',fs.readFileSync(THEME,'utf8'))(doc,window);}
          function press(node){const event={target:node,preventDefault(){}};(doc.listeners.click||[]).forEach(f=>f(event));}
          (async()=>{const out={};
            run2(process.argv[1],'/work',WORKROUTES(),loadTheme);await sleep(250);
            const found=all(ids['project-capability-list'],n=>(' '+n.className+' ').includes(' info-toggle '));
            out.count=found.length;const button=found[0];
            const panel=all(ids['project-capability-list'],n=>n.id===button.getAttribute('aria-controls'))[0];
            out.label=button.getAttribute('aria-label');out.start=[panel.hidden,button.getAttribute('aria-expanded')];out.text=panel.textContent;
            press(button);out.opened=[panel.hidden,button.getAttribute('aria-expanded')];
            press(button);out.closed=[panel.hidden,button.getAttribute('aria-expanded')];
            console.log(JSON.stringify(out));process.exit(0);
          })();
        """
        seen = run_node(self, scenario, "dashboard.js")
        self.assertEqual(1, seen["count"])
        self.assertEqual("About skills and tools for your projects", seen["label"])
        self.assertEqual([True, "false"], seen["start"])
        self.assertIn("An operator or administrator can add a skill that is a single SKILL.md file on the Skills and Tools page. "
                      "A skill with more files is added, and the program a tool server runs is set, at the workstation command line.", seen["text"])
        self.assertNotIn("Adding a skill, and setting", seen["text"])
        self.assertEqual([False, "true"], seen["opened"])
        self.assertEqual([True, "false"], seen["closed"])


# ======================================================================================================= the page's rule for a keyed connection against the controller's (D-086)
KEYED_IDS = ("proj-keyed", "proj-keyed-run")          # reached at a web address; a program the controller starts
# what the page can show for each kind, and what each button sends
KEYED_BUTTONS = {"proj-keyed": ("Unassign", "Enable", "Probe", "Accept the tools", "Assign…", "Remove"), "proj-keyed-run": ("Unassign", "Disable", "Assign…", "Remove")}
SENDS = {"Unassign": ("mcp.unassign", {"to": "role:reviewer"}), "Enable": ("mcp.change", {"status": "enabled"}), "Disable": ("mcp.change", {"status": "disabled"}), "Probe": ("mcp.probe", {}),
         "Accept the tools": ("mcp.change", {"accept_tools": True}), "Assign…": ("mcp.assign", {"to": "role:planner", "effect": "allow"}), "Remove": ("mcp.remove", {})}


def add_keyed_connections(world) -> None:
    """One connection of each kind that names a stored key, both limited to the first project and each assigned, so that every button the page has for them can appear."""
    base = {"owner": OWNER, "scope": f"project:{REPOSITORY}", "auth_key": "tools-key", "declared_tools": [], "health": None}
    wanted = [{**base, "id": "proj-keyed", "name": "Keyed", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp", "status": "registered"},
              {**base, "id": "proj-keyed-run", "name": "Keyed program", "kind": "managed-stdio", "command": ["server-program", "--stdio"], "url": None, "status": "enabled"}]
    store = SettingsStore(world.db, skills=SkillStore(world.controller.settings.runtime_dir))
    current = store.current()
    kept = [item for item in current.mcp_connections if item["id"] not in KEYED_IDS]
    store.change({MCP_CONNECTIONS: [*kept, *wanted], SKILL_ASSIGNMENTS: [{"subject": f"mcp:{name}", "target": "role:reviewer", "effect": "allow"} for name in KEYED_IDS]},
                 based_on=current.version, actor="test", reason="fixture", may_remove_lock=False)


def sent(target: str, label: str) -> tuple[str, str, dict]:
    """The request the page's button ``label`` on item ``target`` sends."""
    intent, params = ("skills.validate", {}) if label == "Check" else SENDS[label]          # (only a skill has Check)
    if target == "proj-skill":
        intent = intent.replace("mcp.", "skills.")
    return intent, target, {"based_on": 0, **params}


def page_and_controller(world, principal, shown: dict | None = None) -> tuple[dict, dict]:
    """(offered, allowed) per item of ``shown`` (the keyed connections by default): the buttons dashboard.js draws from the controller's own session and project reads for this principal, and the
    buttons whose request the controller would accept from the same principal.  The one thing put into the read is a health result, so that Accept the tools can appear (a probe's outcome, not
    a right).  A principal the controller refuses the read gets the refusal the page would get."""
    shown = KEYED_BUTTONS if shown is None else shown
    session = world.service.session(principal)
    try:
        projects = world.service.capabilities_projects(principal)
    except IntentForbidden:
        projects = {"readable": False, "projects": []}
    projects["projects"] = [project for project in projects["projects"] if project["project"] == REPOSITORY]          # (the page draws one project at a time; these items are this project's)
    for project in projects["projects"]:
        for row in project["connections"]:
            row["health"] = {"state": "ok", "words": "reachable", "checked_at": "t", "tool_count": 1, "declared_count": 0, "changed_since_declared": False}
    scenario = f"""
      run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':{json.dumps(session)},'/api/v1/capabilities/projects':{json.dumps(projects)}}}));await sleep(250);
      {json.dumps(list(shown))}.forEach(id=>{{const row=all(ids['project-capability-list'],n=>n.className==='item'&&n.textContent.includes('('+id+')'))[0];out[id]=row?buttons(row).map(b=>b.textContent):[];}});
    """
    offered = run_node(world, WORK_PRELUDE + "(async()=>{const out={};\n" + scenario + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "dashboard.js")
    allowed = {}
    for target, labels in shown.items():
        allowed[target] = [label for label in labels if world.refusal(principal, *sent(target, label)) is None]
    return offered, allowed


class KeyedButtonsAgainstTheControllerTests(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        add_keyed_connections(self)

    def test_the_page_offers_on_a_keyed_connection_exactly_what_the_controller_allows(self) -> None:
        cases = (
            ("an operator account with edit", "team-phone", "edit", True),
            ("an operator account that can only read the project", "team-phone", "read", False),
            ("an operator account with nothing on the project", "team-phone", None, False),
            ("an administrator account with no admin session", "alex-phone", None, True),
            ("a read-only device of an administrator", "alex-reader", None, False),
            ("a device with no account", "stray-phone", None, False),
            ("the emergency administrator", None, None, False),
        )
        for label, device, level, may in cases:
            with self.subTest(label):
                self.operator_level(level)
                offered, allowed = page_and_controller(self, self.emergency if device is None else self.principal(device))
                self.assertEqual({target: list(labels) if may else [] for target, labels in KEYED_BUTTONS.items()}, allowed)
                self.assertEqual(allowed, offered)

    def test_an_operator_with_edit_does_over_the_network_what_the_page_offers_on_a_keyed_connection(self) -> None:
        self.operator_level("edit")          # (probing and accepting the tools of a keyed connection over the network are in test_registry_rights, ProbeThroughTheNetworkTests)
        for target, switch, back in (("proj-keyed", "enabled", "disabled"), ("proj-keyed-run", "disabled", "enabled")):
            with self.subTest(target):
                self.must("team-phone", "mcp.change", target, {"based_on": self.version(), "status": switch})
                self.must("team-phone", "mcp.change", target, {"based_on": self.version(), "status": back})
                self.must("team-phone", "mcp.unassign", target, {"based_on": self.version(), "to": "role:reviewer"})
                self.must("team-phone", "mcp.assign", target, {"based_on": self.version(), "to": "role:reviewer", "effect": "allow"})
                self.must("team-phone", "mcp.unassign", target, {"based_on": self.version(), "to": "role:reviewer"})
                self.must("team-phone", "mcp.remove", target, {"based_on": self.version()})


class KeyedButtonsBeforeTheFirstAccountTests(SharingWorld):
    """Before the first account exists a keyed connection stays administrator-level (the old rule), and no device has an administrator's session, so the page offers nothing on it."""

    add_key = RightsWorld.add_key
    refusal = RightsWorld.refusal

    def setUp(self) -> None:
        super().setUp()
        self.add_key("tools-key")
        add_keyed_connections(self)

    def test_the_page_offers_nothing_on_a_keyed_connection_and_the_controller_allows_nothing(self) -> None:
        principal = self.principal("alice-phone")
        self.assertTrue(self.service.session(principal)["admin"])          # (a person's device sees administrators' material before any account exists, which is not a right to change this)
        offered, allowed = page_and_controller(self, principal)
        self.assertEqual({target: [] for target in KEYED_IDS}, allowed)
        self.assertEqual(allowed, offered)
        self.assertTrue(self.service.capabilities_projects(principal)["projects"][0]["editable"])


# ======================================================================================================= the page's rule for a project's item with no stored key against the controller's (D-052)
# what the page can show for each: a skill, a connection reached at a web address and a program the controller starts, all limited to the first project and none naming a stored key
UNKEYED_BUTTONS = {"proj-skill": ("Unassign", "Enable", "Check", "Assign…", "Remove"), "proj-tools": ("Unassign", "Enable", "Probe", "Accept the tools", "Assign…", "Remove"),
                   "proj-run": ("Unassign", "Disable", "Assign…", "Remove")}
EVERY = {target: list(labels) for target, labels in UNKEYED_BUTTONS.items()}
NONE = {target: [] for target in UNKEYED_BUTTONS}


def add_unkeyed_program(world) -> None:
    """A program the controller starts beside the fixture's skill and web connection, and one assignment for each of the three, so that every button the page has for them can appear."""
    store = SettingsStore(world.db, skills=SkillStore(world.controller.settings.runtime_dir))
    current = store.current()
    program = {"owner": OWNER, "scope": f"project:{REPOSITORY}", "auth_key": None, "declared_tools": [], "health": None, "id": "proj-run", "name": "Program", "kind": "managed-stdio",
               "command": ["server-program", "--stdio"], "url": None, "status": "enabled"}
    store.change({MCP_CONNECTIONS: [*current.mcp_connections, program],
                  SKILL_ASSIGNMENTS: [{"subject": subject, "target": "role:reviewer", "effect": "allow"} for subject in ("skill:proj-skill", "mcp:proj-tools", "mcp:proj-run")]},
                 based_on=current.version, actor="test", reason="fixture", may_remove_lock=False)


class UnkeyedButtonsAgainstTheControllerTests(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        add_unkeyed_program(self)

    def matches(self, principal, expected: dict) -> None:
        offered, allowed = page_and_controller(self, principal, UNKEYED_BUTTONS)
        self.assertEqual(expected, allowed)
        self.assertEqual(allowed, offered)

    def test_the_controllers_own_reads_for_a_read_only_device_say_the_device_is_the_obstacle(self) -> None:
        principal = self.principal("alex-reader")
        scenario = f"""
          run2(process.argv[1],'/work',WORKROUTES({{'/api/v1/session':{json.dumps(self.service.session(principal))},'/api/v1/capabilities/projects':{json.dumps(self.service.capabilities_projects(principal))}}}));await sleep(250);
          out.text=ids['project-capability-list'].textContent;
        """
        seen = run_node(self, WORK_PRELUDE + "(async()=>{const out={};\n" + scenario + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "dashboard.js")
        self.assertIn(DEVICE_WORDS, seen["text"])
        self.assertNotIn("Changing them needs the edit level", seen["text"])

    def test_the_page_offers_on_a_project_item_with_no_stored_key_exactly_what_the_controller_allows(self) -> None:
        cases = (
            ("an operator account with edit", "team-phone", "edit", EVERY),
            ("an operator account that can only read the project", "team-phone", "read", NONE),
            ("an operator account with nothing on the project", "team-phone", None, NONE),
            ("an administrator account with no admin session", "alex-phone", None, NONE),
            ("a read-only device of an administrator", "alex-reader", None, NONE),
            ("a device with no account", "stray-phone", None, NONE),
        )
        for label, device, level, expected in cases:
            with self.subTest(label):
                self.operator_level(level)
                self.matches(self.principal(device), expected)
        for label, principal, expected in (("the emergency administrator", self.emergency, NONE), ("the workstation", self.workstation, EVERY), ("its socket", self.socket, EVERY)):
            with self.subTest(label):
                self.matches(principal, expected)

    def test_an_administrator_who_owns_the_project_or_holds_edit_on_it_is_offered_these_with_no_session(self) -> None:
        """ECO-D-215: an administrator's own rights on the project (owner, or a grant of edit or more) stand in for the admin session; a grant to read does not."""
        self.accounts.grant(REPOSITORY, "Alex", "read", actor="test")
        self.matches(self.principal("alex-phone"), NONE)
        self.assertFalse(next(row for row in self.service.capabilities_projects(self.principal("alex-phone"))["projects"] if row["project"] == REPOSITORY)["own_edit"])
        self.accounts.grant(REPOSITORY, "Alex", "edit", actor="test")
        self.matches(self.principal("alex-phone"), EVERY)
        self.accounts.revoke(REPOSITORY, "Alex", actor="test")
        self.accounts.set_owner(REPOSITORY, "Alex", actor="test")
        self.matches(self.principal("alex-phone"), EVERY)
        self.matches(self.principal("alex-laptop"), EVERY)          # (no session is involved, so any full device of the account)
        self.matches(self.principal("alex-reader"), NONE)          # (a read-only device still changes nothing)
        self.assertTrue(next(row for row in self.service.capabilities_projects(self.principal("alex-phone"))["projects"] if row["project"] == REPOSITORY)["own_edit"])
        self.assertIsNone(self.service.admin_sessions.get(self.token_id("alex-phone")))

    def test_an_administrator_without_own_edit_is_offered_these_only_while_this_devices_admin_session_is_live(self) -> None:
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="test")          # (another person's project: only the session lets an administrator change its items)
        self.matches(self.principal("alex-phone"), NONE)
        self.assertIn("Start an admin session first", self.refusal(self.principal("alex-phone"), *sent("proj-skill", "Check")))
        self.assertFalse(next(row for row in self.service.capabilities_projects(self.principal("alex-phone"))["projects"] if row["project"] == REPOSITORY)["own_edit"])
        self.assertEqual(200, self.start_session()[0])
        self.matches(self.principal("alex-phone"), EVERY)
        self.matches(self.principal("alex-laptop"), NONE)          # (a session belongs to the device that started it)
        self.mono.now += 901                                       # (idle for longer than a session lasts)
        self.matches(self.principal("alex-phone"), NONE)


class UnkeyedButtonsBeforeTheFirstAccountTests(SharingWorld):
    """Before the first account exists a project's item with no stored key keeps the old rule: a person's device may change it, with no admin session (there is none to start)."""

    refusal = RightsWorld.refusal

    def setUp(self) -> None:
        super().setUp()
        skills = SkillStore(self.controller.settings.runtime_dir)
        skill = {"id": "proj-skill", "name": "Proj", "scope": f"project:{REPOSITORY}", "format": "instruction-package", "version": "", "digest": skills.add_package({"SKILL.md": SKILL_MD}),
                 "adapter_kinds": [], "declared_tools": [], "declared_executables": [], "owner": OWNER, "provenance": {"kind": "imported-file", "ref": "example"}, "status": "registered"}
        web = {"id": "proj-tools", "name": "Proj tools", "scope": f"project:{REPOSITORY}", "owner": OWNER, "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp",
               "declared_tools": [], "health": None, "status": "registered", "auth_key": None}
        store = SettingsStore(self.db, skills=skills)
        store.change({SKILLS_REGISTRY: [skill], MCP_CONNECTIONS: [web]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        add_unkeyed_program(self)

    def test_the_page_offers_everything_and_the_controller_allows_it(self) -> None:
        offered, allowed = page_and_controller(self, self.principal("alice-phone"), UNKEYED_BUTTONS)
        self.assertEqual(EVERY, allowed)
        self.assertEqual(allowed, offered)


# ======================================================================================================= lints for the changed templates
class LintTests(unittest.TestCase):
    def test_the_changed_pages_build_nothing_from_markup_and_send_no_address_key_or_program(self) -> None:
        for name in ("admin.js", "dashboard.js"):
            js = read(name)
            with self.subTest(name):
                for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.cookie", "importScripts", "WebSocket", "EventSource", "XMLHttpRequest"):
                    self.assertNotIn(forbidden, page_script(js), forbidden)
                self.assertNotRegex(js, r"https?://(?!forge\.example\.test|chainfirelabs\.com)")           # no address is built in (the example address is joined in script)
                self.assertNotRegex(js, r"[?&]token=")
                self.assertEqual([], re.findall(r"method:'(?:PUT|PATCH|DELETE)'", js))

    def test_there_is_no_new_write_route_and_the_new_reads_are_plain_authenticated_gets(self) -> None:
        admin, dash = read("admin.js"), read("dashboard.js")
        self.assertEqual(["/api/v1/admin/emergency/sign-in", "/api/v1/admin/preview", "/api/v1/intents", "/api/v1/step-up", "/api/v1/uploads"], sorted(set(re.findall(r"send\('(/api/v1/[a-z/-]+)'", admin))))   # (the preview's POST form, POSTM2-P12-08d, writes nothing)
        # (/api/v1/step-up: PX-1f-3's adapter-enable confirmation only, purpose adapter.enable bound to the plan digest; the proof is spent by the adapter.enable intent)
        self.assertEqual(1, len(re.findall(r"method:'POST'", admin)))
        self.assertEqual(3, len(re.findall(r"method:'POST'", dash)))                                     # the intent door, the documents upload and (PX-1i-2) the step-up for Finalize this result
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/intents)'", dash))))
        self.assertIn("apiGet('/api/v1/capabilities/projects')", dash)
        self.assertIn("apiGet('/api/v1/tasks/'+encodeURIComponent(id)+'/capabilities')", dash)
        for call in re.findall(r"fetch\(([^,)]*capabilities[^,)]*)", dash):
            self.fail(f"a capabilities route is fetched directly instead of by apiGet: {call}")

    def test_the_pages_send_only_registry_intents_the_controller_knows_and_never_add_a_skill(self) -> None:
        admin, dash = read("admin.js"), read("dashboard.js")
        pattern = r"'((?:skills|mcp)\.[a-z]+)'"
        in_admin, in_dash = set(re.findall(pattern, admin)), set(re.findall(pattern, dash))
        self.assertEqual(set(), (in_admin | in_dash) - REGISTRY_INTENTS)
        self.assertNotIn("skills.add", in_admin | in_dash)                                               # adding a skill (a package upload) stays at the workstation
        self.assertEqual({"skills.change", "skills.validate", "skills.remove", "skills.assign", "skills.unassign", "mcp.add", "mcp.change", "mcp.probe", "mcp.remove", "mcp.assign", "mcp.unassign"}, in_admin)
        self.assertEqual({"skills.change", "skills.validate", "skills.remove", "skills.assign", "skills.unassign", "mcp.change", "mcp.probe", "mcp.remove", "mcp.assign", "mcp.unassign"}, in_dash)
        self.assertNotRegex(admin[admin.index("function addConnection"):admin.index("function renderCapabilities")], r"command")       # a program is never sent
        self.assertIn("'Done. The change to the tool connection is recorded.", dash)

    def test_the_admin_card_and_the_work_section_are_static_markup_that_starts_closed(self) -> None:
        html, collector = parse("admin.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        self.assertLessEqual({"card-capabilities", "card-capabilities-toggle", "card-capabilities-body", "card-capabilities-summary", "card-capabilities-attention", "capabilities", "capabilities-add-connection"}, ids)
        self.assertRegex(html, r'<button type="button" id="card-capabilities-toggle" class="card-toggle" aria-expanded="false" aria-controls="card-capabilities-body"')
        self.assertRegex(html, r'<div id="card-capabilities-body" class="card-body" hidden>')
        self.assertLess(html.index('id="card-models"'), html.index('id="card-capabilities"'))
        self.assertLess(html.index('id="card-capabilities"'), html.index('id="card-provider"'))
        work, work_collector = parse("dashboard.html")
        work_ids = {attrs["id"] for _tag, attrs in work_collector.tags if attrs.get("id")}
        self.assertLessEqual({"project-capabilities", "project-capabilities-heading", "project-capability-list"}, work_ids)
        self.assertRegex(work, r'<section id="project-capabilities" class="panel" aria-labelledby="project-capabilities-heading" hidden>')
        self.assertIn("Skills and Tools for your projects", work_collector.headings)
        for page in (html, work):
            self.assertNotRegex(page, r"<script(?![^>]*\bsrc=)[^>]*>")
            self.assertNotRegex(page.lower(), r"\bon[a-z]+\s*=")


if __name__ == "__main__":
    unittest.main()
