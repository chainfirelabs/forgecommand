"""FC-32.2, slice B: directory grants on the Work page.

The real ``dashboard.js`` runs under node against the fake page and the fake controller of ``tests/work_page_world.py`` (a few more routes are added here).  Nothing here reaches a network.

* **The decision card** names the directory and says "read-only, including everything under it"; only the owner (or an administrator) is offered Allow and Do not allow; a collaborator reads the request and is
  told whose it is to answer; a viewer is read-only with the reason; a settled request shows its outcome and no buttons.
* **The Directories list** in the project header counts the live directories, lists who allowed each and when, offers the owner a Stop sharing sheet (an optional reason), offers a collaborator a request sheet, and is
  hidden when the host allows no directory and none exists.
* **Every text** is set as text; nothing is built from markup.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_work_project_controls_page import EXTRA, ROLES
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text

PATH = "/srv/example/data"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


DIRECTORIES = EXTRA + ROLES + r"""
const G={status:200,body:null,reads:0};
const grant=(n,over)=>Object.assign({grant_id:'dg-'+String(n).padStart(16,'0'),path:'/srv/example/data'+(n>1?String(n):''),state:'live',granted_by:'Ada',granted_at:'2026-10-28T09:00:00+00:00',decision_id:'dc-'+String(n).padStart(16,'0'),
  revoked_at:null,revoked_by:null,revoke_reason:null},over||{});
const grants=(live,revoked,over)=>Object.assign({schema_version:'1.0',work_project_id:PROJECT,available:true,limit:8,read_only:true,note:null,unavailable_reason:null,live:live||[],revoked:revoked||[]},over||{});
G.body=grants([]);
const grantsFetch=fetchImpl;
fetchImpl=async function(url,options){
  const isPost=options&&options.method==='POST';
  if(!isPost&&url==='/api/v1/work-projects/'+PROJECT+'/grants'){G.reads+=1;if(G.status!==200)return response(G.status,{message:'no'});return response(200,G.body);}
  return grantsFetch(url,options);
};
const directoryDecision=(n,over)=>dec(n,Object.assign({source:'directory_access',source_ref:PROJECT+':abcdef0123456789',
  prompt:'Bob asks to read /srv/example/data and everything under it, read-only. Agents of this project will be able to read these files.\nReason given: the examples are there',
  recommended:{label:'Allow read-only access',action:'directory.allow',path:'/srv/example/data',origin:'person'},alternative:{label:'Do not allow',action:'directory.decline'},allows_text:false},over||{}));
function seedDecision(over){setMessages(6);world.messages[4]=mkMessage(5,{kind:'decision',author:'controller',body:'Bob asks to read /srv/example/data and everything under it, read-only.',refs:{decision:'dc-0000000000000005'}});
  world.project.pending_decisions=1;D.decisions=[directoryDecision(5,over)];}
const card=()=>thread().children[4].children.find(c=>c.className==='decision-card');
const cardButtons=()=>all(card(),x=>x.tag==='button').map(b=>b.textContent);
const cardText=()=>all(card(),x=>x.tag==='p').map(p=>p.textContent);
const dirsShown=()=>visible('project-directories');
const dirs=()=>({shown:dirsShown(),title:ids['dirs-title'].textContent,sub:ids['dirs-sub'].textContent,open:visible('dirs-detail'),expanded:ids['dirs-toggle'].getAttribute('aria-expanded'),note:ids['dirs-note'].textContent,
  rows:ids['dirs-list'].children.map(li=>({text:li.textContent,buttons:all(li,x=>x.tag==='button').map(b=>({label:b.textContent,disabled:b.disabled,aria:b.getAttribute('aria-label')}))})),
  revoked:ids['dirs-revoked'].children.map(li=>li.textContent),revokedShown:visible('dirs-revoked'),ask:visible('dirs-ask'),askDisabled:ids['dirs-ask'].disabled});
"""


def scenario(case: unittest.TestCase, body: str) -> dict:
    return run_scenario(case, DIRECTORIES + body)


# ---------------------------------------------------------------------------------------------------- the decision card
class CardTests(unittest.TestCase):
    def test_the_owner_sees_the_directory_the_wording_and_the_two_answers_only(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');seedDecision();start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 out.buttons=cardButtons();out.text=cardText();out.aria=all(card(),x=>x.tag==='button').map(b=>b.getAttribute('aria-label'));
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Allow read-only access", "Do not allow"], seen["buttons"], "no Recommended: prefix, no Other…")
        self.assertEqual("Waiting for the project's owner to answer.", seen["text"][0])
        self.assertEqual("Directory: /srv/example/data", seen["text"][1])
        self.assertIn("Read-only, including everything under it.", seen["text"][2])
        self.assertIn("Steps that are already running are not given it", seen["text"][2])
        self.assertEqual(["Allow agents to read /srv/example/data, read-only", "Do not allow agents to read /srv/example/data"], seen["aria"])

    def test_a_collaborator_reads_the_request_and_is_told_it_is_the_owners_to_answer(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};
 as('collaborator');seedDecision();start(process.argv[1],'/work/__PROJECT__');await sleep(250);out.collaborator={buttons:cardButtons(),text:cardText()};
 as('viewer');fire(ids.refresh,'click');await sleep(250);out.viewer={buttons:cardButtons(),text:cardText()};
 as('administrator');fire(ids.refresh,'click');await sleep(250);out.administrator={buttons:cardButtons()};
 as('owner');world.session.actions=['task.cancel'];fire(ids.refresh,'click');await sleep(250);out.noSend={buttons:cardButtons(),text:cardText()};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([], seen["collaborator"]["buttons"])
        self.assertIn("Only the project's owner or an administrator can allow this. You can read the request; ask the owner to answer it.", seen["collaborator"]["text"])
        self.assertEqual("Directory: /srv/example/data", seen["collaborator"]["text"][1], "the request is readable by every member")
        self.assertEqual([], seen["viewer"]["buttons"])
        self.assertTrue(any("You are a viewer in this project" in line for line in seen["viewer"]["text"]), seen["viewer"]["text"])
        self.assertEqual(["Allow read-only access", "Do not allow"], seen["administrator"]["buttons"])
        self.assertEqual([], seen["noSend"]["buttons"])
        self.assertTrue(any("This sign-in can read this question but not answer it" in line for line in seen["noSend"]["text"]))

    def test_allow_and_do_not_allow_confirm_in_the_sheet_and_send_decision_answer_with_the_digest(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');seedDecision();start(process.argv[1],'/work/__PROJECT__');await sleep(250);world.facts={state:'PENDING'};
 labelled(card(),'Allow read-only access').click();await sleep(80);
 out.allow={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,facts:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,reason:visible('sheet-reason-wrap')};
 ids['sheet-confirm'].click();await sleep(120);out.sent=posts();out.status=ids['project-status'].textContent;
 seedDecision();fire(ids.refresh,'click');await sleep(250);
 labelled(card(),'Do not allow').click();await sleep(80);out.decline={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,facts:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(120);out.sent2=posts().slice(1);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        allow = seen["allow"]
        self.assertEqual(("Allow agents to read this directory", "Allow read-only access", False), (allow["title"], allow["confirm"], allow["reason"]))
        self.assertEqual("", allow["intro"], "the Allow sheet has no intro: what the person chose comes first")
        self.assertTrue(allow["facts"].startswith("Managed machines"), allow["facts"])
        self.assertLess(allow["facts"].index("Managed machines"), allow["facts"].index("Directory"))
        self.assertIn("/srv/example/data", allow["facts"])
        self.assertNotIn("Access", allow["facts"])
        self.assertIn("Read-only, including everything under it. Steps already running don't get it.", allow["facts"])
        for old in ("they cannot change or add anything there", "Steps that start after you confirm", "You can stop sharing it later"):
            self.assertNotIn(old, allow["facts"] + allow["intro"])
        self.assertEqual(["Directory", "Access"], [word for word in ("Directory", "Access") if word in seen["decline"]["facts"]])
        self.assertIn("Read-only, including everything under it", seen["decline"]["facts"])
        self.assertIn("/srv/example/data", seen["decline"]["facts"])
        (sent,) = seen["sent"]
        self.assertEqual(("decision.answer", "dc-0000000000000005", {"choice": "recommended", "remote_ok": False, "require_memory": False}, "d" * 64),
                         (sent["intent"], sent["target"], sent["params"], sent["digest"]))      # (no default name on this question, so no name is sent and the controller picks one)
        self.assertTrue(seen["status"].startswith("Answered. The controller applied your answer"))
        self.assertEqual(("Do not allow this directory", "Do not allow"), (seen["decline"]["title"], seen["decline"]["confirm"]))
        self.assertIn("Nothing is shared", seen["decline"]["intro"])
        self.assertEqual([("decision.answer", {"choice": "alternative"})], [(item["intent"], item["params"]) for item in seen["sent2"]])

    def test_a_request_that_was_settled_meanwhile_stops_the_sheet_and_sends_nothing(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');seedDecision();start(process.argv[1],'/work/__PROJECT__');await sleep(250);world.facts={state:'APPLIED'};
 labelled(card(),'Allow read-only access').click();await sleep(80);
 out.error=ids['sheet-error'].textContent;out.confirmDisabled=ids['sheet-confirm'].disabled;out.sent=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("was already answered or closed another way", seen["error"])
        self.assertEqual((True, 0), (seen["confirmDisabled"], seen["sent"]))

    def test_a_settled_request_shows_its_outcome_and_no_buttons_and_the_path_is_text(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');seedDecision({state:'APPLIED'});start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 out.applied={buttons:cardButtons(),text:cardText()};
 seedDecision({recommended:{label:'Allow read-only access',action:'directory.allow',path:'/srv/<b>x</b>/"quoted"',origin:'agent'}});fire(ids.refresh,'click');await sleep(250);
 out.markup=cardText()[1];out.tags=all(card(),x=>x.tag==='b'||x.tag==='script').length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(([], ["Answered. The answer is in the conversation."]), (seen["applied"]["buttons"], seen["applied"]["text"]))
        self.assertEqual('Directory: /srv/<b>x</b>/"quoted"', seen["markup"])
        self.assertEqual(0, seen["tags"])


# ---------------------------------------------------------------------------------------------------- the Directories list
class ListTests(unittest.TestCase):
    def test_the_header_counts_the_live_directories_and_lists_who_allowed_each_and_when(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');
 G.body=grants([grant(1),grant(2,{granted_by:'Bob'})],[grant(3,{state:'revoked',revoked_at:'2026-10-28T10:00:00+00:00',revoked_by:'Ada',revoke_reason:'No longer needed'})]);
 start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 out.closed=dirs();ids['dirs-toggle'].click();await sleep(40);out.open=dirs();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        closed, opened = seen["closed"], seen["open"]
        self.assertEqual(("Directories (2)", "Agents can read these, read-only", False, "false"), (closed["title"], closed["sub"], closed["open"], closed["expanded"]))
        self.assertEqual((True, "true"), (opened["open"], opened["expanded"]))
        self.assertEqual(2, len(opened["rows"]))
        self.assertTrue(opened["rows"][0]["text"].startswith("/srv/example/data"))
        self.assertIn("Allowed ", opened["rows"][0]["text"])
        self.assertIn("by Ada.", opened["rows"][0]["text"])
        self.assertIn("by Bob.", opened["rows"][1]["text"])
        self.assertIn("Agents of this project can read these directories and everything under them, read-only.", opened["note"])
        self.assertIn("Steps already running keep reading a directory you stop sharing until they finish", opened["note"])
        self.assertEqual(1, len(opened["revoked"]))
        self.assertIn("Reason given: No longer needed", opened["revoked"][0])
        self.assertTrue(opened["revokedShown"])

    def test_only_the_owner_can_stop_sharing_and_a_collaborator_can_ask_while_a_viewer_can_only_read(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};G.body=grants([grant(1)],[]);
 as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);out.owner=dirs();
 as('administrator');fire(ids.refresh,'click');await sleep(250);out.administrator=dirs();
 as('collaborator');fire(ids.refresh,'click');await sleep(250);out.collaborator=dirs();
 as('viewer');fire(ids.refresh,'click');await sleep(250);out.viewer=dirs();
 as('owner');world.session.actions=['task.cancel'];fire(ids.refresh,'click');await sleep(250);out.noSend=dirs();
 as('owner','ARCHIVED');world.session.actions=['work.submit'];fire(ids.refresh,'click');await sleep(250);out.archived=dirs();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        stop = [{"label": "Stop sharing", "disabled": False, "aria": "Stop sharing /srv/example/data"}]
        self.assertEqual((stop, True), (seen["owner"]["rows"][0]["buttons"], seen["owner"]["ask"]))
        self.assertEqual(stop, seen["administrator"]["rows"][0]["buttons"])
        self.assertEqual(([], True, False), (seen["collaborator"]["rows"][0]["buttons"], seen["collaborator"]["ask"], seen["collaborator"]["askDisabled"]))
        self.assertEqual(([], False), (seen["viewer"]["rows"][0]["buttons"], seen["viewer"]["ask"]), "a viewer reads the list and cannot ask")
        self.assertEqual([{"label": "Stop sharing", "disabled": True, "aria": "Stop sharing /srv/example/data"}], seen["noSend"]["rows"][0]["buttons"], "a sign-in that cannot act sees it disabled")
        self.assertEqual(([], False), (seen["archived"]["rows"][0]["buttons"], seen["archived"]["ask"]), "an archived project is read-only")

    def test_stop_sharing_asks_for_an_optional_reason_and_sends_the_revoke_with_the_digest(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');G.body=grants([grant(1),grant(2)],[]);start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);
 world.facts={live_grants:['dg-0000000000000001','dg-0000000000000002']};
 labelled(ids['dirs-list'].children[1],'Stop sharing').click();await sleep(80);
 out.sheet={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,facts:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,reason:visible('sheet-reason-wrap'),label:ids['sheet-reason-label'].textContent};
 ids['sheet-reason'].value='No longer needed';ids['sheet-confirm'].click();await sleep(120);out.sent=posts();out.status=ids['project-status'].textContent;
 labelled(ids['dirs-list'].children[0],'Stop sharing').click();await sleep(80);ids['sheet-confirm'].click();await sleep(120);out.noReason=posts().slice(1);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        sheet = seen["sheet"]
        self.assertEqual(("Stop sharing this directory", "Stop sharing", True), (sheet["title"], sheet["confirm"], sheet["reason"]))
        self.assertIn("Steps that are already running keep reading it until they finish", sheet["intro"])
        self.assertIn("/srv/example/data2", sheet["facts"])
        self.assertIn("optional", sheet["label"])
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.directory_revoke", PROJECT, {"grant_id": "dg-0000000000000002", "reason": "No longer needed"}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertTrue(seen["status"].startswith("Stopped. Steps already running keep reading it until they finish"))
        self.assertEqual([("work_project.directory_revoke", {"grant_id": "dg-0000000000000001"})], [(item["intent"], item["params"]) for item in seen["noReason"]], "a reason is optional")

    def test_a_directory_already_stopped_meanwhile_stops_the_sheet(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');G.body=grants([grant(1)],[]);start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);
 world.facts={live_grants:[]};labelled(ids['dirs-list'].children[0],'Stop sharing').click();await sleep(80);
 out.error=ids['sheet-error'].textContent;out.sent=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("is no longer shared, so nothing was changed", seen["error"])
        self.assertEqual(0, seen["sent"])

    def test_asking_takes_a_path_and_sends_the_request_and_says_nothing_is_shared_yet(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('collaborator');G.body=grants([],[]);start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);
 out.empty=dirs();world.facts={live_grants:[]};
 ids['dirs-ask'].click();await sleep(80);
 out.sheet={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,label:ids['sheet-reason-label'].textContent,max:ids['sheet-reason'].maxLength,confirm:ids['sheet-confirm'].textContent};
 ids['sheet-confirm'].click();await sleep(40);out.empty2={error:ids['sheet-error'].textContent,sent:posts().length};
 ids['sheet-reason'].value='/srv/example/data';ids['sheet-confirm'].click();await sleep(120);out.sent=posts();out.status=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Directories (0)", "None shared"), (seen["empty"]["title"], seen["empty"]["sub"]))
        self.assertEqual("No directory is shared with this project.", seen["empty"]["rows"][0]["text"])
        sheet = seen["sheet"]
        self.assertEqual(("Ask to share a directory", "Ask", 400), (sheet["title"], sheet["confirm"], sheet["max"]))
        self.assertIn("Nothing is shared until the project's owner allows it.", sheet["intro"])
        self.assertIn("inside a folder your administrator allows for sharing", sheet["intro"])
        self.assertEqual(("Please write the full path of the directory. Nothing is asked without it.", 0), (seen["empty2"]["error"], seen["empty2"]["sent"]))
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.directory_request", PROJECT, {"path": "/srv/example/data"}), (sent["intent"], sent["target"], sent["params"]))
        self.assertTrue(seen["status"].startswith("Asked. Nothing is shared until the project's owner allows it."))

    def test_the_box_is_hidden_when_nothing_can_be_shared_or_the_controller_does_not_answer(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');
 G.body=grants([],[],{available:false,unavailable_reason:'No directory can be shared on this installation: the administrator has not allowed any.'});start(process.argv[1],'/work/__PROJECT__');await sleep(250);out.none=dirsShown();
 G.body=grants([],[grant(1,{state:'revoked',revoked_at:'2026-10-28T10:00:00+00:00',revoked_by:'Ada',revoke_reason:''})],{available:false,unavailable_reason:'No directory can be shared on this installation: the administrator has not allowed any.'});
 fire(ids.refresh,'click');await sleep(250);ids['dirs-toggle'].click();await sleep(40);out.history=dirs();
 G.status=404;G.body=grants([grant(1)]);fire(ids.refresh,'click');await sleep(250);out.unreadable=dirsShown();
 G.status=200;as('owner','DELETED');fire(ids.refresh,'click');await sleep(250);out.deleted=dirsShown();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertFalse(seen["none"])
        self.assertTrue(seen["history"]["shown"], "stopped directories stay visible as history")
        self.assertIn("the administrator has not allowed any", seen["history"]["note"])
        self.assertEqual(("Directories (0)", "Not available here", False), (seen["history"]["title"], seen["history"]["sub"], seen["history"]["ask"]))
        self.assertFalse(seen["unreadable"], "a controller without the read shows no list")
        self.assertFalse(seen["deleted"])

    def test_every_text_is_set_as_text(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');G.body=grants([grant(1,{path:'/srv/<img src=x onerror=1>/data',granted_by:'<b>Ada</b>'})],[]);start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);
 out.row=ids['dirs-list'].children[0].textContent;out.tags=all(ids['dirs-list'],x=>x.tag==='img'||x.tag==='b').length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("/srv/<img src=x onerror=1>/data", seen["row"])
        self.assertIn("by <b>Ada</b>.", seen["row"])
        self.assertEqual(0, seen["tags"])


class StaticTests(unittest.TestCase):
    def test_the_markup_has_every_element_the_script_uses_and_the_script_builds_nothing_from_markup(self) -> None:
        html = page_text("dashboard.html")
        script = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        for element in ("project-directories", "dirs-toggle", "dirs-title", "dirs-sub", "dirs-detail", "dirs-note", "dirs-list", "dirs-revoked-title", "dirs-revoked", "dirs-ask"):
            self.assertRegex(html, rf'id="{element}"')
            self.assertIn(f"'{element}'", script)
        self.assertNotRegex(script, r"\.innerHTML|insertAdjacentHTML|outerHTML|document\.write")
        self.assertEqual(1, len(re.findall(r'id="dirs-toggle"[^>]*aria-expanded="false"[^>]*aria-controls="dirs-detail"', html)))

    def test_the_stylesheet_uses_tokens_only_and_gives_the_buttons_room(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        block = css[css.index("/* FC-32.2:"):]
        if "/* ECO-D-567" in block:
            block = block[:block.index("/* ECO-D-567")]
        self.assertNotRegex(block, r"#[0-9a-fA-F]{3,8}(?![\w-])|rgb\(|hsl\(")
        self.assertIn("min-block-size:44px", block)
        self.assertIn("overflow-wrap:anywhere", block)


# ---------------------------------------------------------------------------------------------------- the name and remote use (schema 95)
NAME_HELP = "Shown on step cards and stop messages in place of the folder's id. Up to 60 characters."
REMOTE_LABEL = "Let managed machines use a copy"
CONSENT = ("The managed machine that runs the step gets a read-only copy, deleted when the step's agent ends. "
           "If that machine crashes, loses power or is lost first, the copy can stay and ForgeCommand can't prove it's gone, so leave this off for files that must never leave this machine.")
INTERIM = "This version doesn't send copies yet. A step that needs this folder still stops if it would run on another machine."
MEMORY_LABEL = "Keep the copy in memory only"
MEMORY_HELP = ("Erased if the machine loses power, unless it was written to swap. Each machine's card on the Admin page says whether its swap is encrypted. "
               "Steps may wait longer for such a machine.")      # (RC-F2h: the picker does not know the machine, so it points at the Admin card)

CONSENT_HELPERS = r"""
const inputs=()=>all(card(),x=>x.tag==='input');
const memoryBox=()=>all(card(),x=>x.className==='dir-memory')[0];
const consentBox=()=>all(card(),x=>x.className==='dir-consent')[0];
const words=node=>all(node,x=>x.tag==='p'||x.tag==='span').map(p=>p.textContent);
"""


class ConsentCardTests(unittest.TestCase):
    def test_the_owner_names_the_folder_and_remote_use_is_off_until_ticked(self) -> None:
        seen = scenario(self, CONSENT_HELPERS + r"""
(async()=>{
 const out={};as('owner');seedDecision({default_name:'data'});start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 const [name,remote,memory]=inputs();
 out.first={types:inputs().map(i=>i.type),name:name.value,max:name.maxLength,remote:remote.checked,memoryShown:!memoryBox().hidden,consentShown:!consentBox().hidden,text:words(card())};
 remote.checked=true;fire(remote,'change',{});await sleep(20);
 out.ticked={memoryShown:!memoryBox().hidden,consentShown:!consentBox().hidden,memory:memory.checked,text:words(card())};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        first, ticked = seen["first"], seen["ticked"]
        self.assertEqual((["text", "checkbox", "checkbox"], "data", 60, False, False), (first["types"], first["name"], first["max"], first["remote"], first["memoryShown"]))
        self.assertIn(NAME_HELP, first["text"])
        self.assertIn(REMOTE_LABEL, first["text"])
        self.assertFalse(first["consentShown"])
        self.assertTrue(ticked["memoryShown"])
        self.assertTrue(ticked["consentShown"])
        self.assertFalse(ticked["memory"], "memory only is off by default")
        for line in (CONSENT, MEMORY_LABEL, MEMORY_HELP):
            self.assertIn(line, ticked["text"])
        self.assertNotIn(INTERIM, ticked["text"], "copies are sent now, so the card no longer says they are not")
        self.assertNotIn(INTERIM, first["text"])

    def test_allow_sends_the_name_and_the_consent_the_owner_chose(self) -> None:
        seen = scenario(self, CONSENT_HELPERS + r"""
(async()=>{
 const out={};as('owner');seedDecision({default_name:'data'});start(process.argv[1],'/work/__PROJECT__');await sleep(250);world.facts={state:'PENDING'};
 const [name,remote,memory]=inputs();
 name.value='Reference data';fire(name,'input',{});remote.checked=true;fire(remote,'change',{});memory.checked=true;fire(memory,'change',{});
 labelled(card(),'Allow read-only access').click();await sleep(80);out.facts=ids['sheet-body'].textContent;
 ids['sheet-confirm'].click();await sleep(120);out.sent=posts();
 seedDecision({default_name:'data'});fire(ids.refresh,'click');await sleep(250);
 const again=inputs();out.kept=[again[0].value,again[1].checked,again[2].checked];again[0].value='data';fire(again[0],'input',{});again[1].checked=false;fire(again[1],'change',{});
 labelled(card(),'Allow read-only access').click();await sleep(80);ids['sheet-confirm'].click();await sleep(120);out.sent2=posts().slice(1);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        (sent,) = seen["sent"]
        self.assertEqual({"choice": "recommended", "grant_name": "Reference data", "remote_ok": True, "require_memory": True}, sent["params"])
        self.assertIn("Reference data", seen["facts"])
        facts = seen["facts"]
        self.assertTrue(facts.startswith("Name"), facts)
        self.assertLess(facts.index("Name"), facts.index("Managed machines"))
        self.assertLess(facts.index("Managed machines"), facts.index("Directory"))
        self.assertIn("May use a copy, kept in memory only", facts)
        self.assertNotIn("Access", facts)
        self.assertEqual(["Reference data", True, True], seen["kept"], "a redraw keeps what the owner chose")
        self.assertEqual([{"choice": "recommended", "grant_name": "data", "remote_ok": False, "require_memory": False}], [item["params"] for item in seen["sent2"]],
                         "memory only is never sent without remote use")

    def test_the_list_shows_the_name_the_id_and_that_a_folder_may_leave_this_machine(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};as('owner');G.body=grants([grant(1,{name:'Reference data',remote_ok:true,require_memory:false}),grant(2,{name:null,remote_ok:false})],[]);
 start(process.argv[1],'/work/__PROJECT__');await sleep(250);ids['dirs-toggle'].click();await sleep(40);out.rows=dirs().rows.map(r=>r.text);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        named, plain = seen["rows"]
        self.assertTrue(named.startswith("Reference data"), named)
        self.assertIn("/srv/example/data", named)
        self.assertIn("dg-0000000000000001", named)
        self.assertIn("may leave this machine", named)
        self.assertTrue(plain.startswith("/srv/example/data2"), plain)
        self.assertNotIn("may leave this machine", plain)

    def test_the_new_words_are_set_as_text(self) -> None:
        seen = scenario(self, CONSENT_HELPERS + r"""
(async()=>{
 const out={};as('owner');seedDecision({default_name:'<b>x</b>'});start(process.argv[1],'/work/__PROJECT__');await sleep(250);
 out.name=inputs()[0].value;out.tags=all(card(),x=>x.tag==='b').length;console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("<b>x</b>", 0), (seen["name"], seen["tags"]))


class ConsentWordsGuardTests(unittest.TestCase):
    """The consent and the lost-machine words reach the page exactly as agreed."""

    def test_the_page_carries_the_agreed_words_verbatim(self) -> None:
        script = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        for line in (NAME_HELP, REMOTE_LABEL, CONSENT, MEMORY_LABEL, MEMORY_HELP):
            self.assertIn(line.replace("'", "\\'"), script)
        self.assertNotIn("DIRECTORY_INTERIM", script)
        self.assertNotIn("doesn\\'t send copies yet", script)
        self.assertIn("loses power or is lost first, the copy can stay and ForgeCommand can\\'t prove it\\'s gone", script)


if __name__ == "__main__":
    unittest.main()
