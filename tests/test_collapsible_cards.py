"""F-101: every card on the Admin and Status pages is collapsible, starts collapsed and keeps its state line (and anything that needs the person) visible.

Structure (read from the real templates): every card of both pages has the same markup, a heading that holds one button (aria-expanded, aria-controls, the title as its
name and the state line as its description) and a body that is hidden; the script draws no card by hand.  Behaviour (node, with the same tiny fake DOM the other page tests
use plus the real page markup): a page starts with every card collapsed, a click opens only its own card and the next click closes it, several can be open at once, a
card the page redraws keeps what the person opened, a new load starts collapsed, a collapsed header says whether anything is wrong, something that needs the person is
shown under the collapsed header (and only that), expanding shows everything once, and an information button in a header never toggles the card.
"""
from __future__ import annotations

import json
import re
import unittest
from html.parser import HTMLParser

from forgecommand import setup_setting
from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_info_toggles import Page, load
from tests.test_job_pages import JOBS
from tests.test_request_pages import TEMPLATES
from tests.test_status_pages import SHELL_DOM, STATUS_SCENARIO
from tests.composed_pages import page_text

VOID = {"meta", "link", "img", "input", "br", "hr", "source", "area", "base", "col", "embed", "wbr"}
# panels that are not cards: the access and session controls (like the token form) and the notice that the snapshot is unavailable
NOT_CARDS = {"admin.html": {"token-panel", "emergency-panel", "session-panel", "issued-panel", "denied-panel"}, "status.html": {"token-panel", "unavailable", "status-log"}}
CARD_PAGES = ("admin.html", "status.html")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Tree(HTMLParser):
    """The body of a template as nested {tag, attrs, kids} (text as strings), so a node test can build the real markup."""

    def __init__(self) -> None:
        super().__init__()
        self.root = {"tag": "body", "attrs": {}, "kids": []}
        self.stack = [self.root]
        self.skip = 0
        self.in_body = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "body":
            self.in_body = True
            return
        if not self.in_body:
            return
        if tag == "script":
            self.skip += 1
            return
        node = {"tag": tag, "attrs": {key: value or "" for key, value in attrs}, "kids": []}
        self.stack[-1]["kids"].append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID and tag != "script" and self.in_body and len(self.stack) > 1:
            self.stack.pop()

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.skip = max(0, self.skip - 1)
            return
        if not self.in_body or tag in VOID or tag == "body":
            return
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index]["tag"] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if self.in_body and not self.skip and data.strip():
            self.stack[-1]["kids"].append(data)


def tree(name: str) -> dict:
    parser = Tree()
    parser.feed(page_text(name))
    return parser.root


# The shared fake DOM, grown by what the cards need (moving a node, closest, before and after) and by the real markup of the page under test.
CARD_DOM = r"""
const TREE=__TREE__;
const THEME_FILE='THEME';
Node_.prototype.closest=function(selector){const wanted=selector.replace(/^\./,'');for(let node=this;node;node=node.parent){if(node.className&&(' '+node.className+' ').includes(' '+wanted+' '))return node;}return null;};
function detach(node){if(node&&node.parent){node.parent.kids=node.parent.kids.filter(k=>k!==node);node.parent=null;}}
const appendOriginal=Node_.prototype.append;
Node_.prototype.append=function(...nodes){nodes.forEach(n=>{if(typeof n!=='string')detach(n);});appendOriginal.apply(this,nodes);};
Node_.prototype.before=function(...nodes){const parent=this.parent;nodes.forEach(detach);parent.kids.splice(parent.kids.indexOf(this),0,...nodes);nodes.forEach(n=>{n.parent=parent;});};
Node_.prototype.after=function(...nodes){const parent=this.parent;nodes.forEach(detach);parent.kids.splice(parent.kids.indexOf(this)+1,0,...nodes);nodes.forEach(n=>{n.parent=parent;});};
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
doc.createElementNS=(namespace,tag)=>new Node_(tag);
doc.documentElement=new Node_('html');
function build(spec){
  const node=new Node_(spec.tag);
  Object.keys(spec.attrs).forEach(k=>{if(k==='class')node.className=spec.attrs[k];else if(k==='hidden')node.hidden=true;else node.setAttribute(k,spec.attrs[k]);});
  if(spec.attrs.id)ids[spec.attrs.id]=node;
  spec.kids.forEach(kid=>node.append(typeof kid==='string'?text(kid):build(kid)));
  return node;
}
function mountPage(){Object.keys(ids).forEach(k=>delete ids[k]);doc.body=new Node_('body');TREE.kids.forEach(kid=>doc.body.append(build(kid)));}
const byIdOriginal=doc.getElementById.bind(doc);
doc.getElementById=function(id){if(ids[id])return ids[id];let hit=null;walk(doc.body,n=>{if(!hit&&n.id===id)hit=n;});return hit||byIdOriginal(id);};
function loadTheme(window){new Function('document','window',fs.readFileSync(THEME_FILE,'utf8'))(doc,window);}
function press(node){const event={target:node,preventDefault(){}};(doc.listeners.click||[]).forEach(f=>f(event));}
const hasClass=(node,name)=>(' '+node.className+' ').includes(' '+name+' ');
const cardsIn=root=>all(root,n=>hasClass(n,'card'));
const toggleOf=card=>all(card,n=>hasClass(n,'card-toggle'))[0];
const bodyOf=card=>doc.getElementById(toggleOf(card).getAttribute('aria-controls'));
const summaryNode=card=>doc.getElementById(toggleOf(card).getAttribute('aria-describedby'));
const titleOf=card=>doc.getElementById(toggleOf(card).getAttribute('aria-labelledby')).textContent;
const slotOf=card=>all(card,n=>hasClass(n,'card-attention'))[0];
const stateOf=card=>({title:titleOf(card),summary:summaryNode(card).textContent,level:summaryNode(card).getAttribute('data-level'),expanded:toggleOf(card).getAttribute('aria-expanded'),bodyHidden:bodyOf(card).hidden});
const findCard=(root,title)=>cardsIn(root).find(c=>titleOf(c)===title);
const count=(root,predicate)=>all(root,predicate).length;
"""

ADMIN_CARDS = r"""
const MACHINE=(id,state,over)=>Object.assign({machine_id:id,status:state.toLowerCase(),state:state,qualification:state==='APPROVED'?'PASSED':'NONE',health:'connected',last_contact:'a minute ago',kind:'WORKER',running_jobs:0,
  certificate_expires_at:null,facts:{},self_test:{},endpoints:[],running:[],approval:null,repositories:[]},over||{});
const FULL=Object.assign({},OVERVIEW,{
  cloud:{readable:true,version:3,connections:'off',air_gapped_lock:false,can_remove_lock:true,new_projects_default:'local',line:'Cloud connections are off.',repositories:[{repository_id:'o/r',granted:false,words:'local only'}]},
  keys:{entry:{available:true,proof:'none',note:'Keys are typed here.',attempts_left:5},store:null,keys:[{name:'key-one',source:'encrypted',hosts:['api.example.test'],version:1,expires_on:null,users:[],status:'refused',status_words:'the provider refused it',fix:'rotate it'}]},
  models:{readable:true,version:2,connections:[],kinds:[],endpoints:[],executable_words:'The program a connection runs is set at the workstation command line.'},
  groups:{readable:true,version:3,words:'A group names several repositories that change together.',levels:['read'],can_apply:false,repositories:['o/r'],groups:[{group_id:'g-one',label:'Group one',members:['o/r'],pools:[],assignments:[],actions:[]}]},
  machines:{readable:true,words:'A machine joins with a one-time code.',worker_command:'forgecommand worker enroll',codes:[],repositories:['o/r'],trust_zones:['restricted'],trust_words:{},clusters:[],
    machines:[MACHINE('machine-waiting','QUARANTINED'),MACHINE('machine-ready','APPROVED',{approval:{trust_zone:'restricted',concurrency:1},trust_zone:'restricted',concurrency:1,repositories:['o/r']})]},
  sign_in_provider:{readable:true,configured:false,version:1,people:0,redirect_addresses:[],command:'forgecommand sign-in oidc configure'},
  emergency:{set_up:true,state:'ready',spent:true,waiting_for_acknowledgement:true,last_used_at:'2026-10-09T10:00:00+00:00'}});
const ROUTES=(overview)=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':()=>overview});
"""


def admin_scenario(body: str, page_tree: dict | None = None) -> str:
    marker = "new Function('document','window','fetch'"
    head, _, tail = ADMIN_NODE.rpartition(marker)
    patched = head + "loadTheme(w);" + marker + tail
    patched = patched.replace("  const w=win('/admin');", "  mountPage();const w=win('/admin');", 1)
    assert "mountPage();const w" in patched and "loadTheme(w);" in patched
    dom = CARD_DOM.replace("__TREE__", json.dumps(page_tree or tree("admin.html"))).replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js")))
    return patched + dom + ADMIN_CARDS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();"


STATUS_BASE = STATUS_SCENARIO.split("(async()=>{")[0]
STATUS_ROUTES = r"""
const READY_JOB={schema_version:'1.0',job_id:'rj-0123456789abcdef',state:'READY_TO_ACTIVATE',state_words:'Passed, waiting for your decision',active:true,fleet_id:'workstation-001',cause:'EXPIRED',actor:'phone',created_at:'2026-10-09T10:00:00+00:00',
  updated_at:'2026-10-09T10:02:00+00:00',finished_at:null,elapsed_seconds:125,message:'Every role passed. Activate Fleet workstation-001 now?',endpoints:[],cancel_requested:false,can_cancel:true,
  ready:{fleet_id:'workstation-001',plan_digest:'d'.repeat(64),needs_workstation:null,expires_at:'2026-10-09T12:02:00+00:00',models:[{endpoint_id:'local-primary',qualification:{kind:'QUICK',roles:['implementation'],expires_at:'2026-11-08T10:00:00+00:00'}}]}};
const STATUS_ACTIONS=['fleet.activate_requalified','fleet.requalify_cancel','jobs.assign'];
function routes(extra){
  const table={'/api/v1/session':SESSION(STATUS_ACTIONS),'/api/v1/health-summary':OKHEALTH({level:'amber',headline:'1 area needs attention: Model servers.'}),'/api/v1/capacity':CAPACITY,
    '/api/v1/timeline':url=>response(200,TIMELINE((url.match(/kind=([a-z]+)/)||[])[1])),'/api/v1/fleet-requalify':{schema_version:'1.0',eligibility:{code:'NONE',eligible:false},job:READY_JOB},'/api/v1/fleet':FLEET,
    '/api/v1/dashboard':{data:{work_counts:{QUEUED:2},active_tasks:[],local_integration:[],publications:[]},meta:{collected_at:'t',audit_high_watermark:3}}};
  return Object.assign(table,extra||{});
}
function startStatus(extra){return boot(['SHELL','STATUS'],'/status',routes(extra));}
"""


BOOT_WITH_CARDS = r"""
const bootOriginal=boot;
boot=function(files,pathname,routes){mountPage();return bootOriginal(['THEME'].concat(files),pathname,routes);};      // the real markup, and the shared theme script, before the page's own scripts
"""


def status_scenario(body: str, base: str = STATUS_BASE) -> str:
    dom = CARD_DOM.replace("__TREE__", json.dumps(tree("status.html"))).replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js")))
    start = base + dom + ("" if "const E=" in base else "const E=id=>doc.getElementById(id);\n") + BOOT_WITH_CARDS + STATUS_ROUTES
    return start + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();"


def finish(scenario: str) -> str:
    return scenario.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js"))) \
                   .replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js")))


class CardStructureTests(unittest.TestCase):
    def test_every_panel_is_a_card_with_a_header_button_and_a_hidden_body_or_a_named_exception(self) -> None:
        total = 0
        for name in CARD_PAGES:
            page = load(name)
            ids = {element["attrs"]["id"]: element for element in page.elements if "id" in element["attrs"]}
            panels = [element for element in page.elements if element["tag"] == "section" and "panel" in element["classes"]]
            for panel in panels:
                identifier = panel["attrs"].get("id", "")
                if identifier in NOT_CARDS[name] or (not identifier and "unavailable" in panel["classes"]):
                    continue
                with self.subTest(name, panel=identifier):
                    total += 1
                    self.assertIn("card", panel["classes"], "a panel that is not a card must be named as an exception here")
                    key = panel["attrs"].get("data-card")
                    self.assertTrue(key)
                    toggle = ids[f"card-{key}-toggle"]
                    self.assertEqual("button", toggle["tag"])
                    self.assertIn("card-toggle", toggle["classes"])
                    self.assertEqual("button", toggle["attrs"]["type"])
                    self.assertEqual("false", toggle["attrs"]["aria-expanded"], "every card starts collapsed")
                    self.assertEqual(f"card-{key}-body", toggle["attrs"]["aria-controls"])
                    body = ids[f"card-{key}-body"]
                    self.assertTrue(body["hidden"], "the body is hidden until the card is opened")
                    self.assertIn("card-body", body["classes"])
                    self.assertIn(toggle["attrs"]["aria-labelledby"], ids)                        # the title names the button
                    self.assertEqual(f"card-{key}-summary", toggle["attrs"]["aria-describedby"])    # the state line describes it
                    self.assertIn(f"card-{key}-summary", ids)
                    slot = ids[f"card-{key}-attention"]
                    self.assertTrue(slot["hidden"])
                    self.assertEqual("group", slot["attrs"].get("role"))
        self.assertGreaterEqual(total, 21)

    def test_the_button_sits_inside_the_heading_and_the_heading_keeps_its_level(self) -> None:
        for name in CARD_PAGES:
            html = page_text(name)
            buttons = re.findall(r'<(h[1-6]) class="card-heading"><button type="button" id="card-[a-z-]+-toggle" class="card-toggle"', html)
            with self.subTest(name):
                self.assertGreaterEqual(len(buttons), 8)
                self.assertEqual({"h2"}, set(buttons), "a panel's title stays an h2")
            self.assertEqual(html.count('class="card-toggle"'), html.count('<h2 class="card-heading"><button'))
            self.assertNotRegex(html, r'<button[^>]*class="card-toggle"[^>]*>[^<]*<button')

    def test_the_scripts_draw_every_card_through_the_shared_helper(self) -> None:
        admin = (TEMPLATES / "admin.js").read_text()
        status = (TEMPLATES / "status.js").read_text()
        theme = (TEMPLATES / "theme.js").read_text()
        self.assertIn("window.ForgeCards.card(", admin)
        self.assertIn("window.ForgeCards.card(", status)
        # a card is drawn only by the helper: the places that still draw an item by hand are plain content inside a card (sign-in rows, previews, the one-time secret boxes, the Fleet notice that must never be hidden inside a collapsed card)
        by_hand = [match.start() for match in re.finditer(r"el\('(?:div|article)','item[^']*'\)", admin)]
        names = []
        for position in by_hand:
            functions = list(re.finditer(r"^function (\w+)\(", admin[:position], re.M))
            names.append(functions[-1].group(1))
        # (card and infoCard draw the plain block that stands in when the shared script did not load)
        self.assertEqual({"card", "infoCard", "renderSignIns", "renderProjectAddNotices", "renderEmergency", "renderFleetNotice", "lastJobNotice", "renderPreviews", "showRetype", "showSetupCode", "showIssued", "showEnrollmentCode"}, set(names), names)      # FC-31.9f2: lastJobNotice is the Fleet notice for a failed job, never hidden like renderFleetNotice
        in_helper = status[status.index("function cardBox("):status.index("function shellUpdated")]
        outside = status.replace(in_helper, "")
        records = [outside[:match.start()].rsplit("function ", 1)[1].split("(")[0] for match in re.finditer(r"el\('article','item", outside)]
        self.assertEqual(["renderIntegration", "renderPublications"], records, "the Status page draws its cards through cardBox; these two draw one-line records inside a card")
        self.assertEqual(0, len(re.findall(r"\.append\(card\)|target\.append\(item\)", admin)))
        # one delegated handler, nothing stored
        section = theme[theme.index("F-101"):]      # (FC-31.0: the card helper is now the last part of the file; the theme switch that followed it is gone)
        self.assertIn("document.addEventListener('click',flipCard)", section)
        self.assertIn("window.ForgeCards", section)
        for storage in ("Storage", "localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(storage, section)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            self.assertNotIn(forbidden, section)

    def test_the_style_gives_the_header_a_touch_target_a_focus_ring_and_the_shared_arrow(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        block = css[css.index("F-101"):]
        self.assertIn("button.card-toggle{", block)
        self.assertRegex(block, r"button\.card-toggle\{[^}]*min-block-size:44px")
        self.assertRegex(block, r"button\.card-toggle\{[^}]*inline-size:100%")           # the whole header row is the target
        self.assertIn("button.card-toggle:focus-visible{outline:3px solid", block)
        self.assertNotIn("card-chevron", css)                                           # the one shared arrow replaced it (FC-37.12)
        self.assertIn(".card-body[hidden],.card-attention[hidden]", block)
        for level, shape in (("ok", "2713"), ("amber", "25B2"), ("red", "25A0")):                 # a shape beside the words, never colour alone
            self.assertRegex(block, rf'\.card-summary\[data-level={level}\][^{{]*::before\{{content:"\\{shape}')
        for token in re.findall(r"var\((--[a-z0-9-]+)\)", block):
            self.assertIn(f"{token}:", css, token)                                         # only the existing colour tokens
        self.assertIn("prefers-reduced-motion", block)


class AdminCardTests(unittest.TestCase):
    def run_admin(self, body: str) -> dict:
        return run_node(self, admin_scenario(body), "admin.js")

    def test_an_accounts_state_pill_sits_in_its_table_row_state_cell(self) -> None:      # FC-31.6e3a (D-124)
        seen = self.run_admin("""
          const rows=[{name:'sum-last',account_id:'ac-1',role:'admin',state:'active',removed:false,last_admin:true,devices:[],password:true,sessions:0,setup_code:null,setup_code_expired:false},
            {name:'sum-off',account_id:'ac-2',role:'operator',state:'disabled',removed:false,last_admin:false,devices:[],password:true,sessions:0,setup_code:null,setup_code_expired:false},
            {name:'sum-odd',account_id:'ac-3',role:'operator',state:'paused',removed:false,last_admin:false,devices:[],password:true,sessions:0,setup_code:null,setup_code_expired:false}];
          boot(ROUTES(Object.assign({},FULL,{people:rows})));await sleep(150);
          const one=title=>{const row=all(E('people'),n=>n.tag==='tr'&&all(n,x=>x.tag==='strong'&&x.textContent===title).length)[0];const cell=all(row,n=>n.attrs['data-label']==='State')[0];const mark=all(cell,n=>hasClass(n,'pill'))[0];
            return {cls:mark.className,word:mark.kids[1].textContent,expanded:stateOf(E('card-people')).expanded,inName:all(row.kids[0],n=>hasClass(n,'pill')).length,rowText:row.textContent};};
          out.last=one('sum-last');out.off=one('sum-off');out.odd=one('sum-odd');
        """)
        self.assertEqual(("pill ok", "Active", 0), (seen["last"]["cls"], seen["last"]["word"], seen["last"]["inName"]))
        self.assertIn("The last active administrator", seen["last"]["rowText"])
        self.assertEqual(("pill warn", "Disabled", "true"), (seen["off"]["cls"], seen["off"]["word"], seen["off"]["expanded"]))
        self.assertEqual(("pill", "State not recognized", 0), (seen["odd"]["cls"], seen["odd"]["word"], seen["odd"]["inName"]))

    def test_every_admin_card_starts_collapsed_after_the_page_loads(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          const cards=cardsIn(E('admin-sections'));
          out.count=cards.length;out.states=cards.map(stateOf);
          out.noButton=cards.filter(c=>!toggleOf(c)).length;
          out.panels=cards.filter(c=>hasClass(c,'panel')).length;out.titles=cards.map(titleOf);
        """)
        self.assertGreaterEqual(seen["count"], 25)
        self.assertEqual(25, seen["panels"])                                           # (FC-PX-7 W1 added the two Maintenance cards; FC-20.6 added the Skills and tool connections card; FC-43d2b the Fleet and qualification card; H-05 h05g1 the Certificates card; FC-NOFILE NF3c the Settings card; FC-AGENT-CONFIG-UI the Agent setup card; FC-ADMIN-NETSTMT the Model server network card; PX-1c, PX-1d and PX-1f-3 the Security assessments, Plan templates and Adapters cards)
        self.assertEqual(0, seen["noButton"])
        for state in seen["states"]:
            if state["title"] == "Accounts":                                                         # (FC-31.9c: the Accounts table is the first thing the page shows, so that card opens once)
                self.assertEqual(("true", False), (state["expanded"], state["bodyHidden"]), state)
                continue
            self.assertEqual(("false", True), (state["expanded"], state["bodyHidden"]), state)
        for title in ("Accounts", "machine-waiting · quarantined", "Air-gapped lock", "Recent sign-ins and refusals"):
            self.assertIn(title, seen["titles"])

    def test_a_click_opens_a_card_and_the_next_click_closes_it_and_several_can_be_open(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          const people=E('card-people'),devices=E('card-devices'),keys=E('card-keys');
          out.start=[people,devices,keys].map(c=>stateOf(c).expanded);
          press(toggleOf(people));out.afterOpen=stateOf(people);
          press(toggleOf(devices));press(toggleOf(keys));
          out.several=[people,devices,keys].map(c=>stateOf(c).expanded+'/'+stateOf(c).bodyHidden);
          press(toggleOf(devices));
          out.afterClose=[people,devices,keys].map(c=>stateOf(c).expanded+'/'+stateOf(c).bodyHidden);
          press(toggleOf(people).children[0]);      // a click on the title inside the button counts
          out.afterTitleClick=stateOf(people).expanded;
        """)
        self.assertEqual(["true", "false", "false"], seen["start"])                                  # (the Accounts card opens once when the page first shows its sections)
        self.assertEqual({"title": "Accounts", "summary": "2 accounts", "level": "none", "expanded": "false", "bodyHidden": True}, seen["afterOpen"])
        self.assertEqual(["false/true", "true/false", "true/false"], seen["several"])
        self.assertEqual(["false/true", "false/true", "true/false"], seen["afterClose"])
        self.assertEqual("true", seen["afterTitleClick"])

    def test_a_card_the_page_redraws_keeps_what_the_person_opened_and_a_new_load_starts_collapsed(self) -> None:
        seen = self.run_admin("""
          const w=boot(ROUTES(FULL));await sleep(150);
          press(toggleOf(E('card-people')));
          press(toggleOf(findCard(E('card-devices'),'alex-phone')));press(toggleOf(findCard(E('card-devices'),'alex-phone')));    // opened, then closed again
          press(toggleOf(findCard(E('card-devices'),'alex-reader')));
          E('refresh').click();await sleep(150);                                  // the page draws all its lists again
          out.redrawn=[stateOf(findCard(E('card-devices'),'alex-phone')).expanded,stateOf(findCard(E('card-devices'),'alex-reader')).expanded];
          out.panelStill=stateOf(E('card-people')).expanded;
          const fresh=win('/admin');loadTheme(fresh);                              // a new page load
          out.known=[fresh.ForgeCards.isOpen('devices/alex-reader'),w.ForgeCards.isOpen('devices/alex-reader')];
          const reborn=fresh.ForgeCards.card('devices/alex-reader','alex-reader','read-only');
          out.reborn=[toggleOf(reborn.root).getAttribute('aria-expanded'),reborn.body.hidden];
        """)
        self.assertEqual(["false", "true"], seen["redrawn"])
        self.assertEqual("false", seen["panelStill"])                                    # (the person closed the Accounts card: a redraw keeps it closed)
        self.assertEqual([False, True], seen["known"])
        self.assertEqual(["false", True], seen["reborn"])

    def test_a_collapsed_header_says_what_is_wrong_in_words_with_a_level_for_the_shape(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          const get=id=>stateOf(E('card-'+id));
          out.people=get('people');out.keys=get('keys');out.machines=get('machines');out.signins=get('signins');out.emergency=get('emergency-status');
          out.cloud=get('cloud');out.policies=get('policies');out.provider=get('provider');out.devices=get('devices');
          out.keyCard=stateOf(findCard(E('card-keys'),'key-one'));
          out.sessionPanelIsNoCard=hasClass(E('session-panel'),'card');
        """)
        self.assertEqual("2 accounts", seen["people"]["summary"])
        self.assertEqual("1 key · 1 need attention", seen["keys"]["summary"])
        self.assertEqual("amber", seen["keys"]["level"])
        self.assertEqual("2 machines · 1 machine waiting for approval", seen["machines"]["summary"])
        self.assertEqual("amber", seen["machines"]["level"])
        self.assertEqual("2 recent entries · 1 refused", seen["signins"]["summary"])
        self.assertEqual("amber", seen["signins"]["level"])
        self.assertIn("not acknowledged", seen["emergency"]["summary"])
        self.assertEqual("amber", seen["emergency"]["level"])
        self.assertEqual("connections off · 0 of 1 repositories with cloud access", seen["cloud"]["summary"])
        self.assertEqual("not available", seen["policies"]["summary"])          # a card whose data is missing says so
        self.assertEqual("off", seen["provider"]["summary"])
        self.assertEqual("3 active tokens · 1 belong to nobody", seen["devices"]["summary"])
        self.assertIn("needs attention", seen["keyCard"]["summary"])
        self.assertEqual("amber", seen["keyCard"]["level"])
        self.assertFalse(seen["sessionPanelIsNoCard"])

    def test_something_that_needs_the_person_is_shown_under_the_collapsed_header_and_only_that(self) -> None:
        seen = self.run_admin("""
          const w=boot(ROUTES(FULL));await sleep(150);
          const panel=E('card-machines'),slot=E('card-machines-attention'),body=E('card-machines-body');
          const inSlot=()=>all(slot,n=>hasClass(n,'card')&&n.parent!==null).map(titleOf);
          const titlesIn=root=>cardsIn(root).map(titleOf);
          const waiting='machine-waiting · quarantined',ready='machine-ready · approved';
          out.collapsed={expanded:stateOf(panel).expanded,slotHidden:slot.hidden,slotCards:inSlot(),bodyHidden:body.hidden,bodyCards:titlesIn(body),
            slotButtons:buttons(slot).map(b=>b.textContent).filter(t=>t!==''&&!t.startsWith(waiting)),slotText:slot.textContent};
          // the waiting machine is itself collapsed: its header and its Approve / Refuse buttons are what shows
          const machine=findCard(slot,waiting);
          out.machineCollapsed=stateOf(machine);out.machineSlotButtons=buttons(slotOf(machine)).map(b=>b.textContent);out.machineBodyHidden=bodyOf(machine).hidden;
          out.readyShown=titlesIn(slot).includes(ready);
          press(toggleOf(panel));      // expand
          out.expanded={slotHidden:slot.hidden,slotCards:inSlot(),bodyHidden:body.hidden,bodyCards:titlesIn(body),waitingCount:count(panel,n=>hasClass(n,'card-title')&&n.textContent===waiting),
            approveCount:count(panel,n=>n.tag==='button'&&n.textContent==='Approve')};
          press(toggleOf(panel));      // collapse again: back to the header and what needs the person
          out.again={slotHidden:slot.hidden,slotCards:inSlot(),bodyHidden:body.hidden,approveCount:count(panel,n=>n.tag==='button'&&n.textContent==='Approve')};
          // the machine is approved meanwhile: nothing needs the person any more
          const approved=JSON.parse(JSON.stringify(FULL));approved.machines.machines[0].state='APPROVED';approved.machines.machines[0].qualification='PASSED';
          boot(ROUTES(approved));await sleep(150);
          const panel2=E('card-machines'),slot2=E('card-machines-attention');
          out.cleared={slotHidden:slot2.hidden,slotCards:cardsIn(slot2).length,summary:stateOf(panel2).summary};
        """)
        c = seen["collapsed"]
        self.assertEqual(("false", False, True), (c["expanded"], c["slotHidden"], c["bodyHidden"]))
        self.assertEqual(["machine-waiting · quarantined"], c["slotCards"])                # only the machine that needs the person
        self.assertNotIn("machine-waiting · quarantined", c["bodyCards"])            # it is under the header, not also in the hidden body
        self.assertEqual(["What are these?", "machine-ready · approved"], c["bodyCards"])
        self.assertIn("Approve", c["slotText"])
        self.assertEqual(("waiting for approval", "false", True), (seen["machineCollapsed"]["summary"], seen["machineCollapsed"]["expanded"], seen["machineBodyHidden"]))
        self.assertEqual(["Approve", "Refuse", "Revoke"], seen["machineSlotButtons"])
        self.assertFalse(seen["readyShown"])
        e = seen["expanded"]
        self.assertEqual((True, False), (e["slotHidden"], e["bodyHidden"]))
        self.assertEqual([], e["slotCards"])
        self.assertEqual(["What are these?", "machine-waiting · quarantined", "machine-ready · approved"], e["bodyCards"])    # everything, in its normal place
        self.assertEqual((1, 1), (e["waitingCount"], e["approveCount"]), "shown once, not twice")
        a = seen["again"]
        self.assertEqual((False, True, ["machine-waiting · quarantined"], 1), (a["slotHidden"], a["bodyHidden"], a["slotCards"], a["approveCount"]))
        self.assertEqual((True, 0), (seen["cleared"]["slotHidden"], seen["cleared"]["slotCards"]))
        self.assertIn("none waiting for approval", seen["cleared"]["summary"])

    def test_the_emergency_acknowledgement_waits_under_the_collapsed_header(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          const slot=E('card-emergency-status-attention');
          out.collapsed={hidden:slot.hidden,text:slot.textContent,buttons:buttons(slot).map(b=>b.textContent),bodyHidden:E('card-emergency-status-body').hidden};
          press(toggleOf(E('card-emergency-status')));
          out.expanded={hidden:slot.hidden,acknowledgeButtons:count(E('card-emergency-status'),n=>n.tag==='button'&&n.textContent==='Acknowledge')};
          const calm=JSON.parse(JSON.stringify(FULL));calm.emergency.waiting_for_acknowledgement=false;
          boot(ROUTES(calm));await sleep(150);
          out.calm={hidden:E('card-emergency-status-attention').hidden,summary:stateOf(E('card-emergency-status')).summary};
        """)
        self.assertEqual((False, ["Acknowledge"], True), (seen["collapsed"]["hidden"], seen["collapsed"]["buttons"], seen["collapsed"]["bodyHidden"]))
        self.assertIn("has not been acknowledged", seen["collapsed"]["text"])
        self.assertEqual((True, 1), (seen["expanded"]["hidden"], seen["expanded"]["acknowledgeButtons"]))
        self.assertTrue(seen["calm"]["hidden"])
        self.assertNotIn("not acknowledged", seen["calm"]["summary"])

    def test_a_one_time_secret_is_shown_outside_the_collapsed_cards_and_stays_until_it_is_dismissed(self) -> None:
        seen = self.run_admin("""
          const TOKEN2='fct1.fedcba9876543210.'+'cd'.repeat(32);
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
            '/api/v1/admin/preview':PREVIEW('Issue a token',['A new token']),
            '/api/v1/intents':()=>response(200,{outcome:'SUCCEEDED',result:{device:'team-tablet',account:'team-reviewer',access:'read-only',expires_at:'2027-01-01T00:00:00+00:00'},
              once:{token:TOKEN2,sign_in_link:'https://forge.example.test/#token='+TOKEN2,qr_svg:'<svg xmlns="http://www.w3.org/2000/svg"></svg>',qr_encodes:'the sign-in link'}})});
          await sleep(150);
          out.before=cardsIn(E('admin-sections')).every(c=>stateOf(c).expanded===(stateOf(c).title==='Accounts'?'true':'false'));      // (the Accounts card opens once, FC-31.9c)
          E('devices-issue').click();await sleep(30);
          field('admin-field-device').value='team-tablet';field('admin-field-account').value='team-reviewer';
          E('admin-review').click();await sleep(60);E('admin-confirm').click();await sleep(150);
          const panel=E('issued-panel');
          out.shown={hidden:panel.hidden,text:E('issued-body').textContent.includes(TOKEN2),insideACard:panel.closest('.card')!==null};
          out.cardsStill=cardsIn(E('admin-sections')).every(c=>stateOf(c).expanded===(stateOf(c).title==='Accounts'?'true':'false'));
          press(toggleOf(E('card-devices')));press(toggleOf(E('card-devices')));
          out.stillShown=!panel.hidden;
          E('issued-done').click();
          out.after={hidden:panel.hidden,gone:!JSON.stringify(Object.values(ids).map(n=>n.textContent)).includes('cdcdcdcd')};
        """)
        self.assertTrue(seen["before"])
        self.assertEqual((False, True, False), (seen["shown"]["hidden"], seen["shown"]["text"], seen["shown"]["insideACard"]))
        self.assertTrue(seen["cardsStill"], "showing the secret does not open or close any card")
        self.assertTrue(seen["stillShown"], "it stays until the person dismisses it")
        self.assertEqual((True, True), (seen["after"]["hidden"], seen["after"]["gone"]))

    def test_the_two_cloud_folds_are_titled_by_what_they_hold(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          out.titles=cardsIn(E('cloud')).map(titleOf);
          const holds=title=>{const card=findCard(E('cloud'),title);return card?bodyOf(card).textContent:'';};
          out.now=holds('What applies now');out.toggle=holds('On or off');
        """)
        self.assertEqual(["What applies now", "On or off"], seen["titles"][:2])
        self.assertNotIn("Cloud connections", seen["titles"])
        self.assertIn("Cloud connections are off.", seen["now"])
        self.assertIn("Turn cloud connections on", seen["toggle"])

    def test_a_marked_command_in_a_setting_is_drawn_as_code(self) -> None:
        row = {"key": "omp_executable", "title": "Agent tool program", "kind": "scalar", "terminal_only": True, "current": "/opt/example/tool",
               "does": "The program workers are launched with.", "takes_effect": setup_setting.LIVE_AGENT_PROGRAM}
        seen = self.run_admin("""
          boot(ROUTES(Object.assign({},FULL,{settings:{readable:true,settings:[%s]}})));await sleep(150);
          const card=findCard(E('settings'),'Agent tool program');
          out.text=bodyOf(card).textContent;out.code=all(card,n=>n.tag==='code').map(n=>n.textContent);
        """ % json.dumps(row))
        self.assertNotIn("`", seen["text"])
        self.assertEqual(["forgecommand agent-tool qualify", "forgecommand agent-tool activate"], seen["code"])
        self.assertIn(setup_setting.LIVE_AGENT_PROGRAM.replace("`", ""), seen["text"])

    def test_an_information_button_in_a_header_works_and_does_not_toggle_the_card(self) -> None:
        seen = self.run_admin("""
          boot(ROUTES(FULL));await sleep(150);
          const card=findCard(E('cloud'),'What applies now');
          const info=all(card,n=>hasClass(n,'info-toggle'))[0];
          const panel=doc.getElementById(info.getAttribute('aria-controls'));
          out.start={card:stateOf(card).expanded,panelHidden:panel.hidden,infoInHeading:toggleOf(card).closest('.info-toggle')===null,insideToggle:all(toggleOf(card),n=>hasClass(n,'info-toggle')).length};
          press(info);
          out.afterInfo={card:stateOf(card).expanded,bodyHidden:stateOf(card).bodyHidden,panelHidden:panel.hidden,expanded:info.getAttribute('aria-expanded')};
          press(toggleOf(card));
          out.afterCard={card:stateOf(card).expanded,panelHidden:panel.hidden};
          press(info);
          out.afterInfoAgain={card:stateOf(card).expanded,panelHidden:panel.hidden};
        """)
        self.assertEqual(("false", True, True, 0), (seen["start"]["card"], seen["start"]["panelHidden"], seen["start"]["infoInHeading"], seen["start"]["insideToggle"]))
        self.assertEqual({"card": "false", "bodyHidden": True, "panelHidden": False, "expanded": "true"}, seen["afterInfo"])     # the explanation shows; the card stays collapsed
        self.assertEqual({"card": "true", "panelHidden": False}, seen["afterCard"])
        self.assertEqual({"card": "true", "panelHidden": True}, seen["afterInfoAgain"])


class StatusCardTests(unittest.TestCase):
    def run_status(self, body: str, base: str | None = None) -> dict:
        return run_node(self, finish(status_scenario(body, base or STATUS_BASE)), "status.js")

    def test_every_status_card_starts_collapsed_after_the_page_loads(self) -> None:
        seen = self.run_status("""
          startStatus();await sleep(250);
          const cards=cardsIn(doc.body);
          out.count=cards.length;out.states=cards.map(stateOf);out.titles=cards.map(titleOf);out.panels=cards.filter(c=>hasClass(c,'panel')).length;
          out.noButton=cards.filter(c=>!toggleOf(c)).length;
        """)
        self.assertGreaterEqual(seen["count"], 13)
        self.assertEqual(0, seen["noButton"])
        for state in seen["states"]:
            self.assertEqual(("false", True), (state["expanded"], state["bodyHidden"]), state)
        for title in ("Health summary", "Fleet and qualification", "Workers and capacity", "Recent events", "Exact work counts", "Active work", "Integration and publication",
                      "Model servers", "Controller", "Active Fleet: workstation-001", "Qualification of each role", "Requalify the Fleet"):
            self.assertIn(title, seen["titles"])

    def test_a_click_opens_a_card_the_next_click_closes_it_and_a_redraw_keeps_it_open(self) -> None:
        seen = self.run_status("""
          startStatus();await sleep(250);
          const health=E('card-health'),fleet=E('card-fleet'),events=E('card-events');
          press(toggleOf(health));press(toggleOf(fleet));
          out.two=[health,fleet,events].map(c=>stateOf(c).expanded+'/'+stateOf(c).bodyHidden);
          const servers=findCard(health,'Model servers');
          press(toggleOf(servers));out.row=[stateOf(servers).expanded,stateOf(findCard(health,'Controller')).expanded];
          ids.refresh.click();await sleep(250);              // the health rows and the Fleet are drawn again
          const again=findCard(E('card-health'),'Model servers');
          out.redrawn=[stateOf(again).expanded,stateOf(findCard(E('card-health'),'Controller')).expanded,stateOf(E('card-health')).expanded];
          press(toggleOf(again));out.closed=stateOf(findCard(E('card-health'),'Model servers')).expanded;
          press(toggleOf(health));out.panelClosed=stateOf(E('card-health')).expanded+'/'+stateOf(E('card-health')).bodyHidden;
        """)
        self.assertEqual(["true/false", "true/false", "false/true"], seen["two"])
        self.assertEqual(["true", "false"], seen["row"])
        self.assertEqual(["true", "false", "true"], seen["redrawn"])
        self.assertEqual("false", seen["closed"])
        self.assertEqual("false/true", seen["panelClosed"])

    def test_a_collapsed_status_header_says_the_state_in_words(self) -> None:
        seen = self.run_status("""
          startStatus();await sleep(250);
          const get=id=>stateOf(E('card-'+id));
          out.health=get('health');out.fleet=get('fleet');out.capacity=get('capacity');out.events=get('events');out.counts=get('counts');
          const rows=cardsIn(E('card-health')).filter(c=>c.dataset&&c.dataset.area);
          out.rows=rows.map(stateOf);out.areas=rows.map(c=>c.dataset.area);
          out.fleetCard=stateOf(findCard(E('card-fleet'),'Active Fleet: workstation-001'));
        """)
        self.assertEqual("Attention: 1 area needs attention: Model servers.", seen["health"]["summary"])
        self.assertEqual("amber", seen["health"]["level"])
        rows = dict(zip(seen["areas"], seen["rows"]))
        self.assertEqual(("Needs attention soon · Attention", "amber"), (rows["model_servers"]["summary"], rows["model_servers"]["level"]))
        self.assertEqual(("Healthy · OK", "ok"), (rows["controller"]["summary"], rows["controller"]["level"]))
        self.assertIn("Fleet workstation-001 is active", seen["fleet"]["summary"])
        self.assertIn("requalification results need your decision", seen["fleet"]["summary"])
        self.assertEqual("amber", seen["fleet"]["level"])
        self.assertIn("1 of 4 model slot(s) in use", seen["capacity"]["summary"])
        self.assertIn("did not succeed", seen["capacity"]["summary"])
        self.assertEqual("amber", seen["capacity"]["level"])
        self.assertEqual("1 shown, newest first", seen["events"]["summary"])
        self.assertEqual("active", seen["fleetCard"]["summary"])

    def test_a_decision_waiting_for_the_person_shows_under_the_collapsed_fleet_header_and_only_there_once(self) -> None:
        seen = self.run_status("""
          startStatus();await sleep(250);
          const fleet=E('card-fleet'),slot=E('card-fleet-attention'),body=E('card-fleet-body');
          const titlesIn=root=>cardsIn(root).map(titleOf);
          out.collapsed={slotHidden:slot.hidden,slot:titlesIn(slot),bodyHidden:body.hidden,buttons:buttons(slot).filter(b=>!hasClass(b,'card-toggle')).map(b=>b.textContent),slotText:slot.textContent.includes('Roles that passed')};
          labelled(slot,'Activate Fleet workstation-001 now').click();await sleep(60);       // the confirmation sheet works unchanged
          out.sheet={hidden:ids['rq-sheet'].hidden,title:ids['rq-sheet-title'].textContent};
          press(toggleOf(fleet));
          out.expanded={slotHidden:slot.hidden,slot:titlesIn(slot).length,count:count(fleet,n=>hasClass(n,'card-title')&&n.textContent==='Activate Fleet workstation-001 now?'),
            activate:count(fleet,n=>n.tag==='button'&&n.textContent==='Activate Fleet workstation-001 now'),sheetOutsideBody:!body.contains(ids['rq-sheet'])};
          press(toggleOf(fleet));out.again={slotHidden:slot.hidden,slot:titlesIn(slot)};
        """)
        c = seen["collapsed"]
        self.assertEqual((False, True), (c["slotHidden"], c["bodyHidden"]))
        self.assertEqual(["Activate Fleet workstation-001 now?"], c["slot"])
        self.assertEqual(["Activate Fleet workstation-001 now", "Not now"], c["buttons"])
        self.assertEqual({"hidden": False, "title": "Activate Fleet workstation-001 now?"}, seen["sheet"])
        e = seen["expanded"]
        self.assertEqual((True, 0, 1, 1, True), (e["slotHidden"], e["slot"], e["count"], e["activate"], e["sheetOutsideBody"]))
        self.assertEqual((False, ["Activate Fleet workstation-001 now?"]), (seen["again"]["slotHidden"], seen["again"]["slot"]))

    def test_the_jobs_card_says_when_work_is_waiting_and_an_information_button_does_not_toggle_it(self) -> None:
        seen = self.run_status("""
          jboot(OPERATOR,JOBLISTS());await sleep(400);
          const card=E('jobs-panel');
          out.hidden=card.hidden;out.state=stateOf(card);
          const info=all(card,n=>hasClass(n,'info-toggle'))[0];
          out.infoInHeadingLine=info.parent.className;
          press(info);out.afterInfo={card:stateOf(card).expanded,helpHidden:E('jobs-help').hidden};
          const job=findCard(card,'Answerer: answer questions and sort requests');
          out.job=stateOf(job);out.jobs=cardsIn(card).filter(c=>!hasClass(c,'panel')).map(c=>stateOf(c).expanded);
          press(toggleOf(card));out.opened=stateOf(card).expanded;
        """, base=SHELL_DOM + JOBS)
        self.assertFalse(seen["hidden"])
        self.assertEqual("amber", seen["state"]["level"])
        self.assertIn("work is waiting for 1", seen["state"]["summary"])
        self.assertEqual("info-line", seen["infoInHeadingLine"])
        self.assertEqual({"card": "false", "helpHidden": False}, seen["afterInfo"])
        self.assertEqual("amber", seen["job"]["level"])
        self.assertEqual("work is waiting for this job", seen["job"]["summary"])
        self.assertEqual(["false", "false", "false", "false"], seen["jobs"])
        self.assertEqual("true", seen["opened"])


class SharedHelperTests(unittest.TestCase):
    def test_the_helper_builds_the_same_markup_for_a_card_drawn_in_script(self) -> None:
        scenario = "const THEME_FILE=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n" + SHELL_DOM + CARD_DOM.replace("const THEME_FILE='THEME';", "").replace("__TREE__", "{tag:'body',attrs:{},kids:[]}") + r"""
          const w=win('/');loadTheme(w);
          const made=w.ForgeCards.card('a/b','Title','one line',{level:'red'});
          doc.body.append(made.root);
          const card=made.root;
          const out={tag:made.heading.tag,buttonTag:toggleOf(card).tag,type:toggleOf(card).getAttribute('type'),expanded:toggleOf(card).getAttribute('aria-expanded'),
            controls:bodyOf(card).id===toggleOf(card).getAttribute('aria-controls'),hidden:bodyOf(card).hidden,labelled:titleOf(card),described:summaryNode(card).textContent,level:summaryNode(card).getAttribute('data-level'),
            slotHidden:slotOf(card).hidden,slotRole:slotOf(card).getAttribute('role'),insideHeading:made.heading.contains(toggleOf(card)),chevron:all(card,n=>hasClass(n,'card-chevron')).length};  /* none: the stylesheet draws the arrow */
          // attention items: marked while collapsed, released, reset
          const item=new Node_('div');item.append(text('needs you'));made.body.append(item);made.attention(item);
          out.slot=[slotOf(card).hidden,slotOf(card).kids.length,bodyOf(card).kids.includes(item)];
          press(toggleOf(card));out.open=[slotOf(card).hidden,slotOf(card).kids.length,bodyOf(card).kids.includes(item),bodyOf(card).hidden];
          press(toggleOf(card));out.shut=[slotOf(card).hidden,slotOf(card).kids.includes(item)];
          made.release(item);out.released=[slotOf(card).hidden,bodyOf(card).kids.includes(item)];
          console.log(JSON.stringify(out));process.exit(0);
        """
        seen = run_node(self, scenario, "theme.js")
        self.assertEqual(("h3", "button", "button", "false", True, True, "Title", "one line", "red", True, "group", True, 0),
                         (seen["tag"], seen["buttonTag"], seen["type"], seen["expanded"], seen["controls"], seen["hidden"], seen["labelled"], seen["described"], seen["level"],
                          seen["slotHidden"], seen["slotRole"], seen["insideHeading"], seen["chevron"]))
        self.assertEqual([False, 1, False], seen["slot"])              # collapsed: under the header, not in the body
        self.assertEqual([True, 0, True, False], seen["open"])         # expanded: back in the body, the slot is empty
        self.assertEqual([False, True], seen["shut"])
        self.assertEqual([True, True], seen["released"])               # no longer needs the person: it stays in its place in the body


if __name__ == "__main__":
    unittest.main()
