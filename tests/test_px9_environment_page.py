"""FC-PX-9 W3: the Environments page is wired the way the other pages are, keeps its draft in memory only, and explains the gates in plain words."""
from __future__ import annotations

import http.client
import json
import re
import unittest
import uuid
from importlib.resources import files
from urllib.parse import urlsplit

from forgecommand import pages, routes, service, setup_setting
from forgecommand.intents import IntentForbidden
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.modal_world import run_scenario
from tests.test_px9_environment_draft import ID, DraftWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


TEMPLATES = files("forgecommand").joinpath("templates")
SCRIPT = TEMPLATES.joinpath("environments.js").read_text(encoding="utf-8")


class PageWiringTests(unittest.TestCase):
    def test_the_page_carries_the_chrome_with_its_own_sidebar_link_current(self) -> None:
        self.assertIn("environments", pages.CHROME_PAGES)
        text = pages.page("environments")
        self.assertEqual(1, text.count(" aria-current="))
        self.assertRegex(text, r'<a id="tab-environments" href="/environments" aria-current="page"')
        self.assertIn('<script src="/assets/environments.js"></script>', text)

    def test_the_link_sits_with_admin_and_follows_the_admin_rule(self) -> None:
        chrome = pages.fragment()
        ids = re.findall(r'<a id="([a-z-]+)"', chrome)
        self.assertEqual(ids.index("tab-admin") + 1, ids.index("tab-environments"))
        self.assertIn('<a id="tab-environments" href="/environments" hidden>', chrome)
        shell = TEMPLATES.joinpath("shell.js").read_text(encoding="utf-8")
        self.assertIn("['tab-admin',adminOk],['tab-environments',adminOk],", shell)
        self.assertIn("(id==='tab-admin'||id==='tab-environments')&&adminNo", shell)

    def test_the_routes_serve_the_page_its_asset_and_the_sign_in_statement(self) -> None:
        handlers = {(route.method, route.pattern if isinstance(route.pattern, str) else route.pattern.pattern, route.handler) for route in routes._build()}      # noqa: SLF001 - the table itself
        self.assertTrue(any(h == "ENVIRONMENTS_PAGE" and "environments" in p for _m, p, h in handlers))
        self.assertTrue(any(h == "ENVIRONMENTS_NEED_SIGN_IN_PAGE" and "environments" in p for _m, p, h in handlers))
        self.assertTrue(any(h == "_ENVIRONMENTS_ASSETS[js]" and p.endswith("environments.js") for _m, p, h in handlers))
        self.assertEqual("environments.js", routes.OWN_SCRIPT["ENVIRONMENTS_PAGE"])
        self.assertIn("Environments need sign-in", service.ENVIRONMENTS_NEED_SIGN_IN_PAGE)
        self.assertIn("It holds no environments", service.ENVIRONMENTS_NEED_SIGN_IN_PAGE)

    def test_every_read_the_script_makes_is_declared(self) -> None:
        declared = {read.literal for read in routes.SCRIPT_READS["environments.js"]}
        for literal in ("/api/v1/environments?limit=50", "/api/v1/environments/", "/api/v1/environments/repositories", "/api/v1/session", "/api/v1/account", "/api/v1/step-up"):
            self.assertIn(literal, declared)
        self.assertIn("/api/v1/intents", {read.literal for read in routes.SCRIPT_READS["shell.js"]})      # the page's intents go through shell.js, which holds that row


class ScriptRuleTests(unittest.TestCase):
    def test_the_draft_is_never_put_in_browser_storage(self) -> None:
        for word in ("sessionStorage", "localStorage", "indexedDB", "document.cookie"):
            self.assertNotIn(word, SCRIPT)
        html = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8")
        self.assertIn("reloading or leaving the page loses it", html)

    def test_it_uses_the_intents_and_the_step_up_purpose_the_controller_expects(self) -> None:
        for name in ("environment.draft", "environment.edit", "environment.confirm", "environment.execute", "environment.advance"):
            self.assertIn(f"'{name}'", SCRIPT)
        self.assertIn("purpose:'environment.confirm',target:S.draft.digest", SCRIPT)
        self.assertIn("confirm:S.draft.digest", SCRIPT)

    def test_the_large_request_gate_is_explained_not_left_as_a_status(self) -> None:
        self.assertIn("work:submit", SCRIPT)
        self.assertIn("result.status===413", SCRIPT)
        self.assertIn("Nothing was changed", SCRIPT.split("NOTE_TOO_LARGE='", 1)[1].split("';", 1)[0])
        self.assertIn("NOTE_NO_SCOPE", SCRIPT)

    def test_the_description_note_and_no_path_rule_are_on_the_page(self) -> None:
        html = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8")
        self.assertIn("Each part receives this description with its task", html)      # R23-ENV-DESCRIPTION (ECO-D-241)
        self.assertIn("applying changes to the draft keeps it", html)
        self.assertIn("function clean(", SCRIPT)      # (a path-shaped word is never drawn)

    def test_nothing_is_built_from_markup(self) -> None:
        self.assertNotIn("innerHTML", SCRIPT)
        self.assertNotIn("insertAdjacentHTML", SCRIPT)

    def test_each_checkbox_sits_beside_its_name_on_one_line(self) -> None:
        start = SCRIPT.index("function renderRepos(")
        repo_block = SCRIPT[start:SCRIPT.index("function specOf(")]
        self.assertIn("el('div','item pick')", repo_block)
        self.assertEqual(1, SCRIPT.count("const row=el('div','item pick');const input=el('input');input.type='checkbox';input.id=id;input.value=option"))
        sheet = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
        rule = re.search(r"\.item\.pick\{([^}]*)\}", sheet)
        self.assertIsNotNone(rule, "dashboard.css has no .item.pick rule")
        self.assertIn("grid-template-columns:auto 1fr", rule.group(1))
        self.assertIn("align-items:center", rule.group(1))
        self.assertIn(".item.pick input[type=checkbox]:focus-visible", sheet)
        self.assertIn(".item.pick .warning{grid-column:1/-1}", sheet)

    def test_every_checkbox_and_radio_has_the_three_pixel_focus_ring(self) -> None:
        sheet = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
        self.assertIn(
            "input[type=checkbox]:focus-visible,input[type=radio]:focus-visible"
            "{outline:3px solid var(--accent-text);outline-offset:3px}",
            sheet,
        )

    def test_the_draft_button_applies_the_changes(self) -> None:
        html = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8")
        self.assertIn('<button id="edit-go" type="submit" class="secondary">Apply the changes</button>', html)


class AdminSessionFactTests(DraftWorld):
    """What the page's words about the admin session rest on."""

    def test_every_environment_step_refuses_without_an_admin_session_and_the_reads_do_not(self) -> None:
        preview = self.drafted()
        self.service.admin_sessions.end(self.admin.token_id, "test")
        steps = (("environment.draft", "new", {"repository_ids": [ID]}),
                 ("environment.edit", preview["object_id"], {"preview": preview, "changes": {"risk": "HIGH"}}),
                 ("environment.confirm", "d" * 64, {"preview": preview, "confirm": "d" * 64, "reason": "test", "step_up": "x" * 43}),
                 ("environment.execute", "saga-0123456789abcdef", {"saga_id": "saga-0123456789abcdef", "reason": "test"}),
                 ("environment.advance", "execution-" + "0" * 48, {"execution_id": "execution-" + "0" * 48, "reason": "test"}),
                 ("environment.withdraw", "execution-" + "0" * 48, {"execution_id": "execution-" + "0" * 48, "reason": "test"}))
        for intent, target, params in steps:
            with self.subTest(intent=intent):
                envelope = self.service.new_envelope(intent, target, params, idempotency_key="s-" + uuid.uuid4().hex, precondition_digest=None)
                with self.assertRaisesRegex(IntentForbidden, "Start an admin session first"):
                    self.service.submit(self.admin, envelope)
        self.assertIn("repositories", self.service.environment_repositories(self.admin))
        self.assertIn("data", QueryService(self.controller.db.path).project("environments"))
        offered = self.service.admin_page(self.admin)      # the part of GET /api/v1/session the page reads
        self.assertEqual((True, True, None), (offered["available"], offered["needs_session"], offered["session"]))


class AdminSessionWordsTests(unittest.TestCase):
    SCENARIO = r"""
let PAGE=__ADMIN__;
const NODE={node_id:'n1',state:'QUEUED',waiting:false,depends_on:[]};
const EXECUTION={execution_id:'execution-0123456789abcdef',state:'STARTED',recorded_at:'2026-01-01T00:00:00Z'};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[{repository_id:'example/api',default_branch:'main',available:true}],note:''}];
  if(url.startsWith('/api/v1/environments/execution-'))return [200,{data:{execution:EXECUTION,nodes:[NODE]}}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z'},{execution_id:null,saga_id:'saga-2',recorded_at:'2026-01-01T00:00:00Z'}]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,Object.assign(SESSION([]),PAGE===null?{}:{admin_page:PAGE})];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
const read=prefix=>{const link=$(prefix+'-link');return {words:$(prefix+'-words').textContent,link:link.hidden?null:link.textContent};};
out.fresh=read('new-admin');out.list=read('list-admin');out.listShown=!$('list-admin').hidden;
$('env-list').querySelectorAll('button')[0].click();await sleep(250);
out.detail=read('detail-admin');
$('advance-reason').value='kept words';
PAGE={available:true,needs_session:true,reason:null,session:{active:true,idle_seconds_left:600,idle_limit_seconds:900,account:'Ada'}};
for(const heard of (doc.listeners.visibilitychange||[]))heard({});
await sleep(300);
out.back=read('new-admin');out.backDetail=read('detail-admin');out.typed=$('advance-reason').value;
"""

    def run_case(self, admin: object) -> dict:
        return run_scenario(self, "environments.html", "/environments", self.SCENARIO.replace("__ADMIN__", json.dumps(admin)))

    def test_without_a_session_the_page_says_so_by_each_step_and_notices_one_started_in_another_tab(self) -> None:
        seen = self.run_case({"available": True, "needs_session": True, "reason": None, "session": None})
        for place in ("fresh", "list", "detail"):
            self.assertTrue(seen[place]["words"].startswith("No admin session is active for this sign-in."), seen[place])
            self.assertIn("opens in a new tab", seen[place]["link"])
        self.assertTrue(seen["listShown"])
        self.assertTrue(seen["back"]["words"].startswith("An admin session was active for this sign-in when this page last checked."), seen["back"])
        self.assertEqual(seen["back"]["words"], seen["backDetail"]["words"])
        self.assertEqual("kept words", seen["typed"])

    def test_a_sign_in_that_cannot_start_one_is_told_why_and_offered_no_link(self) -> None:
        seen = self.run_case({"available": False, "needs_session": True, "reason": "This device is read-only.", "session": None})
        self.assertIn("this sign-in cannot start one. This device is read-only.", seen["fresh"]["words"])
        self.assertIsNone(seen["fresh"]["link"])

    def test_with_no_answer_about_the_session_the_plain_rule_is_said(self) -> None:
        seen = self.run_case(None)
        self.assertTrue(seen["fresh"]["words"].startswith("Drafting, editing, confirming, queuing, starting and withdrawing each need an admin session."), seen["fresh"])
        self.assertIn("opens in a new tab", seen["fresh"]["link"])

    def test_the_words_stand_above_the_form_and_the_link_keeps_this_tabs_sign_in(self) -> None:
        html = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8")
        panel = html.split('id="new-panel"', 1)[1]
        self.assertLess(panel.index('id="new-admin-words"'), panel.index('id="draft-form"'))
        self.assertIn("each need an admin session", panel.split('id="draft-form"', 1)[0])
        self.assertIn('<a id="new-admin-link" href="/admin" target="_blank" rel="opener">', panel)      # rel="opener": the new tab gets a copy of this tab's sign-in


class TypedWorkTests(unittest.TestCase):
    """What the person typed on the page is not left out, redrawn or dropped without a word."""

    SCENARIO = r"""
// the shared small DOM has no :checked; the draft form reads its ticked boxes with it
El.prototype.querySelectorAll=function(sel){return sel.endsWith(':checked')?select(this,sel.slice(0,-8)).filter(n=>n.checked):select(this,sel);};
const MEMBER={member_id:'api',repository_id:'example/api',scopes:['src','docs'],checks:['example/api/controller']};
const preview=(criteria,risk)=>({object_id:'preview-1',payload:{inspection:{payload:{members:[MEMBER]}},environment_spec:{payload:{
  repositories:[{member_id:'api',repository_id:'example/api',scopes:['src','docs'],checks:['example/api/controller']}],risk:risk,acceptance_criteria:criteria,
  nodes:[{node_id:'repo-api',depends_on:[]}],artifacts:['output-api'],service_nodes:[],resource_nodes:[],qualification_requirements:['controller']}}}});
const FIRST='__CRITERION__';
const EXECUTION={execution_id:'execution-0123456789abcdef',state:'STARTED',recorded_at:'2026-01-01T00:00:00Z'};
const SENT=[];let DRAFT_FAIL=false;let CONFIRM={outcome:'SUCCEEDED',result:{saga_id:'saga-2',environment_id:'environment-1',member_count:1}};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{}];
  if(url==='/api/v1/intents'){SENT.push(body);const kind=body.intent_type;
    if(kind==='environment.draft'&&DRAFT_FAIL)return [422,{message:'The controller said no.'}];
    if(kind==='environment.draft')return [200,{outcome:'SUCCEEDED',once:{preview:preview([FIRST],'MEDIUM'),preview_digest:'a'.repeat(64)},result:{}}];
    if(kind==='environment.edit')return [200,{outcome:'SUCCEEDED',once:{preview:preview(body.params.changes.acceptance_criteria||[FIRST],body.params.changes.risk||'MEDIUM'),preview_digest:'b'.repeat(64)},result:{}}];
    if(kind==='environment.confirm')return [200,CONFIRM];
    return [200,{outcome:'SUCCEEDED',result:{words:'Done.'}}];}
  if(url.startsWith('/api/v1/step-up'))return [200,{step_up:{proof:'p'.repeat(43)}}];
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[{repository_id:'example/api',default_branch:'main',available:true}],note:''}];
  if(url.startsWith('/api/v1/environments/execution-'))return [200,{data:{execution:EXECUTION,nodes:[{node_id:'n1',state:'QUEUED',waiting:false,depends_on:[]}]}}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z'},{execution_id:null,saga_id:'saga-2',recorded_at:'2026-01-01T00:00:00Z'}]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
const sent=kind=>SENT.filter(e=>e.intent_type===kind);
const stepUps=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/step-up')).length;
const submit=async id=>{fire($(id),'submit');await sleep(250);};
const press=async node=>{node.click();await sleep(300);};
const type=(id,value)=>{$(id).value=value;fire($(id),'input');};
const words=id=>$(id).hidden?'':$(id).textContent;
const scope=()=>$('edit-members').querySelectorAll('[data-kind="scopes"] input')[1];
const draft=async()=>{$('repo-pick-0').checked=true;fire($('repo-pick-0'),'change');await submit('draft-form');};
const confirm=async()=>{type('confirm-reason','looks right');$('stepup-password').value='typed password';await press($('confirm-go'));};
const queueFromList=()=>press($('env-list').querySelectorAll('button')[1]);
await draft();
__STEPS__
"""

    def run_steps(self, steps: str, criterion: str = "example/accepted") -> dict:
        return run_scenario(self, "environments.html", "/environments", self.SCENARIO.replace("__CRITERION__", criterion).replace("__STEPS__", steps))

    def test_confirm_refuses_while_the_form_holds_changes_that_are_not_applied(self) -> None:
        seen = self.run_steps(r"""
const spoil={criteria:()=>type('edit-criteria','example/accepted\nmy own line'),risk:()=>{$('edit-risk').value='HIGH';},tick:()=>{scope().checked=false;},
  json:()=>type('edit-json','{"nodes": ['),empty:()=>type('edit-criteria','')};
const applied={criteria:$('edit-criteria').value,risk:$('edit-risk').value,json:$('edit-json').value};
for(const name of Object.keys(spoil)){
  spoil[name]();await confirm();
  out[name]={said:words('confirm-error'),stepUps:stepUps(),confirms:sent('environment.confirm').length,password:$('stepup-password').value,draftShown:!$('draft-view').hidden};
  type('edit-criteria',applied.criteria);$('edit-risk').value=applied.risk;type('edit-json',applied.json);scope().checked=true;
}
type('edit-criteria','example/accepted\nmy own line');await submit('edit-form');await confirm();
out.after={stepUps:stepUps(),confirms:sent('environment.confirm').map(e=>e.params.confirm[0]),password:$('stepup-password').value};
""")
        for name in ("criteria", "risk", "tick", "json", "empty"):
            with self.subTest(name):
                got = seen[name]
                self.assertEqual((0, 0, "typed password", True), (got["stepUps"], got["confirms"], got["password"], got["draftShown"]), got)
                self.assertIn('"Apply the changes"', got["said"])
        self.assertEqual({"stepUps": 1, "confirms": ["b"], "password": ""}, seen["after"])

    def test_a_form_nobody_changed_confirms_even_if_a_criterion_has_outer_spaces(self) -> None:
        seen = self.run_steps("await confirm();out.confirms=sent('environment.confirm').length;out.said=words('confirm-error');", criterion="example/accepted ")
        self.assertEqual((1, ""), (seen["confirms"], seen["said"]))

    def test_refresh_leaves_the_draft_form_as_the_person_left_it(self) -> None:
        seen = self.run_steps(r"""
type('edit-criteria','half a li');$('edit-risk').value='HIGH';scope().checked=false;type('edit-json','{"nodes": [');
await press($('refresh'));
out.form=[$('edit-criteria').value,$('edit-risk').value,scope().checked,$('edit-json').value,!$('draft-view').hidden];
""")
        self.assertEqual(["half a li", "HIGH", False, '{"nodes": [', True], seen["form"])

    def test_drafting_again_asks_first_while_there_are_edits_and_keeps_them_unless_replaced(self) -> None:      # R23-ENV-POLISH item 4 (a)
        seen = self.run_steps(r"""
type('edit-criteria','example/accepted\nmy own line');await submit('draft-form');
out.asked={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden,said:words('draft-replace-words'),typed:$('edit-criteria').value};
await press($('draft-replace-keep'));
out.kept={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden,typed:$('edit-criteria').value};
await submit('draft-form');await press($('draft-replace-go'));
out.replaced={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden,typed:$('edit-criteria').value};
await submit('edit-form');await submit('draft-form');
out.applied={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden};
await press($('draft-discard'));await submit('draft-form');
out.after={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden};
""")
        self.assertEqual((1, True, "example/accepted\nmy own line"), (seen["asked"]["drafts"], seen["asked"]["shown"], seen["asked"]["typed"]), seen["asked"])
        self.assertIn("replaces the draft below and drops the edits", seen["asked"]["said"])
        self.assertIn('"Keep the draft"', seen["asked"]["said"])
        self.assertEqual({"drafts": 1, "shown": False, "typed": "example/accepted\nmy own line"}, seen["kept"])
        self.assertEqual({"drafts": 2, "shown": False, "typed": "example/accepted"}, seen["replaced"])      # replaced: a new draft, the form drawn again
        self.assertEqual({"drafts": 3, "shown": False}, seen["applied"])      # nothing edited since the new draft: no question, it drafts
        self.assertEqual({"drafts": 4, "shown": False}, seen["after"])

    def test_the_draft_button_is_hidden_while_the_ask_first_box_is_open_and_returns_on_every_close(self) -> None:      # ECO-D-305 D3
        seen = self.run_steps(r"""
const goHidden=()=>$('draft-go').hidden;
type('edit-criteria','example/accepted\nmy own line');await submit('draft-form');
out.asked=[!$('draft-replace').hidden,goHidden()];
await press($('draft-replace-keep'));out.kept=[!$('draft-replace').hidden,goHidden()];
await submit('draft-form');out.askedAgain=[!$('draft-replace').hidden,goHidden()];
await press($('draft-replace-go'));out.replaced=[!$('draft-replace').hidden,goHidden(),$('draft-go').disabled];
type('edit-criteria','example/accepted\nmore');await submit('draft-form');out.askedThird=goHidden();
await press($('draft-discard'));out.discarded=[!$('draft-replace').hidden,goHidden()];
""")
        self.assertEqual([True, True], seen["asked"], seen)
        self.assertEqual([False, False], seen["kept"], seen)
        self.assertEqual([True, True], seen["askedAgain"], seen)
        self.assertEqual([False, False, False], seen["replaced"], seen)
        self.assertTrue(seen["askedThird"], seen)
        self.assertEqual([False, False], seen["discarded"], seen)

    def test_drafting_again_over_applied_edits_asks_first(self) -> None:      # R23-ENV-POLISH item 4 (a)
        seen = self.run_steps(r"""
type('edit-criteria','example/accepted\nmy own line');await submit('edit-form');
await submit('draft-form');
out.asked={drafts:sent('environment.draft').length,shown:!$('draft-replace').hidden,typed:$('edit-criteria').value};
""")
        self.assertEqual({"drafts": 1, "shown": True, "typed": "example/accepted\nmy own line"}, seen["asked"])

    def test_typing_is_paused_with_a_visible_reason_while_a_request_runs_and_restored_after_every_finish(self) -> None:      # R23-ENV-POLISH item 4 (b)
        seen = self.run_steps(r"""
const locked=()=>[$('draft-prompt'),$('edit-risk'),$('edit-criteria'),$('edit-json'),scope(),$('confirm-reason'),$('stepup-password'),$('queue-reason')].map(n=>n.disabled);
const snap=()=>({locked:locked(),note:words('busy-note')});
type('draft-prompt','my own request');
fire($('draft-form'),'submit');out.drafting=snap();await sleep(300);out.drafted=snap();out.prompt=$('draft-prompt').value;
DRAFT_FAIL=true;fire($('draft-form'),'submit');out.failing=snap();await sleep(300);out.failed=snap();DRAFT_FAIL=false;
type('edit-criteria','example/accepted\nmy own line');fire($('edit-form'),'submit');out.applying=snap();await sleep(300);out.applied=snap();
type('confirm-reason','looks right');$('stepup-password').value='typed password';$('confirm-go').click();out.confirming=snap();await sleep(300);out.confirmed=snap();
""")
        for name in ("drafting", "failing", "applying", "confirming"):
            with self.subTest(name):
                self.assertTrue(seen[name]["note"].endswith("Typing is paused until it finishes."), seen[name])
                self.assertEqual([True] * 8, seen[name]["locked"], seen[name])
        self.assertTrue(seen["drafting"]["note"].startswith("Drafting."), seen["drafting"])
        for name in ("drafted", "failed", "applied", "confirmed"):
            with self.subTest(name):
                self.assertEqual({"locked": [False] * 8, "note": ""}, seen[name])
        self.assertEqual("my own request", seen["prompt"])

    def test_leaving_the_page_asks_only_while_there_are_unconfirmed_edits(self) -> None:      # R23-ENV-POLISH item 4 (c)
        seen = self.run_steps(r"""
const leave=()=>fire(win,'beforeunload').defaultPrevented;
out.none=leave();
type('edit-criteria','example/accepted\nmy own line');out.unapplied=leave();
await submit('edit-form');out.applied=leave();
await confirm();out.confirmed=leave();
await draft();type('edit-criteria','example/accepted\nmy own line');out.again=leave();
await press($('draft-discard'));out.discarded=leave();
""")
        self.assertEqual({"none": False, "unapplied": True, "applied": True, "confirmed": False, "again": True, "discarded": False}, seen)

    def test_a_confirmed_row_says_how_to_queue_it_in_plain_words(self) -> None:      # R23-ENV-POLISH item 4 (d)
        seen = self.run_steps("out.rows=$('env-list').querySelectorAll('p').map(node=>node.textContent);")
        want = "Confirmed but not queued, so nothing has started. Select Queue it on this row to record its parts, or use the command forgecommand environment execute."
        self.assertIn(want, seen["rows"], seen)
        self.assertFalse([row for row in seen["rows"] if "(below" in row], seen)

    def test_the_admin_lines_of_the_new_panel_stand_apart_from_the_next_paragraph(self) -> None:      # R23-ENV-POLISH item 4 (e)
        html = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8")
        head = html.split('id="new-heading"', 1)[1].split('<form id="draft-form"', 1)[0]
        self.assertIn('<div class="stack">\n          <p id="new-admin"', head)
        self.assertIn("</p>\n          <p id=\"scope-note\"", head)
        self.assertEqual(1, head.count('<div class="stack">'))
        self.assertTrue(head.rstrip().endswith("</div>"), head[-80:])

    def test_a_replayed_confirmation_drops_the_draft_only_if_the_earlier_one_succeeded(self) -> None:
        for earlier, kept in (("FAILED", True), ("SUCCEEDED", False)):
            with self.subTest(earlier):
                seen = self.run_steps("CONFIRM={outcome:'" + earlier + "',idempotent_replay:true};await confirm();"
                                      "out.kept=!$('draft-view').hidden;out.said=words('confirm-error')+' / '+$('env-message').textContent;")
                self.assertEqual(kept, seen["kept"], seen["said"])
                self.assertIn("the draft is still here" if kept else "If it was confirmed", seen["said"])

    def test_the_reason_for_starting_parts_survives_a_refresh_and_is_reset_once_sent(self) -> None:
        seen = self.run_steps(r"""
const open=()=>press($('env-list').querySelectorAll('button')[0]);
await open();type('advance-reason','because the api part is ready');
await press($('refresh'));out.refreshed=$('advance-reason').value;
await press($('detail-close'));await open();out.reopened=$('advance-reason').value;
await press($('detail-body').querySelectorAll('button').filter(b=>b.textContent==='Start ready parts')[0]);
out.sent=sent('environment.advance').map(e=>e.params.reason);out.after=$('advance-reason').value;
""")
        typed = "because the api part is ready"
        self.assertEqual((typed, typed, [typed], "Start the ready parts"), (seen["refreshed"], seen["reopened"], seen["sent"], seen["after"]))

    def test_a_typed_reason_for_queuing_is_the_one_the_list_button_sends(self) -> None:
        seen = self.run_steps(r"""
await confirm();type('queue-reason','after the release');
await draft();out.boxHidden=$('queue-box').hidden;
await queueFromList();out.sent=sent('environment.execute').map(e=>e.params.reason);
await queueFromList();out.sent=sent('environment.execute').map(e=>e.params.reason);
""")
        self.assertTrue(seen["boxHidden"])
        self.assertEqual(["after the release", "Queue the confirmed environment"], seen["sent"])


class PartProgressWordsTests(unittest.TestCase):
    """The ledger keeps a part QUEUED until its result is recorded; the page names what the detail read says beside that state."""

    SCENARIO = r"""
const EXECUTION={execution_id:'execution-0123456789abcdef',state:'STARTED',recorded_at:'2026-01-01T00:00:00Z'};
const part=(node_id,extra)=>Object.assign({node_id:node_id,state:'QUEUED',depends_on:[]},extra);
const NODES=[part('a-run',{progress:'RUNNING',why:'run words',task_id:'task a/1'}),part('b-ended',{progress:'RUN_ENDED',why:'ended words'}),part('c-odd',{progress:'NOT_FINISHED',why:'odd words'}),part('d-wait',{waiting:true,why:'wait words'})];
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments/execution-'))return [200,{data:{execution:EXECUTION,nodes:NODES}}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z'}]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
out.list=$('env-list').textContent;
$('env-list').querySelectorAll('button')[0].click();await sleep(250);
out.detail=$('detail-body').textContent;
out.pills=$('detail-body').querySelectorAll('.pill').map(n=>n.textContent);
out.links=$('detail-body').querySelectorAll('a').map(n=>[n.textContent,n.href||n.getAttribute('href'),n.getAttribute('aria-label')]).filter(link=>link[0].includes('Agent Map'));
"""

    def test_a_part_s_task_link_asks_the_agent_map_for_that_task(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", self.SCENARIO)
        self.assertEqual([["Open the task on the Agent Map", "/agent-map#task=task%20a%2F1", "Open the task of a-run on the Agent Map"]], seen["links"])

    def test_a_running_part_and_an_ended_run_are_not_shown_as_queued(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", self.SCENARIO)
        line = "0 of 4 parts finished, 1 running, 1 run ended but not finished, 1 not finished for another reason, 1 queued."
        self.assertIn(line, seen["list"])
        self.assertIn(line, seen["detail"])
        self.assertEqual(["Started", "Running", "Run ended", "⚠Not finished", "Queued"], seen["pills"])      # a warning pill carries its sign
        for words in ("run words", "ended words", "odd words", "wait words"):
            self.assertIn(words, seen["detail"])
        self.assertIn("No part is ready now.", seen["detail"])


class CanceledAndWithdrawnTests(unittest.TestCase):
    """ECO-D-238: a part cancel leaves the environment Started and says so; an old whole-environment cancel reads as that.  ECO-D-236: a waiting start request can be withdrawn from the detail."""

    SCENARIO = r"""
const EXECUTION={execution_id:'execution-0123456789abcdef',state:__STATE__,recorded_at:'2026-01-01T00:00:00Z'};
const part=(node_id,extra)=>Object.assign({node_id:node_id,state:'QUEUED',depends_on:[]},extra);
const NODES=[part('a-api',{state:'CANCELED',task_id:'task-a'}),part('b-web',{depends_on:['a-api'],waiting:true,why:'wait words'}),part('c-docs',{depends_on:['b-web'],waiting:true,why:'more wait words'}),part('d-site',{waiting:false})];
const REQUEST=__REQUEST__;const ANSWER=__ANSWER__;const SENT=[];
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{}];
  if(url==='/api/v1/intents'){SENT.push(body);return [200,{outcome:'SUCCEEDED',result:ANSWER}];}
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments/execution-'))return [200,{data:{execution:EXECUTION,nodes:NODES,advance_request:REQUEST}}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z'}]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
const press=async node=>{node.click();await sleep(300);};
const buttons=label=>$('detail-body').querySelectorAll('button').filter(b=>b.textContent===label);
out.list=$('env-list').textContent;
await press($('env-list').querySelectorAll('button')[0]);
out.detail=$('detail-body').textContent;
out.pills=$('detail-body').querySelectorAll('.pill').map(n=>n.textContent);
out.rows=$('detail-body').querySelectorAll('.node-row').map(n=>n.textContent);
out.start=buttons('Start ready parts').length;out.withdraw=buttons('Withdraw the request').length;
__STEPS__
"""
    REQUESTED = "{state:'REQUESTED',at:'2026-01-01T00:00:00Z',by:'Ada',words:'Start requested by Ada. The controller starts the eligible parts on its next pass.'}"

    def run_steps(self, state: str = "'STARTED'", request: str = "null", answer: str = "{}", steps: str = "") -> dict:
        scenario = self.SCENARIO.replace("__STATE__", state).replace("__REQUEST__", request).replace("__ANSWER__", answer).replace("__STEPS__", steps)
        return run_scenario(self, "environments.html", "/environments", scenario)

    def test_a_part_cancel_keeps_the_environment_started_and_names_what_follows(self) -> None:
        seen = self.run_steps()
        line = "0 of 4 parts finished, 1 canceled, 3 queued."
        self.assertIn(line, seen["list"])
        self.assertIn(line, seen["detail"])
        self.assertEqual(["Started", "⚠Canceled", "Queued", "Queued", "Queued"], seen["pills"])      # an error pill carries its sign
        self.assertIn("One part was canceled. The environment keeps running, and its other parts can still start.", seen["detail"])
        self.assertNotIn("whole environment", seen["detail"])
        self.assertIn("The part was canceled.", seen["rows"][0])
        for row, cause in ((1, "a-api"), (2, "a-api")):
            self.assertIn(f"It waits on a canceled part ({cause}), so the controller cancels it the next time it starts parts.", seen["rows"][row])
        self.assertNotIn("canceled part", seen["rows"][3])
        self.assertEqual(1, seen["start"])

    def test_an_old_whole_environment_cancel_reads_as_the_whole_environment(self) -> None:
        seen = self.run_steps(state="'CANCELED'")
        self.assertEqual(["⚠Canceled", "⚠Canceled", "Queued", "Queued", "Queued"], seen["pills"])
        self.assertIn("The whole environment was canceled. None of its parts will start.", seen["detail"])
        self.assertNotIn("keeps running", seen["detail"])
        for row in (1, 2, 3):
            self.assertIn("The environment was canceled, so this part will not start.", seen["rows"][row])
            self.assertNotIn("the next time it starts parts", seen["rows"][row])
        self.assertEqual(0, seen["start"])

    def test_a_waiting_start_request_can_be_withdrawn_and_the_answer_is_shown(self) -> None:
        for status, said in (("WITHDRAWN", "Withdrawn. Nothing was started."), ("ALREADY_TAKEN", "Already taken words."), ("NO_REQUEST", "No request words.")):
            with self.subTest(status):
                seen = self.run_steps(request=self.REQUESTED, answer="{status:'" + status + "',words:'" + said + "'}", steps=r"""
const box=buttons('Withdraw the request')[0].closest('.stack');
out.box=box.textContent;out.inButtons=buttons('Withdraw the request')[0].parentElement.className;
await press(buttons('Withdraw the request')[0]);
out.sent=SENT.filter(e=>e.intent_type==='environment.withdraw').map(e=>[e.target,e.params.execution_id,e.params.reason]);
out.message=$('env-message').textContent;
""")
                self.assertEqual(1, seen["withdraw"])
                self.assertEqual("buttons", seen["inButtons"])
                self.assertIn("Start requested by Ada.", seen["detail"])
                self.assertIn("Reason (kept in the audit record, 1 to 500 characters)", seen["box"])
                self.assertIn("each need an admin session", seen["box"])
                ident = "execution-0123456789abcdef"
                self.assertEqual([[ident, ident, "Withdraw the start request"]], seen["sent"])
                self.assertEqual(said, seen["message"])

    def test_withdraw_needs_a_reason_and_shows_only_while_a_request_waits(self) -> None:
        seen = self.run_steps(request=self.REQUESTED, steps=r"""
$('withdraw-reason').value='  ';await press(buttons('Withdraw the request')[0]);
out.error=$('withdraw-error').hidden?'':$('withdraw-error').textContent;out.sent=SENT.length;
""")
        self.assertEqual((0, "Give a short reason, 1 to 500 characters. It is kept in the audit record."), (seen["sent"], seen["error"]))
        for request in ("null", "{state:'TAKEN',words:'Taken words.'}", "{state:'WITHDRAWN',words:'Withdrawn words.'}"):
            with self.subTest(request):
                self.assertEqual(0, self.run_steps(request=request)["withdraw"])

    def test_the_script_sends_the_withdraw_intent(self) -> None:
        self.assertIn("'environment.withdraw'", SCRIPT)


class PartLinkOverHttpTests(AdminWorld):
    """A part's link, asked of the real handler as a browser asks for it: the path and any query, never the text after the #."""

    def test_the_server_answers_a_part_s_task_link_with_the_agent_map_page(self) -> None:
        link = urlsplit(run_scenario(self, "environments.html", "/environments", PartProgressWordsTests.SCENARIO)["links"][0][1])
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request("GET", link.path + ("?" + link.query if link.query else ""))
        response = connection.getresponse()
        body = response.read().decode()
        self.assertEqual((200, "text/html"), (response.status, response.headers.get_content_type()), body[:200])
        self.assertIn('<script src="/assets/agent-map.js"></script>', body)


class NoFactorPageTests(unittest.TestCase):
    """An account the page cannot ask for a proof is told what works, and the draft stays while the person gets there."""

    run_steps = TypedWorkTests.run_steps
    SCENARIO = TypedWorkTests.SCENARIO.replace("if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];",
                                               "if(url.startsWith('/api/v1/account'))return ACCOUNT;").replace("const SENT=[];", "const SENT=[];let ACCOUNT=__ACCOUNT__;")
    CLI = "forgecommand environment confirm cannot take the draft in this page"

    def seen(self, account: str) -> dict:
        steps = r"""
await confirm();
const link=$('confirm-setup');
out.said=words('confirm-error');out.link=link.hidden?null:link.textContent;out.stepUps=stepUps();
ACCOUNT=[200,{account:{name:'Ada'},password:{set:true},authenticator:'none',provider:false}];
await press($('refresh'));out.draftShown=!$('draft-view').hidden;
await confirm();out.after={said:words('confirm-error'),linkHidden:link.hidden,confirms:sent('environment.confirm').length};
"""
        self.SCENARIO = type(self).SCENARIO.replace("__ACCOUNT__", account)
        return self.run_steps(steps)

    def check(self, seen: dict) -> None:
        self.assertEqual(0, seen["stepUps"])
        self.assertIn("othing was sent", seen["said"])
        self.assertNotIn("Confirm at the workstation command line", seen["said"])
        self.assertTrue(seen["draftShown"])
        self.assertEqual({"said": "", "linkHidden": True, "confirms": 1}, seen["after"])      # the account is read again and the same draft is confirmed

    def test_an_account_with_its_own_sign_in_is_sent_for_a_setup_code(self) -> None:
        seen = self.seen("[200,{account:{name:'Ada'},password:{set:false},authenticator:'none',provider:false}]")
        self.check(seen)
        self.assertIn("one-time setup code", seen["said"])
        self.assertIn(self.CLI, seen["said"])
        self.assertIn("opens in a new tab", seen["link"] or "")

    def test_an_identity_provider_account_is_told_another_administrator_has_to_confirm(self) -> None:
        seen = self.seen("[200,{account:{name:'Ada'},password:{set:false},authenticator:'none',provider:true}]")
        self.check(seen)
        self.assertIn("It cannot be given one", seen["said"])
        self.assertIn("Ask an administrator whose account has a password or authenticator", seen["said"])
        self.assertIn(self.CLI, seen["said"])
        self.assertIsNone(seen["link"])

    def test_an_account_that_could_not_be_read_is_not_called_factorless(self) -> None:
        seen = self.seen("[500,{message:'example failure'}]")
        self.check(seen)
        self.assertIn("could not read your account", seen["said"])
        self.assertIsNone(seen["link"])

    def test_the_setup_link_keeps_this_tabs_sign_in_and_the_large_request_notes_do_not_point_at_the_command(self) -> None:
        self.assertIn('<a id="confirm-setup" href="/sign-in" target="_blank" rel="opener" hidden>', TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8"))
        for name in ("NOTE_NO_SCOPE", "NOTE_TOO_LARGE"):
            note = SCRIPT.split(name + "='", 1)[1].split("';", 1)[0]
            self.assertNotIn("confirm at the workstation command line", note)
            self.assertIn("draft the plan again there", note)
            self.assertIn(self.CLI, note)


class ListOrderWordsTests(unittest.TestCase):
    """The list is two runs, queued then confirmed-only, the limit over the queued ones only (ECO-D-240); the page says that and not "newest first"."""

    def test_the_panel_says_the_order_and_what_the_limit_leaves_out(self) -> None:
        panel = TEMPLATES.joinpath("environments.html").read_text(encoding="utf-8").split('id="list-heading"', 1)[1].split('id="env-list"', 1)[0]
        self.assertNotIn("Newest first", panel)
        self.assertNotIn("is listed too", panel)
        self.assertIn("Queued environments are listed first, the most recently queued at the top.", panel)
        self.assertIn("Environments that are confirmed but not queued follow, the most recently confirmed first.", panel)
        self.assertIn("The list shows up to 50 queued environments and the 100 most recently confirmed ones that are not queued. If there are more, the list says how many older ones it leaves out. They can appear when listed ones are queued, and one that is never queued stays out.", panel)      # ECO-D-240, bounded by CONFIRMED_LIST_LIMIT
        self.assertNotIn("none that is only confirmed", panel)

    def test_each_row_says_whether_its_time_is_the_queuing_or_the_confirmation(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", TypedWorkTests.SCENARIO.replace("__CRITERION__", "example/accepted").replace(
            "__STEPS__", "out.times=$('env-list').querySelectorAll('.item-label').map(node=>node.textContent);"))
        self.assertEqual(2, len(seen["times"]), seen)
        self.assertTrue(seen["times"][0].startswith("Queued "), seen)
        self.assertTrue(seen["times"][1].startswith("Confirmed "), seen)


class WholeIdTests(unittest.TestCase):
    """An environment id is shown whole, never cut to its first characters (issues row 135)."""

    LONG = "environment-0123456789abcdef"

    def test_the_confirmed_box_names_the_whole_environment_id(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", TypedWorkTests.SCENARIO.replace("__CRITERION__", "example/accepted").replace(
            "__STEPS__", "CONFIRM.result.saga_id='" + self.LONG + "';CONFIRM.result.environment_id='spec-id-the-list-never-shows';await confirm();out.said=$('queue-words').textContent;"))
        # ECO-D-305 D2: the box names the id the list row and the already-recorded refusal show (the saga id until it is queued)
        self.assertIn("recorded as environment " + self.LONG + ".", seen["said"], seen)
        self.assertNotIn("spec-id-the-list-never-shows", seen["said"], seen)

    def test_the_list_rows_name_the_whole_id(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", TypedWorkTests.SCENARIO.replace("__CRITERION__", "example/accepted").replace(
            "__STEPS__", "out.ids=$('env-list').querySelectorAll('strong').map(node=>node.textContent);"))
        self.assertIn("execution-0123456789abcdef", seen["ids"], seen)

    def test_a_long_id_wraps_at_phone_width_instead_of_running_past_the_panel(self) -> None:
        sheet = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
        for name in ("#env-message", "#queue-words", "#draft-error", "#edit-error", "#confirm-error", "#queue-error", ".env-id"):
            rule = re.search(r"[^{}]*" + re.escape(name) + r"[^{}]*\{([^}]*)\}", sheet)
            self.assertIsNotNone(rule, name)
            self.assertIn("overflow-wrap:anywhere", rule.group(1), name)
        self.assertEqual(2, SCRIPT.count("el('strong','env-id',ident("), "the list row and the detail heading carry the class")


class SettingTests(unittest.TestCase):
    def test_the_advance_request_hours_key_is_a_live_clearable_setting_with_the_config_bounds(self) -> None:
        key = setup_setting.KEYS["environment_advance_request_hours"]
        self.assertEqual(setup_setting.LIVE_NEXT_CYCLE, key.effect)
        self.assertTrue(key.clearable)
        admin = TEMPLATES.joinpath("admin.js").read_text(encoding="utf-8")
        self.assertIn("row.key==='environment_advance_request_hours'", admin)


if __name__ == "__main__":
    unittest.main()
