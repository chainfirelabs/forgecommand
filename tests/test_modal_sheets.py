"""FC-37.6a (D-111): every confirmation sheet is a modal dialog.

One table, one row for each of the thirteen sheets, run on the opening code path its page really uses: the real served page is parsed into a tree (``tests/modal_world.py``), the real
``shell.js`` and the page's real script run on it, and the sheet is opened by pressing its real control.  Each row checks, for that sheet: ``aria-modal`` while it is open; the page behind
it inert and the safety bar not; a click on the page behind does nothing; Tab and Shift+Tab stay inside and wrap; Escape by that sheet's own rule; focus back on the control that opened it;
nothing left inert after it closes; its role unchanged.  Further tests cover a safety-bar switch used with a sheet open (with a send under way), a refresh tick behind a sheet, the narrow-screen
menu beside a sheet, and the mutation checks: the same row, run with the helper broken in one way at a time, must fail (inert removed, the trap removed, the put-back removed, the safety bar made inert).
"""
from __future__ import annotations

import json
import unittest

from tests.modal_world import TEMPLATES, run_scenario
from tests.test_agent_map_page import FIXTURE as MAP_FIXTURE

# ---------------------------------------------------------------------------------------------------------------- what every page answers
ACTIONS = ["controller.pause", "controller.drain", "task.cancel", "jobs.assign", "jobs.qualify", "fleet.requalify", "skills.change", "mcp.add", "cloud.grant", "work.submit",
           "work_project.archive", "work_project.delete", "work_project.recover", "work_project.unarchive", "account.sessions.end_others", "request.clear", "request.direction",
           "task.hold", "task.release_hold", "task.retry", "ui.layout.save"]
BASE = r"""
const D='d'.repeat(64);
const ACTIONS=%s;
const common=(url,method,body)=>{
  if(url.startsWith('/api/v1/session'))return [200,SESSION(ACTIONS)];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{precondition_digest:D,facts:url.indexOf('request.clear')>=0?{state:'FAILED',finished:true}:{state:'ACTIVE',name:'Project 1',exists:true,current_attempt_id:'att-1',running_attempts:{}}}];
  if(url.startsWith('/api/v1/admin/preview'))return [200,{precondition_digest:D,preview:{changes:['A change'],warnings:[],blocked:null,confirm_label:'Confirm'}}];
  if(url.startsWith('/api/v1/work-projects?state=deleted'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/work-projects?'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[PJ]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  if(url.startsWith('/api/v1/intents')&&method==='POST')return [200,{outcome:'SUCCEEDED',result:{message:'Done for the test.'}}];
  return null;};
const PJ={work_project_id:'pj-0123456789abcdef',name:'Project 1',state:'ACTIVE',role:'owner',member_count:1,paused:false,pending_decisions:0,latest_seq:1,subject:{kind:'repository',label:'example/repository'},updated_at:'2026-10-26T09:30:00+00:00',created_at:'2026-10-26T09:00:00+00:00'};
const isOpen=b=>!b.hidden&&b.isConnected;
const btn=(root,t)=>select(root||doc.body,'button').find(b=>b.textContent===t&&!b._blocked());
""" % json.dumps(ACTIONS)

REQUEST_VIEW = {
    "access": {"can": {"approve": True, "edit": True, "read": True, "review": True}, "level": "approve", "mine": True, "shared": False}, "age_seconds": 10,
    "agent_answers_undelivered": [], "agent_questions": [], "answer": None, "asked_by": "alice-phone", "asked_by_name": "Alice", "asked_from": "the phone", "can_cancel": False,
    "can_clear": False, "can_direct": True, "can_interrupt": False, "can_switch": False, "cleared": False, "cleared_at": None, "cleared_by": None, "cloud_fix": None, "cloud_missing": False,
    "cloud_note": None, "cloud_revocable": False, "created_at": "2026-10-26T09:00:00+00:00", "directions": [], "documents": [], "finished": False, "kind": "WORK",
    "kind_label": "Planning as work", "kind_source": "api", "local_only": False, "local_only_words": "", "needs_choice": None, "new_project": None, "next_steps": [], "plan": None,
    "plan_id": None, "questions": None, "reason": None, "repository_id": "example/repository", "request_id": "rq-0123456789abcdef", "result": None, "review": None, "risk": "LOW",
    "server_time": "2026-10-26T09:00:10+00:00", "sort_reason": None, "state": "WORKING", "state_detail": "Working.", "state_label": "Working", "state_since": "2026-10-26T09:00:00+00:00",
    "tasks": [], "text": "Tidy the docs", "work_project_id": "pj-0123456789abcdef",
}
FINISHED_VIEW = dict(REQUEST_VIEW, finished=True, state="FAILED", state_label="Stopped", can_direct=False, can_clear=True, request_id="rq-1123456789abcdef", text="An earlier request")

# ---------------------------------------------------------------------------------------------------------------- one boot for each page
WORK = BASE + r"""
const VIEWS=%s;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/requests'))return [200,{requests:VIEWS}];
  if(url.startsWith('/api/v1/attention'))return [200,{items:[]}];
  if(url.startsWith('/api/v1/repositories'))return [200,{data:[{repository_id:'example/repository'}]}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','dashboard.js']);await sleep(500);
['card-requests-body','card-needs-body'].forEach(id=>{const n=$(id);if(n)n.hidden=false;});      // (a card the person has opened)
""" % json.dumps([REQUEST_VIEW, FINISHED_VIEW])

STATUS = BASE + r"""
const HROW=(area,extra)=>Object.assign({area:area,label:area,level:'amber',headline:'Needs attention',words:'Needs attention soon',action:'Do something',facts:{}},extra||{});
const HS={data:{level:'amber',headline:'Attention',switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[HROW('controller',{level:'ok',facts:{rollout_mode:'shadow'}}),HROW('qualification'),HROW('job_planner',{facts:{qualify:{connection_id:'cli-tool-a',label:'Agent tool A',jobs:[{job:'planner',title:'Planner',needs:true}]}}})]}};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/health-summary'))return [200,HS];
  if(url.startsWith('/api/v1/dashboard'))return [200,{data:{active_tasks:[],active_tasks_has_more:false,capabilities:[],capabilities_has_more:false,controller:{},local_integration:[],local_integration_has_more:false,needs_attention:[],needs_attention_has_more:false,operator:{},publications:[],publications_has_more:false,recent_activity:[],recent_activity_has_more:false,work_counts:{},work_counts_effective:{},workers:[],workers_has_more:false},meta:{}}];
  if(url.startsWith('/api/v1/capacity')||url.startsWith('/api/v1/timeline'))return [200,{data:{rows:[]},meta:{}}];
  if(url.startsWith('/api/v1/fleet-requalify'))return [200,{eligibility:{code:'READY',eligible:true,reason:'The Fleet can be requalified now.',steps:[],digest:'e'.repeat(64),fleet_id:'fleet-example',endpoints:[{endpoint_id:'endpoint-a'}]},job:null}];
  if(url.startsWith('/api/v1/fleet'))return [200,{activation_head:null,activation_heads:[],qualifications:[]}];
  if(url.startsWith('/api/v1/job-lists'))return [200,{jobs:{readable:true,cloud_state:'on',settings_version:1,max_entries:3,connections:[{id:'conn-a',label:'Tool A'}],jobs:[{job:'planner',title:'Planner',does:'plan requests',list_words:'nobody',assigned:false,entries:[],in_use:null,usable:false,work_waiting:false}],running:[],last:[]}}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','fleet.js','status.js']);await sleep(500);
['card-health-body','card-jobs-body'].forEach(id=>{const n=$(id);if(n)n.hidden=false;});
select(doc.body,'[id^=dcard-][aria-expanded]').forEach(n=>{const body=$(n.id.replace('-toggle','-body'));if(body)body.hidden=false;});
"""

REVIEW = BASE + r"""
ROUTES=(url,method,body)=>{
  if(/\/api\/v1\/requests\/rq-[0-9a-f]{16}\/review/.test(url))return [200,{request:{text:'Tidy',state_label:'Waiting',risk:'low',repository_id:'example/repository'},tasks:[{task_id:'task-aaaa',title:'Update the docs',state_label:'Ready',repository_id:'example/repository',can_cancel:true,choices:[]}],next_steps:[]}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','review.js']);await sleep(400);
"""

ACCOUNT = BASE + r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada',role:'operator',state:'active',username:'ada'},sessions:[{this_one:true,device:'This',method:'password'},{this_one:false,device:'Other',method:'password'}]}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','account.js']);await sleep(400);
"""

SKILLS = BASE + r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/skills/registry'))return [200,{version:1,skills:[],approvals:[],connections:[]}];
  if(url.startsWith('/api/v1/skills/offers'))return [200,{offers:[]}];
  if(url.startsWith('/api/v1/keys/names'))return [200,{names:[]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'}}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','skills.js']);await sleep(400);
"""

ADMIN = BASE + r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/session'))return [200,Object.assign(SESSION(ACTIONS),{admin_page:{available:true,session:{active:true}}})];
  if(url.startsWith('/api/v1/admin/overview'))return [200,{session:{kind:'device'},cloud:{readable:true,connections:'off',air_gapped_lock:false,version:1,line:'Off.',can_remove_lock:false,repositories:[{repository_id:'example/repository',granted:false,words:'local only'}]}}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','admin.js']);await sleep(500);
$('card-cloud-body').hidden=false;
"""

MAP = BASE + r"""
const MAPDATA=%s;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/agent-map'))return [200,MAPDATA];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','agent-map.js']);await sleep(500);
""" % json.dumps(MAP_FIXTURE)

BAR = BASE + r"""
ROUTES=common;
boot(['shell.js','sidebar.js']);await sleep(300);
"""

# every row: the page's boot, then a script that opens the sheet by its real control and leaves `trigger` (the control) and `box` (the sheet), and `back` (a function: is focus back where it should be)
ROWS = [
    {"name": "bar-sheet", "page": "dashboard.html", "path": "/work", "boot": BAR, "role": "alertdialog",
     "open": "const trigger=$('bar-pause');trigger.focus();trigger.click();await sleep(120);const box=$('bar-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "proj-sheet", "page": "dashboard.html", "path": "/work", "boot": BAR, "role": "alertdialog",
     # (the menu item that opened it is gone when it closes, so focus goes back into the sidebar, to the project's menu button)
     "open": "const trigger=select(doc.body,'button.proj-menu')[0];trigger.focus();trigger.click();await sleep(50);select(doc.body,'.proj-popup button').find(b=>b.textContent==='Archive').click();await sleep(150);const box=$('proj-sheet');const back=()=>!!doc.activeElement&&doc.activeElement.isConnected&&$('sidebar').contains(doc.activeElement);"},
    {"name": "action-sheet (Work)", "page": "dashboard.html", "path": "/work", "boot": WORK, "role": "alertdialog",
     "open": "const trigger=btn(null,'Clear');trigger.focus();trigger.click();await sleep(350);const box=$('action-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "direction-sheet", "page": "dashboard.html", "path": "/work", "boot": WORK, "role": "dialog",
     "open": "const trigger=btn(null,'Add direction');trigger.focus();trigger.click();await sleep(150);const box=$('direction-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "action-sheet (Review)", "page": "review.html", "path": "/review/rq-0123456789abcdef", "boot": REVIEW, "role": "alertdialog",
     "open": "const trigger=btn(null,'Cancel the task');trigger.focus();trigger.click();await sleep(150);const box=$('action-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "rq-sheet", "page": "status.html", "path": "/status", "boot": STATUS, "role": "alertdialog",
     "open": "const trigger=btn(null,'Requalify and activate');trigger.focus();trigger.click();await sleep(150);const box=$('rq-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "jobs-sheet", "page": "status.html", "path": "/status", "boot": STATUS, "role": "alertdialog",
     # (closing redraws the Jobs panel, which replaces the button; focus goes to the new button of the same name)
     "open": "const trigger=btn(null,'Change the list');trigger.focus();trigger.click();await sleep(150);const box=$('jobs-sheet');const back=()=>!!doc.activeElement&&doc.activeElement.textContent==='Change the list'&&doc.activeElement.isConnected;"},
    {"name": "qualify sheet", "page": "status.html", "path": "/status", "boot": STATUS, "role": "alertdialog",
     "open": "const first=select(doc.body,'button').find(b=>b.textContent.startsWith('Qualify')&&b.textContent.endsWith('…'));first.focus();first.click();await sleep(60);btn(null,'Qualify selected').click();await sleep(200);const box=select(doc.body,'.qualify-sheet')[0];box.id='qualify-sheet';const trigger=first;const back=()=>!!doc.activeElement&&doc.activeElement.textContent.startsWith('Qualify')&&doc.activeElement.isConnected;"},
    {"name": "end-sheet", "page": "account.html", "path": "/account", "boot": ACCOUNT, "role": "alertdialog",
     "open": "const trigger=$('sessions-others');trigger.focus();trigger.click();await sleep(150);const box=$('end-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "admin-sheet", "page": "admin.html", "path": "/admin", "boot": ADMIN, "role": "alertdialog",
     "open": "$('atab-projects').click();const trigger=$('cloud-grant');trigger.focus();trigger.click();await sleep(150);const box=$('admin-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "confirm-sheet", "page": "skills.html", "path": "/skills", "boot": SKILLS, "role": "alertdialog",
     "open": "$('conn-id').value='example-tool';$('conn-name').value='Example tool';$('conn-url').value='https://example.test/mcp';const trigger=$('conn-submit');trigger.focus();fire($('connection-form'),'submit',{});await sleep(200);const box=$('confirm-sheet');const back=()=>doc.activeElement===trigger;"},
    {"name": "map-sheet", "page": "agent-map.html", "path": "/agent-map", "boot": MAP, "role": "dialog",
     # (the menu of the task node that offers Hold; closing returns focus to that node's menu button)
     "open": "let trigger=null;for(const b of select(doc.body,'.map-menu-button')){b.focus();b.click();await sleep(30);const hold=select(doc.body,'.map-menu button').find(x=>x.textContent.startsWith('Hold'));if(hold){trigger=b;hold.click();break;}press('Escape');}await sleep(200);const box=$('map-sheet');const back=()=>!!doc.activeElement&&String(doc.activeElement.className).indexOf('map-menu-button')>=0;"},
    {"name": "task-detail", "page": "status.html", "path": "/status", "boot": STATUS, "role": "dialog", "controls": 1,
     # (the task detail panel opens by an address ending #task=<id>, not by a button; focus goes back to the control that had it)
     "open": "const inner=ROUTES;ROUTES=(url,method,body)=>url.startsWith('/api/v1/tasks/')?[404,{}]:inner(url,method,body);"
             "const trigger=$('refresh');trigger.focus();win.location.hash='#task=T1';fire(win,'hashchange',{bubbles:false});await sleep(150);const box=$('task-detail');const back=()=>doc.activeElement===trigger;"},
]

# what is done to the open sheet, and what is written down about it (the same for every row)
CHECK = r"""
out.opened=isOpen(box);
out.role=box.getAttribute('role');
out.ariaOpen=box.getAttribute('aria-modal');
out.bodyFlag=doc.body.getAttribute('data-sheet');
out.inertOpen=inertIds();
// the page behind, exactly: every element child of every node on the way from the sheet up to the body is inert, except the nodes on that way themselves, the safety bar's way and the result line's way
const way=n=>{const set=new Set();for(let c=n;c;c=c.parentNode){set.add(c);if(c===doc.body)break;}return set;};      // (up to and including the body)
const keep=new Set([...way(box),...way($('safety-bar')),...way($('bar-message'))]);
const SKIP=['script','style','link','meta','template','noscript'];
const expected=[];keep.forEach(n=>{if(n===box||n===$('safety-bar')||n===$('bar-message'))return;n.children.forEach(c=>{if(!keep.has(c)&&!SKIP.includes(c.tag))expected.push(c);});});
const actual=select(doc.body,'[inert]');
const nameOf=n=>n.id||n.tag+'.'+n.className.split(' ')[0];
out.inertMissing=expected.filter(n=>!actual.includes(n)).map(nameOf);out.inertExtra=actual.filter(n=>!expected.includes(n)).map(nameOf);out.expectedCount=expected.length;
out.sidebarInert=$('sidebar').inert;
const bar=$('safety-bar');
out.barLive=!bar.closest('[inert]')&&!bar.inert;
out.sheetLive=!box.closest('[inert]');
const message=$('bar-message');out.messageLive=!message.closest('[inert]')&&!message.inert;      // (the line that says results aloud)
out.focusInside=insideSheet(box);
// a click on the page behind does nothing
let hits=0;const refresh=$('refresh');refresh.addEventListener('click',()=>{hits+=1;});refresh.click();out.behindHits=hits;
// the controls of the sheet that can take focus now
const items=select(box,'button,input,select,textarea,a[href],[tabindex]').filter(n=>!n.disabled&&n.type!=='hidden'&&n.tabIndex>=0&&!n._blocked());
out.controls=items.length;
items[items.length-1].focus();press('Tab');out.wrapForward=doc.activeElement===items[0];
items[0].focus();press('Tab',true);out.wrapBack=doc.activeElement===items[items.length-1];
const heading=select(box,'[tabindex="-1"]').find(n=>n.tag==='h2'||n.tag==='h3');if(heading){heading.focus();press('Tab',true);out.backFromHeading=doc.activeElement===items[items.length-1];}else out.backFromHeading=true;
let stays=true;items[0].focus();for(let i=0;i<items.length*2+3;i+=1){press('Tab');stays=stays&&insideSheet(box);}out.tabStaysInside=stays;
stays=true;for(let i=0;i<items.length*2+3;i+=1){press('Tab',true);stays=stays&&insideSheet(box);}out.shiftTabStaysInside=stays;
// focus that has strayed out onto the page: Tab brings it back
doc.activeElement=doc.body;press('Tab');out.strayBroughtBack=insideSheet(box);
// a control of the sheet that becomes disabled while it has focus (Confirm, pressed): focus must not leave the sheet
const victim=items[items.length-1];victim.focus();victim.disabled=true;await sleep(30);
out.keptFocus=insideSheet(box)&&doc.activeElement!==victim;victim.disabled=false;
// Escape, by this sheet's own rule
items[0].focus();
const esc=press('Escape');
out.escapeUsed=esc.defaultPrevented;out.closed=!!box.hidden||!box.isConnected;      // (the qualify sheet is taken out of the page when it closes)
out.inertAfter=inertIds();out.ariaAfter=box.getAttribute('aria-modal');out.bodyFlagAfter=doc.body.getAttribute('data-sheet');out.roleAfter=box.getAttribute('role');
out.focusBack=back();
"""


def problems(out: dict, row: dict) -> list[str]:
    """What is wrong with one row's result (an empty list when the sheet is a proper modal dialog)."""
    found: list[str] = []

    def expect(ok: bool, words: str) -> None:
        if not ok:
            found.append(words)

    expect(out.get("opened") is True, "the sheet did not open from its control")
    expect(out.get("ariaOpen") == "true" and out.get("bodyFlag") == "open", "the open sheet is not aria-modal")
    expect(out.get("role") == row["role"] == out.get("roleAfter"), "the role changed")
    expect(out.get("sidebarInert") is True and out.get("expectedCount", 0) > 3, "the sidebar is not inert")
    expect(out.get("inertMissing") == [] and out.get("inertExtra") == [], f"the page behind is not inert exactly (not inert: {out.get('inertMissing')}; inert but should not be: {out.get('inertExtra')})")
    expect(out.get("barLive") is True, "the safety bar is inert")
    expect(out.get("messageLive") is True, "the result line (bar-message) is inert, so a result said while a sheet is open is hidden from assistive technology")
    expect(out.get("sheetLive") is True, "the sheet itself is inert")
    expect(out.get("focusInside") is True, "focus is not inside the sheet")
    expect(out.get("behindHits") == 0, "a click on the page behind did something")
    expect(out.get("wrapForward") is True, "Tab on the last control does not wrap to the first")
    expect(out.get("wrapBack") is True, "Shift+Tab on the first control does not wrap to the last")
    expect(out.get("backFromHeading") is True, "Shift+Tab from the heading does not go to the last control")
    expect(out.get("tabStaysInside") is True and out.get("shiftTabStaysInside") is True, "Tab leaves the sheet")
    expect(out.get("strayBroughtBack") is True, "Tab from outside the sheet does not bring focus back into it")
    expect(out.get("keptFocus") is True, "focus left the sheet when a control in it became disabled")
    expect(out.get("escapeUsed") is True and out.get("closed") is True, "Escape did not close the sheet")
    expect(out.get("inertAfter") == [], "something is left inert after the sheet closed")
    expect(out.get("bodyFlagAfter") is None, "the page still says a sheet is open")
    expect(out.get("ariaAfter") in (None, "true") if row["name"] == "map-sheet" else out.get("ariaAfter") is None, "aria-modal is left on the closed sheet")
    expect(out.get("focusBack") is True, "focus did not go back to the control that opened the sheet")
    return found


def run_row(case: unittest.TestCase, row: dict, shell_patch: list[list[str]] | None = None) -> dict:
    return run_scenario(case, row["page"], row["path"], row["boot"] + "\n" + row["open"] + "\n" + CHECK, shell_patch=shell_patch)


class EveryConfirmationSheetIsAModalDialog(unittest.TestCase):
    def test_the_table_has_a_row_for_each_of_the_thirteen_sheets(self) -> None:
        self.assertEqual(["bar-sheet", "proj-sheet", "action-sheet (Work)", "direction-sheet", "action-sheet (Review)", "rq-sheet", "jobs-sheet", "qualify sheet", "end-sheet",
                          "admin-sheet", "confirm-sheet", "map-sheet", "task-detail"], [row["name"] for row in ROWS])

    def test_each_sheet_is_modal_on_the_opening_path_its_page_really_uses(self) -> None:
        for row in ROWS:
            with self.subTest(row["name"]):
                out = run_row(self, row)
                self.assertEqual([], problems(out, row), out)
                self.assertGreaterEqual(out["controls"], row.get("controls", 2), "a sheet has at least its two buttons (the task detail panel has only Close)")

    def test_the_end_sheet_keeps_its_own_rule_that_escape_is_refused_while_it_is_busy(self) -> None:
        out = run_scenario(self, "account.html", "/account", ACCOUNT + r"""
let release;const held=new Promise(r=>{release=r;});
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST'){await held;return [200,{outcome:'SUCCEEDED',result:{sessions_ended:1}}];}return inner(url,method,body);};
const trigger=$('sessions-others');trigger.focus();trigger.click();await sleep(150);
const box=$('end-sheet');$('end-confirm').click();await sleep(60);
const refused=press('Escape');out.escapeUsedWhileBusy=refused.defaultPrevented;out.openWhileBusy=!box.hidden;out.inertWhileBusy=inertIds().length>0;
release();await sleep(200);
out.closedAfterTheSend=!!box.hidden;out.inertAfter=inertIds();out.focusBack=doc.activeElement===trigger;
""")
        self.assertEqual({"escapeUsedWhileBusy": True, "openWhileBusy": True, "inertWhileBusy": True, "closedAfterTheSend": True, "inertAfter": [], "focusBack": True},
                         {key: out[key] for key in ("escapeUsedWhileBusy", "openWhileBusy", "inertWhileBusy", "closedAfterTheSend", "inertAfter", "focusBack")})

    def test_a_sheet_that_disappears_without_closing_releases_the_page_within_a_second(self) -> None:
        out = run_scenario(self, "dashboard.html", "/work", BAR + r"""
const trigger=$('bar-pause');trigger.focus();trigger.click();await sleep(150);
out.open=[inertIds().length>0,doc.body.getAttribute('data-sheet')];
$('bar-sheet').hidden=true;      // closed by something other than its own code
await sleep(1400);
out.released=[inertIds(),doc.body.getAttribute('data-sheet'),$('bar-sheet').getAttribute('aria-modal')];
""")
        self.assertEqual([True, "open"], out["open"])
        self.assertEqual([[], None, None], out["released"])

    def test_the_credential_panel_on_the_admin_page_is_not_a_sheet_and_is_not_made_modal(self) -> None:
        out = run_scenario(self, "admin.html", "/admin", ADMIN + r"""
const panel=$('issued-panel');out.role=panel.getAttribute('role');out.modal=panel.getAttribute('aria-modal');
panel.hidden=false;out.inertWithIt=inertIds();out.flag=doc.body.getAttribute('data-sheet');
""")
        self.assertEqual((None, None, [], None), (out["role"], out["modal"], out["inertWithIt"], out["flag"]))      # UI-14: the issued panel is no longer role=alert (it is focused when it opens)


class ASafetyBarSwitchWithASheetOpen(unittest.TestCase):
    OPEN = r"""
const trigger=btn(null,'Cancel the task');trigger.focus();trigger.click();await sleep(150);
const first=$('action-sheet');out.firstOpen=!first.hidden;
"""

    def test_the_sheet_closes_first_then_the_bars_sheet_opens_and_cancel_leaves_a_clean_page(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN + r"""
const pause=$('bar-pause');out.barLiveWithSheetOpen=!pause.closest('[inert]');pause.click();await sleep(200);
out.afterSwitch={action:!$('action-sheet').hidden,bar:!$('bar-sheet').hidden,aria:[$('action-sheet').getAttribute('aria-modal'),$('bar-sheet').getAttribute('aria-modal')],focus:doc.activeElement.id,inert:inertIds().length>0,barInert:!!$('safety-bar').closest('[inert]')};
$('bar-cancel').click();await sleep(60);
out.afterCancel={bar:!$('bar-sheet').hidden,action:!$('action-sheet').hidden,inert:inertIds(),flag:doc.body.getAttribute('data-sheet'),focus:doc.activeElement.id,aria:$('bar-sheet').getAttribute('aria-modal')};
""")
        self.assertTrue(out["firstOpen"] and out["barLiveWithSheetOpen"])
        self.assertEqual({"action": False, "bar": True, "aria": [None, "true"], "focus": "bar-sheet-title", "inert": True, "barInert": False}, out["afterSwitch"])
        self.assertEqual({"bar": False, "action": False, "inert": [], "flag": None, "focus": "bar-pause", "aria": None}, out["afterCancel"])

    def test_a_send_under_way_in_the_closed_sheet_finishes_and_says_its_result_where_the_page_does(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN + r"""
let release;const held=new Promise(r=>{release=r;});
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST'&&body.intent_type==='task.cancel'){await held;return [200,{outcome:'SUCCEEDED',result:{}}];}return inner(url,method,body);};
$('sheet-reason').value='A reason';$('sheet-confirm').click();await sleep(60);
out.sending=FETCHES.filter(f=>f.method==='POST').length;
$('bar-pause').click();await sleep(150);
out.barOpen=!$('bar-sheet').hidden;out.actionClosed=!!$('action-sheet').hidden;
release();await sleep(250);
out.after={barStillOpen:!$('bar-sheet').hidden,focus:doc.activeElement.id,said:$('action-status').textContent,errorShown:!$('sheet-error').hidden,inertCount:inertIds().length>0,flag:doc.body.getAttribute('data-sheet')};
$('bar-cancel').click();await sleep(60);out.clean=[inertIds(),doc.body.getAttribute('data-sheet')];
""")
        self.assertEqual(1, out["sending"])
        self.assertTrue(out["barOpen"] and out["actionClosed"])
        self.assertEqual({"barStillOpen": True, "focus": "bar-sheet-title", "errorShown": False, "inertCount": True, "flag": "open"},
                         {key: out["after"][key] for key in ("barStillOpen", "focus", "errorShown", "inertCount", "flag")})
        self.assertTrue(out["after"]["said"], "the result is said on the page, where it always is")
        self.assertEqual([[], None], out["clean"])


class ATickBehindASheet(unittest.TestCase):
    def test_a_refresh_tick_behind_an_open_sheet_leaves_focus_inside_it_and_reopens_nothing(self) -> None:
        for row_name in ("rq-sheet", "action-sheet (Work)", "qualify sheet"):
            with self.subTest(row_name):
                row = next(item for item in ROWS if item["name"] == row_name)
                out = run_scenario(self, row["page"], row["path"], row["boot"] + "\n" + row["open"] + r"""
out.before=[isOpen(box),insideSheet(box)];
const fetched=FETCHES.length;
await win.ForgeShell.refreshNow();await sleep(150);await win.ForgeShell.refreshNow();await sleep(150);
out.ticked=FETCHES.length>fetched;
out.during=[isOpen(box),insideSheet(box),inertIds().length>0,doc.body.getAttribute('data-sheet')];
press('Escape');
await win.ForgeShell.refreshNow();await sleep(150);
out.after=[isOpen(box),inertIds(),doc.body.getAttribute('data-sheet')];
""")
                self.assertEqual([True, True], out["before"])
                self.assertTrue(out["ticked"], "the shell's clock really ran the page's refresh")
                self.assertEqual([True, True, True, "open"], out["during"])
                self.assertEqual([False, [], None], out["after"])


class TheNarrowScreenMenuAndASheet(unittest.TestCase):
    def test_the_menu_is_not_closed_by_a_sheet_and_the_sheet_by_nothing_the_menu_does(self) -> None:
        out = run_scenario(self, "dashboard.html", "/work", BAR + r"""
$('menu-button').click();out.menuOpen=doc.body.getAttribute('data-nav');
const trigger=$('bar-pause');trigger.focus();trigger.click();await sleep(150);
out.sheet=[!$('bar-sheet').hidden,doc.body.getAttribute('data-nav'),!!$('sidebar').inert];
fire($('bar-cancel'),'click',{});await sleep(30);
$('bar-pause').click();await sleep(150);
const esc=press('Escape');
out.afterEscape=[!!$('bar-sheet').hidden,doc.body.getAttribute('data-nav'),doc.activeElement.id,esc.defaultPrevented];
""")
        self.assertEqual("open", out["menuOpen"])
        self.assertEqual([True, "open", True], out["sheet"])      # (the menu stays as it was, dimmed and inert behind the sheet)
        self.assertEqual([True, "open", "bar-pause", True], out["afterEscape"])      # (one Escape closes the sheet; it does not also close the menu or take the focus from the control)


class FocusAndEscapeOutsideTheSheet(unittest.TestCase):
    ESCAPE_FROM_BODY = "doc.activeElement=doc.body;const esc=press('Escape');out.used=esc.defaultPrevented;out.closed=!!box.hidden||!box.isConnected;out.inert=inertIds();out.flag=doc.body.getAttribute('data-sheet');out.focusBack=back();"
    ROUTE = "else if(event.key==='Escape'&&typeof KeyboardEvent==='function'&&typeof box.dispatchEvent==='function'){"

    def test_escape_pressed_with_focus_on_the_page_is_routed_to_every_sheet(self) -> None:
        for row in ROWS:
            with self.subTest(row["name"]):
                out = run_scenario(self, row["page"], row["path"], row["boot"] + "\n" + row["open"] + "\n" + self.ESCAPE_FROM_BODY)
                self.assertEqual((True, True, [], None), (out["used"], out["closed"], out["inert"], out["flag"]), out)
                self.assertTrue(out["focusBack"], out)

    def test_without_the_routing_that_escape_does_nothing(self) -> None:
        row = ROWS[0]
        text = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(1, text.count(self.ROUTE))
        out = run_scenario(self, row["page"], row["path"], row["boot"] + "\n" + row["open"] + "\n" + self.ESCAPE_FROM_BODY, shell_patch=[[self.ROUTE, "else if(false){"]])
        self.assertFalse(out["closed"], out)

    def test_the_end_sheet_keeps_its_busy_rule_when_escape_comes_from_the_page(self) -> None:
        out = run_scenario(self, "account.html", "/account", ACCOUNT + r"""
let release;const held=new Promise(r=>{release=r;});
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST'){await held;return [200,{outcome:'SUCCEEDED',result:{sessions_ended:1}}];}return inner(url,method,body);};
const trigger=$('sessions-others');trigger.focus();trigger.click();await sleep(150);
const box=$('end-sheet');$('end-confirm').click();await sleep(60);
doc.activeElement=doc.body;press('Escape');out.openWhileBusy=!box.hidden;out.inertWhileBusy=inertIds().length>0;
release();await sleep(200);
doc.activeElement=doc.body;out.closedAfter=!!box.hidden;
""")
        self.assertEqual((True, True), (out["openWhileBusy"], out["inertWhileBusy"]))      # (Escape came from the page, was passed to the sheet and refused by its busy rule)
        self.assertTrue(out["closedAfter"])


class AnElementAlreadyInertStaysInert(unittest.TestCase):
    SCENARIO = r"""
const footer=select(doc.body,'footer')[0];footer.setAttribute('inert','');
const trigger=btn(null,'Cancel the task');trigger.focus();trigger.click();await sleep(150);
out.whileOpen=[footer.inert,inertIds().length>3];
press('Escape');
out.after=[footer.inert,inertIds().length,$('sidebar').inert,doc.body.getAttribute('data-sheet')];
"""
    SKIP = "||child.hasAttribute('inert'))return;"

    def test_what_was_inert_before_the_sheet_opened_is_still_inert_after_it_closes(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.SCENARIO)
        self.assertEqual([True, True], out["whileOpen"])
        self.assertEqual([True, 1, False, None], out["after"])

    def test_if_the_helper_took_it_over_it_would_be_put_back_live(self) -> None:
        text = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(1, text.count(self.SKIP))
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.SCENARIO, shell_patch=[[self.SKIP, ")return;"]])
        self.assertNotEqual([True, 1, False, None], out["after"], out)


class FocusStaysInTheSheetWhileASendIsPending(unittest.TestCase):
    OPEN = r"""
const trigger=btn(null,'Cancel the task');trigger.focus();trigger.click();await sleep(150);
const box=$('action-sheet');
"""
    WATCH = "MODAL.watch.observe(box,{subtree:true,attributes:true,attributeFilter:['disabled','hidden']});"

    def test_pressing_confirm_keeps_focus_in_the_sheet_and_the_confirm_button_works_again_after_a_refusal(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN + r"""
let release;const held=new Promise(r=>{release=r;});
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST'){await held;return [422,{error:{message:'Refused for the test.'}}];}return inner(url,method,body);};
$('sheet-reason').value='A reason';const confirm=$('sheet-confirm');confirm.focus();confirm.click();await sleep(60);
out.disabledWhilePending=confirm.disabled;out.activeId=doc.activeElement.id;out.inside=insideSheet(box);
release();await sleep(150);
out.afterRefusal={enabled:!confirm.disabled,error:$('sheet-error').textContent,open:!box.hidden};
confirm.click();await sleep(30);
out.sentAgain=FETCHES.filter(f=>f.method==='POST').length;
""")
        self.assertEqual((True, "sheet-title", True), (out["disabledWhilePending"], out["activeId"], out["inside"]))
        self.assertEqual({"enabled": True, "error": "The controller refused: Refused for the test.", "open": True}, out["afterRefusal"])
        self.assertEqual(2, out["sentAgain"])

    def test_focus_that_is_legitimately_elsewhere_is_left_there(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN + r"""
const confirm=$('sheet-confirm');const pause=$('bar-pause');
pause.focus();confirm.disabled=true;await sleep(30);
out.stayedOnTheBar=doc.activeElement===pause;
""")
        self.assertTrue(out["stayedOnTheBar"])

    def test_without_the_watch_focus_is_lost(self) -> None:
        text = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(1, text.count(self.WATCH))
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN + r"""
const confirm=$('sheet-confirm');confirm.focus();confirm.disabled=true;await sleep(30);
out.inside=insideSheet(box);
""", shell_patch=[[self.WATCH, ""]])
        self.assertFalse(out["inside"])


class AControlTheStylesheetHidesIsNotFirstOrLast(unittest.TestCase):
    OPEN = r"""
const trigger=btn(null,'Cancel the task');trigger.focus();trigger.click();await sleep(150);
const box=$('action-sheet');
// a group of controls inside a closed <details>, after the last visible button (not hidden by the hidden attribute: the stylesheet does it)
const details=doc.createElement('details');const summary=doc.createElement('summary');summary.textContent='More';const late=doc.createElement('button');late.textContent='Late';late.type='button';
details.append(summary,late);box.append(details);
const items=select(box,'button,input,select,textarea,a[href],[tabindex]').filter(n=>!n.disabled&&n.type!=='hidden'&&n.tabIndex>=0&&!n._blocked());
out.lateIsRendered=!late._blocked();out.visible=items.length;
items[items.length-1].focus();press('Tab');out.wrapForward=doc.activeElement===items[0];
items[0].focus();press('Tab',true);out.wrapBack=doc.activeElement===items[items.length-1];
out.inside=insideSheet(box);
"""
    FILTER = "if(typeof node.getClientRects==='function'&&node.getClientRects().length===0)return false;"

    def test_tab_wraps_around_the_controls_that_can_take_focus(self) -> None:
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN)
        self.assertEqual((False, True, True, True), (out["lateIsRendered"], out["wrapForward"], out["wrapBack"], out["inside"]))

    def test_without_the_rendered_check_tab_leaves_the_sheet(self) -> None:
        text = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(1, text.count(self.FILTER))
        out = run_scenario(self, "review.html", "/review/rq-0123456789abcdef", REVIEW + self.OPEN, shell_patch=[[self.FILTER, ""]])
        self.assertNotEqual((True, True), (out["wrapForward"], out["wrapBack"]), out)


class TheSafetyBarUnderNineHundredPixels(unittest.TestCase):
    """The stylesheet rule that keeps the bar's controls on screen above a sheet (a real browser proves the placement; this pins the rule)."""
    CSS = (TEMPLATES / "dashboard.css").read_text()
    BLOCK = CSS[CSS.index("FC-37.6a (D-111): a confirmation sheet is a modal dialog"):]

    def test_the_controls_alone_are_pinned_above_the_backdrop_only_while_a_sheet_is_open(self) -> None:
        self.assertIn("@media (max-width:56.24rem){\nbody[data-sheet=open] .bar-buttons{position:fixed;inset-block-start:0;inset-inline:0;z-index:90;", self.BLOCK)
        self.assertIn("background:var(--surface)", self.BLOCK.split(".bar-buttons{position:fixed;", 1)[1].split("}", 1)[0])      # opaque
        self.assertNotIn("body .bar-buttons{position:fixed", self.CSS)      # never without a sheet open
        self.assertNotIn(".safety-bar{position:fixed", self.BLOCK)           # not the state, mode and health lines

    def test_a_person_with_no_visible_control_gets_no_strip(self) -> None:
        self.assertIn("body[data-sheet=open] .bar-buttons:not(:has(button:not([hidden]))){display:none}", self.BLOCK)

    def test_the_sheet_sits_below_the_strip_and_the_strip_is_above_the_sheet(self) -> None:
        self.assertIn("inset-block-start:8rem;max-block-size:calc(100vh - 9rem)", self.BLOCK)      # a phone's width: two rows of controls
        self.assertIn("inset-block:5.5rem 1rem;max-block-size:calc(100vh - 6.5rem)", self.BLOCK)    # 640 px up to 900 px: one row
        self.assertRegex(self.BLOCK, r"body \.sheet\[aria-modal=\"true\"\]\{position:fixed;[^}]*z-index:85;")      # below the strip (90) and above the backdrop (80)

    def test_the_project_window_hidden_rule_is_written_once(self) -> None:
        self.assertEqual(1, self.CSS.count(".proj-sheet[hidden]{display:none}"))


class TheSheetStartsBelowTheStickyBarFromNineHundredPixels(unittest.TestCase):
    """At 900 px and up the bar is sticky and wraps to as much as 11 rem on a narrow desktop window, so a tall sheet that starts at 7 rem sat under it.  The shell measures the bar's bottom
    when a sheet opens (and when the window is resized under it) and the stylesheet starts the sheet there; a real browser proves the placement, this pins the rule and the measurement."""
    CSS = (TEMPLATES / "dashboard.css").read_text()
    BLOCK = CSS[CSS.index("FC-37.6a (D-111): a confirmation sheet is a modal dialog"):]
    SHELL = (TEMPLATES / "shell.js").read_text()

    def test_a_wide_sheet_starts_at_the_measured_bottom_of_the_bar_with_a_fallback(self) -> None:
        wide = self.BLOCK.split("@media (min-width:56.25rem){body .sheet[aria-modal=\"true\"]{", 1)[1].split("}", 1)[0]
        self.assertIn("inset-block-start:var(--sheet-top,12rem)", wide)
        self.assertIn("max-block-size:calc(100vh - var(--sheet-top,12rem) - 1.5rem)", wide)

    def test_the_shell_measures_the_bar_when_a_sheet_opens_and_clears_it_when_it_closes(self) -> None:
        self.assertIn("setProperty('--sheet-top'", self.SHELL)
        self.assertIn("removeProperty('--sheet-top')", self.SHELL)


class TheTestsFailWhenTheHelperIsBroken(unittest.TestCase):
    """Criterion 6: the same row, with the helper broken in one way at a time, must be reported as broken."""
    ROW = next(item for item in ROWS if item["name"] == "action-sheet (Review)")

    def broken(self, old: str, new: str) -> list[str]:
        return problems(run_row(self, self.ROW, [[old, new]]), self.ROW)

    def test_the_unbroken_helper_has_no_problems(self) -> None:
        self.assertEqual([], problems(run_row(self, self.ROW), self.ROW))

    def test_without_inert_the_page_behind_is_not_inert(self) -> None:
        found = self.broken("child.setAttribute('inert','');marked.push(child);", "marked.push(child);")
        self.assertIn("the sidebar is not inert", found)
        self.assertTrue(any(item.startswith("the page behind is not inert exactly") for item in found), found)
        self.assertIn("a click on the page behind did something", found)

    def test_without_the_trap_tab_leaves_the_sheet(self) -> None:
        found = self.broken("function modalKey(event){\n  const box=MODAL.box;if(!box||!event||event.key!=='Tab')return;", "function modalKey(event){\n  return;const box=MODAL.box;if(!box||!event||event.key!=='Tab')return;")
        self.assertIn("Tab on the last control does not wrap to the first", found)
        self.assertIn("Tab leaves the sheet", found)

    def test_without_the_put_back_the_page_stays_inert_and_focus_cannot_return(self) -> None:
        found = self.broken("MODAL.marked.forEach(node=>{if(typeof node.removeAttribute==='function')node.removeAttribute('inert');});MODAL.marked=[];", "MODAL.marked=[];")
        self.assertIn("something is left inert after the sheet closed", found)
        self.assertIn("focus did not go back to the control that opened the sheet", found)

    def test_without_aria_modal_the_sheet_is_not_announced_as_modal(self) -> None:
        found = self.broken("box.setAttribute('aria-modal','true');\n  MODAL.marked=modalMark(box);", "MODAL.marked=modalMark(box);")
        self.assertIn("the open sheet is not aria-modal", found)

    def test_a_walk_that_stops_one_level_short_of_the_body_is_caught_by_the_table(self) -> None:
        found = self.broken("into.add(current);if(current===document.body)break;", "into.add(current);if(current.parentElement===document.body)break;")
        self.assertIn("the sidebar is not inert", found)

    def test_without_the_focus_keeping_a_disabled_confirm_drops_focus_out_of_the_sheet(self) -> None:
        found = self.broken("MODAL.watch.observe(box,{subtree:true,attributes:true,attributeFilter:['disabled','hidden']});", "")
        self.assertIn("focus left the sheet when a control in it became disabled", found)

    def test_a_result_line_made_inert_is_caught(self) -> None:
        found = self.broken("[$('safety-bar'),$('bar-message')]", "[$('safety-bar')]")
        self.assertIn("the result line (bar-message) is inert, so a result said while a sheet is open is hidden from assistive technology", found)

    def test_a_safety_bar_made_inert_is_caught(self) -> None:
        found = self.broken("live.forEach(node=>modalPath(node,path));", "")
        self.assertIn("the safety bar is inert", found)

    def test_focus_put_back_before_the_page_is_live_again_is_caught(self) -> None:
        # the order matters: while the page is still inert the control cannot take focus.  Closing that puts the page back only after the sheet has moved focus is the wrong order.
        found = self.broken("function modalClose(box){\n  if(!MODAL.box||(box&&MODAL.box!==box))return false;      /* (a sheet that is not the open one has nothing to put back) */\n  modalRelease();return true;",
                            "function modalClose(box){\n  if(!MODAL.box||(box&&MODAL.box!==box))return false;\n  setTimeout(modalRelease,50);return true;")
        self.assertIn("focus did not go back to the control that opened the sheet", found)


if __name__ == "__main__":
    unittest.main()
