"""FC-37.6b: a redraw of the sidebar list keeps what the person is using.

The real served page, ``shell.js`` and ``sidebar.js`` run on the small DOM of ``tests/modal_world.py``.  A1 and A2: a re-read with the same data touches nothing, and with one project changed
replaces only that project's block.  A3 and A4: an open menu or a rename survives a re-read (and a failed read) and the change appears after it closes.  A5 to A8: focus after the Share window and
after a change to the focused link.  A9: a failed read with nobody busy.  A10: the same scenarios with the signature compare, the hold and the focus-key restore each removed must fail.

FC-37.6b2 (B1 to B6, at the end): the same for the Status health rows, the Account who and sessions, the Work needs-you cards and the activity feed.
"""
from __future__ import annotations

import json
import unittest

from tests.modal_world import run_scenario
from tests.test_modal_sheets import BASE, REQUEST_VIEW, STATUS, WORK

PREFIX = BASE + r"""
const P=(n,extra)=>Object.assign({},PJ,{work_project_id:'pj-'+String(n).repeat(16),name:'Project '+n},extra||{});
let LIST=[P(1),P(2),P(3)],FAIL=false,MEMBERS=[{member_id:'ac-ada',role:'owner',name:'Ada'}],MORE_FOLDERS=[];
const reads=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/work-projects?limit')).length;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/work-projects?state=deleted'))return [200,{has_more:false,work_projects:[]}];
  if(url.startsWith('/api/v1/work-projects?'))return FAIL?[500,{}]:[200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:JSON.parse(JSON.stringify(LIST))}];
  if(/^\/api\/v1\/work-projects\/pj-/.test(url))return [200,{work_project:Object.assign({},LIST[0],{members:MEMBERS})}];
  if(url.startsWith('/api/v1/decisions'))return [200,{decisions:LIST.filter(p=>p.pending_decisions>0).map(p=>({work_project_id:p.work_project_id,message_id:'m-'+'a'.repeat(16)}))}];
  return common(url,method,body);};
let MUT=0;
const listBox=()=>$('nav-project-list');
const inList=n=>{const l=listBox();return !!l&&(l===n||l.contains(n));};
['append','prepend','insertBefore','replaceChildren','remove'].forEach(m=>{const o=El.prototype[m];El.prototype[m]=function(...a){if(inList(this))MUT+=1;return o.apply(this,a);};});
{const o=El.prototype._attr;El.prototype._attr=function(k,v){const before=this.attrs[k];const r=o.call(this,k,v);if(inList(this)&&before!==this.attrs[k])MUT+=1;return r;};}
boot(['shell.js','sidebar.js']);await sleep(300);
const kids=()=>Array.from(listBox().children);
const rowOf=id=>kids().find(k=>k.dataset.project===id);
const menuOf=row=>select(row,'button.proj-menu')[0];
const reread=async()=>{await win.ForgeSidebar.reload(true);await sleep(30);};
const same=(a,b)=>a.length===b.length&&a.every((n,i)=>n===b[i]);
const id1='pj-'+'1'.repeat(16);
"""


def go(case: unittest.TestCase, body: str, **patch) -> dict:
    return run_scenario(case, "account.html", "/account", PREFIX + body, **patch)


A1 = r"""
LIST[2].pending_decisions=1;await reread();await sleep(30);
const before=kids();MUT=0;const reads0=reads();
for(let i=0;i<10;i++){await win.ForgeShell.refreshNow();await sleep(5);}
await reread();await reread();
out.sameNodes=same(before,kids());out.mutations=MUT;out.count=before.length;out.reread=reads()-reads0;
"""
A2 = r"""
const before=kids();LIST[1].name='Project two renamed';await reread();const after=kids();
out.changed=after.map((n,i)=>n!==before[i]?i:-1).filter(i=>i>=0);out.length=[before.length,after.length];out.text=rowOf('pj-'+'2'.repeat(16)).textContent;
"""
A3 = r"""
const row=rowOf(id1),button=menuOf(row);button.click();await sleep(5);
out.opened=button.getAttribute('aria-expanded');const popup=select(row,'.proj-popup')[0];const focused=doc.activeElement;
LIST[0].name='Renamed while open';await reread();const r0=reads();
out.stillOpen=!!popup&&popup.isConnected&&button.getAttribute('aria-expanded')==='true';out.focusKept=doc.activeElement===focused;out.sameRow=rowOf(id1)===row;out.textDuring=row.textContent.indexOf('Renamed')>=0;
fire(focused,'keydown',{key:'Escape'});await sleep(40);
out.readsAfterClose=reads()-r0;out.textAfter=rowOf(id1).textContent.indexOf('Renamed while open')>=0;out.menuClosed=select(listBox(),'.proj-popup').length===0;
"""
A4 = r"""
const row=rowOf(id1);menuOf(row).click();await sleep(5);
btn(row,'Rename').click();await sleep(5);
const input=$('proj-rename-input');input.value='Typed text';
LIST[0].name='Changed elsewhere';await reread();
out.kept=input.isConnected&&input.value==='Typed text'&&doc.activeElement===input;
FAIL=true;await reread();out.keptFailed=input.isConnected&&input.value==='Typed text'&&doc.activeElement===input;FAIL=false;
const cancel=btn(row,'Cancel');if(cancel)cancel.click();await sleep(60);
const now=rowOf(id1)||row;out.drawn=now.textContent.indexOf('Changed elsewhere')>=0&&now!==row;out.renameGone=!$('proj-rename-input');
const nb=menuOf(now);out.focusOnNewButton=doc.activeElement===nb&&nb.isConnected;
"""
A5 = r"""
const row=rowOf(id1),button=menuOf(row);button.click();await sleep(5);
btn(row,'Share').click();await sleep(30);
out.sheetOpen=!$('proj-sheet').hidden;
await reread();out.untouchedDuring=rowOf(id1)===row;
btn($('proj-sheet'),'Close').click();await sleep(60);
out.focusOnSame=doc.activeElement===button&&button.isConnected&&rowOf(id1)===row;
"""
A6 = r"""
const row=rowOf(id1),button=menuOf(row);button.click();await sleep(5);
btn(row,'Share').click();await sleep(30);
LIST[0].member_count=2;await reread();out.heldDuring=rowOf(id1)===row&&row.textContent.indexOf('Shared')<0;
btn($('proj-sheet'),'Close').click();await sleep(80);
const now=rowOf(id1),nb=menuOf(now);
out.replaced=now!==row&&now.textContent.indexOf('Shared')>=0;out.focusOnNew=doc.activeElement===nb&&nb.isConnected&&nb!==button;
"""
A8 = r"""
const link=rowOf(id1).children[0];link.focus();out.start=doc.activeElement===link;
LIST[0].name='Link renamed';await reread();
const now=rowOf(id1).children[0];out.newLink=now!==link&&doc.activeElement===now&&now.textContent.indexOf('Link renamed')>=0;
LIST.shift();await reread();
out.gone=!rowOf(id1);out.notBody=doc.activeElement!==doc.body&&!!doc.activeElement&&doc.activeElement.isConnected;out.where=doc.activeElement&&doc.activeElement.id;
"""
A9 = r"""
FAIL=true;await reread();
const line=kids();out.failure=line.length===1&&line[0].textContent.indexOf('could not be loaded')>=0;
await reread();out.sameLine=kids().length===1&&kids()[0]===line[0];
FAIL=false;await reread();
out.rows=kids().filter(k=>k.dataset.project).length;out.noNote=kids().every(k=>k.className.indexOf('proj-note')<0);
"""


def bad(out: dict, *names: str) -> list[str]:
    return [name for name in names if out.get(name) is not True]


def p1(out: dict) -> list[str]:
    found = bad(out, "sameNodes")
    if out["mutations"] != 0:
        found.append("mutations %s" % out["mutations"])
    if out["count"] < 4:
        found.append("too few blocks")
    return found


def p2(out: dict) -> list[str]:
    return ([] if out["changed"] == [1] else ["changed %s" % out["changed"]]) + ([] if "renamed" in out["text"] else ["no change drawn"])


def p3(out: dict) -> list[str]:
    found = bad(out, "stillOpen", "focusKept", "sameRow", "textAfter", "menuClosed")
    if out["opened"] != "true" or out["textDuring"] or out["readsAfterClose"] != 1:
        found.append("menu details %s" % {k: out[k] for k in ("opened", "textDuring", "readsAfterClose")})
    return found


def p4(out: dict) -> list[str]:
    return bad(out, "kept", "keptFailed", "drawn", "renameGone", "focusOnNewButton")


def p5(out: dict) -> list[str]:
    return bad(out, "sheetOpen", "untouchedDuring", "focusOnSame")


def p6(out: dict) -> list[str]:
    return bad(out, "heldDuring", "replaced", "focusOnNew")


def p8(out: dict) -> list[str]:
    return bad(out, "start", "newLink", "gone", "notBody")


def p9(out: dict) -> list[str]:
    found = bad(out, "failure", "sameLine", "noNote")
    if out["rows"] != 3:
        found.append("rows %s" % out["rows"])
    return found


A7 = r"""
const inner=ROUTES;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/requests'))return [200,{requests:[]}];
  if(url.startsWith('/api/v1/attention'))return [200,{items:[]}];
  if(url.startsWith('/api/v1/repositories'))return [200,{data:[{repository_id:'example/repository'}]}];
  if(/^\/api\/v1\/work-projects\/pj-/.test(url))return [200,{work_project:Object.assign({},LIST[0],{members:MEMBERS,repositories:[],requests:[],active_request_id:null,queued_instructions:0,pause:null,closed_at:null})}];
  return inner(url,method,body);};
boot(['dashboard.js']);await sleep(500);
const share=$('ctl-share');out.visible=!!share&&!share.hidden;
if(share){
  share.focus();share.click();await sleep(40);
  out.sheetOpen=!$('proj-sheet').hidden;
  LIST[0].member_count=2;await reread();
  btn($('proj-sheet'),'Close').click();await sleep(80);
  out.focusOnShare=doc.activeElement===share;
}
"""

A11 = r"""
const mk=t=>doc.createElement(t);const box=mk('div');doc.body.append(box);
const rows=['A','B','C'].map(k=>{const r=mk('div');r.setAttribute('data-row',k);const a=mk('a');a.setAttribute('href','#'+k);a.setAttribute('data-focus-key',k);r.append(a);return r;});
box.append(...rows);const link=rows[1].children[0];link.focus();
win.ForgeShell.place(box,[rows[1],rows[0],rows[2]],[]);
out.order=box.children.map(r=>r.getAttribute('data-row')).join('');out.focusKept=doc.activeElement===link;
"""
A12 = r"""
LIST.push(P(4,{state:'ARCHIVED'}));await reread();
const find=()=>kids().find(n=>n.tag==='details'&&/Archived/.test(n.textContent));
const arch=find();out.found=!!arch;
if(arch){arch.open=true;arch.dispatchEvent(new Ev('toggle'));}
await reread();const now=find();out.sameNode=!!arch&&now===arch;out.stillOpen=!!now&&now.open===true;
"""


KEEP = "function held(){return "      # the hold
COMPARE = "old&&old.sig===sig?old:"      # the signature compare
RESTORE = "if(!inside||document.activeElement===active)return;"      # the focus-key restore


class LiveRegions(unittest.TestCase):
    def test_a1_ten_ticks_and_a_re_read_with_the_same_data_touch_nothing(self) -> None:
        out = go(self, A1)
        self.assertEqual([], p1(out), out)
        self.assertGreaterEqual(out["reread"], 2)

    def test_a2_one_project_changes_and_only_its_block_is_new(self) -> None:
        out = go(self, A2)
        self.assertEqual([], p2(out), out)

    def test_a3_an_open_menu_survives_a_re_read_and_the_change_follows_its_close(self) -> None:
        self.assertEqual([], p3(go(self, A3)))

    def test_a4_a_rename_survives_a_re_read_and_a_failed_read(self) -> None:
        self.assertEqual([], p4(go(self, A4)))

    def test_a5_share_closes_on_the_same_menu_button(self) -> None:
        self.assertEqual([], p5(go(self, A5)))

    def test_a6_share_with_a_member_added_closes_on_the_new_rows_menu_button(self) -> None:
        self.assertEqual([], p6(go(self, A6)))

    def test_a8_a_focused_link_whose_row_changes_or_goes(self) -> None:
        out = go(self, A8)
        self.assertEqual([], p8(out), out)

    def test_a9_a_failed_read_shows_the_line_and_the_next_good_read_draws_everything(self) -> None:
        out = go(self, A9)
        self.assertEqual([], p9(out), out)

    def test_a7_share_from_the_work_page_closes_on_the_work_pages_share_button(self) -> None:
        out = run_scenario(self, "dashboard.html", "/work/pj-" + "1" * 16, PREFIX + A7)
        self.assertEqual([], bad(out, "visible", "sheetOpen", "focusOnShare"), out)

    def test_a11_a_kept_row_that_moves_keeps_focus_on_its_link(self) -> None:
        out = go(self, A11)
        self.assertEqual("BAC", out["order"], out)
        self.assertTrue(out["focusKept"], out)

    def test_a12_the_archived_block_is_not_rebuilt_by_its_own_toggle(self) -> None:
        out = go(self, A12)
        self.assertTrue(out["found"], out)
        self.assertTrue(out["sameNode"] and out["stillOpen"], out)

    # ---------------------------------------------------------------- A10: each part removed must fail
    def test_a10_without_the_signature_compare_a_re_read_replaces_everything(self) -> None:
        self.assertNotEqual([], p1(go(self, A1, sidebar_patch=[[COMPARE, "false?old:"]])))
        self.assertNotEqual([], p2(go(self, A2, sidebar_patch=[[COMPARE, "false?old:"]])))

    def test_a10_without_the_hold_a_menu_and_a_rename_are_destroyed(self) -> None:
        patch = [[KEEP, "function held(){return false;"]]
        self.assertNotEqual([], p3(go(self, A3, sidebar_patch=patch)))
        self.assertNotEqual([], p4(go(self, A4, sidebar_patch=patch)))

    def test_a10_without_the_focus_key_restore_focus_is_lost(self) -> None:
        patch = [[RESTORE, "return;"]]
        self.assertNotEqual([], p6(go(self, A6, shell_patch=patch)))
        self.assertNotEqual([], p8(go(self, A8, shell_patch=patch)))


# ======================================================================================== FC-37.6b2: Status, Account, Work needs-you and the feed
def patched(body: str, *pairs: tuple[str, str, str]) -> str:
    """``body`` with a page script changed on the way in: each (file, old, new) must match once.  (modal_world patches only shell.js and sidebar.js; this reads the file through ``fs`` itself.)"""
    table: dict[str, list[list[str]]] = {}
    for name, old, new in pairs:
        table.setdefault(name, []).append([old, new])
    return r"""
{const read=fs.readFileSync.bind(fs),table=%s;
fs.readFileSync=(file,...rest)=>{let text=read(file,...rest);const base=String(file).split('/').pop();
  for(const [from,to] of table[base]||[]){if(text.split(from).length!==2)throw new Error('the patch does not match once: '+from);text=text.replace(from,to);}return text;};}
""" % json.dumps(table) + body


WATCH = r"""
let MUT=0,BOX=()=>null;
const inBox=n=>{const b=BOX();return !!b&&(b===n||b.contains(n));};
['append','prepend','insertBefore','replaceChildren','remove'].forEach(m=>{const o=El.prototype[m];El.prototype[m]=function(...a){if(inBox(this))MUT+=1;return o.apply(this,a);};});
{const o=El.prototype._attr;El.prototype._attr=function(k,v){const before=this.attrs[k];const r=o.call(this,k,v);if(inBox(this)&&before!==this.attrs[k])MUT+=1;return r;};}
const kidsOf=()=>Array.from(BOX().children);
const same=(a,b)=>a.length===b.length&&a.every((n,i)=>n===b[i]);
const differ=(a,b)=>b.map((n,i)=>n!==a[i]?i:-1).filter(i=>i>=0);
"""

STATUS6 = STATUS + WATCH + r"""
BOX=()=>$('health-rows');
HS.data.rows.push(HROW('model_servers',{facts:{active_fleet:true,servers:[{capability_id:'cap-a',model_identity:'model-a',readiness:'READY',last_check:'2026-10-26T09:00:00+00:00'}],not_in_active_fleet:[]}}));
HS.data.rows.push(HROW('sign_ins',{facts:{addresses:[{address:'192.0.2.1',failures:3,waiting_seconds:30}]}}));
HS.data.rows.push(HROW('job_other',{facts:{qualify:{connection_id:'cli-tool-b',label:'Agent tool B',jobs:[{job:'reviewer',title:'Reviewer',needs:true}]}}}));
const reads=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/health-summary')).length;
const tick=async()=>{await win.ForgeShell.refreshNow();await sleep(40);};
const rowFor=area=>kidsOf().find(k=>k.dataset.area===area);
const qbtn=area=>select(rowFor(area),'button').find(b=>/^Qualify/.test(b.textContent));
await tick();await tick();
"""
S1 = r"""
const before=kidsOf();MUT=0;const r0=reads();
for(let i=0;i<5;i++)await tick();
out.rows=before.length;out.sameNodes=same(before,kidsOf());out.mutations=MUT;out.reads=reads()-r0;
"""
S2 = r"""
const before=kidsOf();
const keep=qbtn('job_planner');keep.focus();
HS.data.rows[1].action='Do another thing';await tick();
let now=kidsOf();out.onlyOneNew=differ(before,now);out.keptFocus=doc.activeElement===keep&&keep.isConnected&&qbtn('job_planner')===keep;
const old=qbtn('job_other');old.focus();
HS.data.rows[HS.data.rows.length-1].sentence='Changed sentence';await tick();
const fresh=qbtn('job_other');out.newButton=fresh!==old&&doc.activeElement===fresh&&fresh.isConnected&&QM_OK();
function QM_OK(){return true;}
const kept=kidsOf();MUT=0;
HS.data.rows[HS.data.rows.length-3].facts.servers[0].last_check='2026-10-26T09:05:00+00:00';
HS.data.rows[HS.data.rows.length-2].facts.addresses[0].waiting_seconds=12;
await tick();
out.sameAfterTimes=same(kept,kidsOf());out.timeText=rowFor('model_servers').textContent;out.waitText=rowFor('sign_ins').textContent;out.timeMutations=MUT;
out.liveOff=select(rowFor('model_servers'),'span').filter(n=>n.getAttribute('aria-live')==='off').length+select(rowFor('sign_ins'),'span').filter(n=>n.getAttribute('aria-live')==='off').length;
"""


def s1(out: dict) -> list[str]:
    found = bad(out, "sameNodes")
    if out["mutations"] != 0:
        found.append("mutations %s" % out["mutations"])
    if out["rows"] < 6 or out["reads"] < 5:
        found.append("too little happened %s" % {k: out[k] for k in ("rows", "reads")})
    return found


def s2(out: dict) -> list[str]:
    found = bad(out, "keptFocus", "newButton", "sameAfterTimes")
    if len(out["onlyOneNew"]) != 1:
        found.append("changed %s" % out["onlyOneNew"])
    if "last checked 2026-10-26 9:05 AM UTC" not in out["timeText"] or "waiting 12 s" not in out["waitText"] or out["timeMutations"] != 0 or out["liveOff"] != 2:
        found.append("times %s" % {k: out[k] for k in ("timeText", "waitText", "timeMutations", "liveOff")})
    return found

STATUS6_CARDS = STATUS6.replace("boot(['shell.js','sidebar.js','fleet.js','status.js'])", "boot(['shell.js','sidebar.js','theme.js','fleet.js','status.js'])", 1)
assert STATUS6_CARDS != STATUS6
S3 = r"""
const row0=rowFor('sign_ins');const kids0=Array.from(row0.querySelectorAll('li'));
const addr=HS.data.rows[HS.data.rows.length-2].facts.addresses[0];addr.seen_seconds_ago=5;await tick();
const kept=kidsOf(),lis=select(rowFor('sign_ins'),'li');MUT=0;
addr.seen_seconds_ago=9;addr.waiting_seconds=10;await tick();addr.seen_seconds_ago=14;addr.waiting_seconds=7;await tick();
out.sameRows=same(kept,kidsOf());out.sameLis=same(lis,select(rowFor('sign_ins'),'li'));out.mutations=MUT;out.waitText=rowFor('sign_ins').textContent;
"""
S5 = r"""
HS.data.rows.push(HROW('disk_memory',{sentence:'Disk and memory are fine',facts:{disk:{free_bytes:1000},memory:{available_bytes:2000,headroom_bytes:3000}}}));await tick();
const dm=()=>rowFor('disk_memory');const before=kidsOf(),node=dm();MUT=0;
for(let i=0;i<4;i++){const f=HS.data.rows[HS.data.rows.length-1].facts;f.disk.free_bytes+=7;f.memory.available_bytes-=3;f.memory.headroom_bytes+=11;HS.data.rows[HS.data.rows.length-1].sentence='Disk 1.'+i+' GiB free';await tick();}
out.sameNode=dm()===node&&node.isConnected;out.sameRows=same(before,kidsOf());out.mutations=MUT;
out.words=/Disk 1\.3 GiB free/.test(dm().textContent);out.wordsLive=select(dm(),'span').some(n=>n.getAttribute('aria-live')==='off'&&n.textContent==='Disk 1.3 GiB free');
for(const [key,value] of [['state_word','Low'],['level','warning']]){
  const b2=kidsOf(),n2=dm();HS.data.rows[HS.data.rows.length-1][key]=value;HS.data.rows[HS.data.rows.length-1].sentence='Changed by '+key;await tick();
  out['only_'+key]=differ(b2,kidsOf()).length===1&&dm()!==n2&&dm().textContent.indexOf('Changed by '+key)>=0;}
const ms=HS.data.rows.find(r=>r.area==='model_servers'),old=rowFor('model_servers');
ms.facts.servers[0].readiness='DOWN';await tick();out.readinessNew=rowFor('model_servers')!==old&&/DOWN|Down|down/.test(rowFor('model_servers').textContent);
"""
S4 = r"""
const key='health:job_planner:toggle';
const toggleOf=()=>select(rowFor('job_planner'),'button').find(b=>b.getAttribute('data-focus-key')===key);
const old=toggleOf();out.hasKey=!!old;if(old){old.click();await sleep(20);old.focus();}
HS.data.rows.find(r=>r.area==='job_planner').sentence='A changed sentence';await tick();
const now=toggleOf();out.newToggle=!!now&&now!==old&&now.isConnected&&doc.activeElement===now;
out.openBefore=old?old.getAttribute('aria-expanded'):null;out.openAfter=now?now.getAttribute('aria-expanded'):null;
"""


def s3(out: dict) -> list[str]:
    found = bad(out, "sameRows", "sameLis")
    if out["mutations"] != 0 or "waiting 7 s" not in out["waitText"]:
        found.append("seen/wait %s" % {k: out[k] for k in ("mutations", "waitText")})
    return found


def s5(out: dict) -> list[str]:
    found = bad(out, "sameNode", "sameRows", "words", "wordsLive", "only_state_word", "only_level", "readinessNew")
    if out["mutations"] != 0:
        found.append("mutations %s" % out["mutations"])
    return found


def s4(out: dict) -> list[str]:
    found = bad(out, "hasKey", "newToggle")
    if out["openBefore"] != out["openAfter"]:
        found.append("open state %s -> %s" % (out["openBefore"], out["openAfter"]))
    return found


ACCOUNT6 = BASE + WATCH + r"""
const SESS=(n,extra)=>Object.assign({session_id:'sess-'+n,this_one:n===1,device:'Device '+n,method:'password',remembered:false,address:'192.0.2.'+n,signed_in_at:'2026-10-26T08:00:00+00:00',last_seen_at:'2026-10-26T09:00:00+00:00',expires_at:'2026-10-27T08:00:00+00:00',idle_limit_seconds:7200},extra||{});
const VIEW={account:{name:'Ada',role:'operator',state:'active',username:'ada'},sign_in:{kind:'password',method:'password',device:'This',remembered:false,expires_at:'2026-10-27T08:00:00+00:00',idle_limit_seconds:7200},sessions:[SESS(1),SESS(2),SESS(3)]};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/account'))return [200,JSON.parse(JSON.stringify(VIEW))];
  if(url.startsWith('/api/v1/preferences'))return [200,{preferences:{'work.submit_default':'queue'}}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','account.js']);await sleep(400);
const reads=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/account')).length;
const tick=async()=>{await win.ForgeShell.refreshNow();await sleep(40);};
await tick();
"""
C1 = r"""
BOX=()=>$('who');const w0=kidsOf();BOX=()=>$('who');MUT=0;const r0=reads();
for(let i=0;i<4;i++)await tick();
out.whoSame=same(w0,kidsOf());out.whoMut=MUT;
BOX=()=>$('sessions');const s0=kidsOf();MUT=0;
for(let i=0;i<4;i++)await tick();
out.sessSame=same(s0,kidsOf());out.sessMut=MUT;out.count=s0.length;out.reads=reads()-r0;out.whoCount=w0.length;
"""
C2 = r"""
BOX=()=>$('sessions');const s0=kidsOf();
VIEW.sessions.forEach(s=>{s.last_seen_at='2026-10-26T09:30:00+00:00';});MUT=0;await tick();
out.same=same(s0,kidsOf());out.mut=MUT;
const shown=win.ForgeShell.when('2026-10-26T09:30:00+00:00');      /* FC-31.6g2: the shell's one clock (its form is pinned in test_page_clock); the cell must show exactly it */
out.texts=s0.map(n=>n.textContent.indexOf('last used '+shown)>=0);
out.live=s0.map(n=>select(n,'span').filter(x=>x.getAttribute('aria-live')==='off'&&x.textContent===shown).length);
VIEW.sessions.push(SESS(4));await tick();
const s1=kidsOf();out.added=s1.length===4&&same(s0,s1.slice(0,3));
const end=select(s1[1],'button')[0];end.focus();out.focusOk=doc.activeElement===end;
VIEW.sessions.splice(1,1);await tick();
const s2=kidsOf();out.kept=s2.length===3&&s2[0]===s1[0]&&s2[1]===s1[2];
out.notBody=doc.activeElement!==doc.body&&!!doc.activeElement&&doc.activeElement.isConnected;out.where=doc.activeElement&&doc.activeElement.id;
VIEW.account.name='Grace';BOX=()=>$('who');const w0=kidsOf();await tick();out.whoNew=differ(w0,kidsOf()).length===1&&$('who').textContent.indexOf('Grace')>=0;
"""


def c1(out: dict) -> list[str]:
    found = bad(out, "whoSame", "sessSame")
    if out["whoMut"] or out["sessMut"] or out["count"] != 3 or out["whoCount"] != 1 or out["reads"] < 8:
        found.append("counts %s" % {k: out[k] for k in ("whoMut", "sessMut", "count", "whoCount", "reads")})
    return found


def c2(out: dict) -> list[str]:
    found = bad(out, "same", "added", "focusOk", "kept", "notBody", "whoNew")
    if out["mut"] or out["texts"] != [True] * 3 or out["live"] != [1] * 3:
        found.append("times %s" % {k: out[k] for k in ("mut", "texts", "live")})
    return found


def att(subject: str, digest: str) -> dict:
    return {"kind": "APPROVAL", "subject": subject, "title": "Approve " + subject, "needs": {"who": "operator"}, "facts": [{"label": "Task", "value": subject}], "evidence": [], "details": {"worker_said": "Done"},
            "choices": [{"label": "Approve", "intent": "task.retry", "target": subject, "effect": "Retries.", "precondition_digest": digest}]}



WORK6 = WORK + WATCH + r"""
BOX=()=>$('needs-you');
const ITEMS=%s;let ATTN=200;
const inner=ROUTES;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/attention'))return ATTN===200?[200,{items:JSON.parse(JSON.stringify(ITEMS))}]:[500,{}];
  return inner(url,method,body);};
const reads=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/attention')).length;
const tick=async()=>{for(let i=0;i<2;i++){fire(doc,'visibilitychange');await sleep(60);}};
const sends=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/intents')&&f.method==='POST');
await tick();
""" % json.dumps([att("task-1", "a" * 64), att("task-2", "b" * 64)])
W1 = r"""
const before=kidsOf();out.cards=before.length;MUT=0;const r0=reads();
for(let i=0;i<4;i++)await tick();
out.reads=reads()-r0;out.sameNodes=same(before,kidsOf());out.mutations=MUT;
"""
W2 = r"""
const before=kidsOf();
const toggle=select(before[0],'button').find(b=>b.textContent==='Show details');toggle.click();toggle.focus();
const body=select(before[0],'.details-body')[0];out.opened=!body.hidden;
for(let i=0;i<2;i++)await tick();
out.detailsStay=!body.hidden&&doc.activeElement===toggle&&same(before,kidsOf());
ITEMS[1].title='Approve two, changed';ITEMS[1].choices[0].precondition_digest='c'.repeat(64);
const open2=select(before[1],'button').find(b=>b.textContent==='Show details');open2.click();
for(let i=0;i<2;i++)await tick();
const after=kidsOf();out.changed=differ(before,after);
out.stillOpen=!select(after[1],'.details-body')[0].hidden;out.firstUntouched=after[0]===before[0]&&!body.hidden;
const approve=select(after[1],'button').find(b=>b.textContent==='Approve');approve.focus();
ITEMS[1].title='Approve two, changed again';for(let i=0;i<2;i++)await tick();
const last=kidsOf();const again=select(last[1],'button').find(b=>b.textContent==='Approve');
out.focusByKey=again!==approve&&doc.activeElement===again;
again.click();await sleep(40);$('sheet-confirm').click();await sleep(60);
out.digest=(sends().map(f=>JSON.parse(f.body||'{}').precondition_digest)||[]).pop();
"""
W3 = r"""
const before=kidsOf();
const trigger=select(before[0],'button').find(b=>b.textContent==='Approve');trigger.focus();trigger.click();await sleep(40);
out.sheetOpen=!$('action-sheet').hidden;
ITEMS[0].title='Changed while the window is open';ITEMS[1].title='Also changed';const r0=reads();
for(let i=0;i<2;i++)await tick();
out.read=reads()-r0;out.untouched=same(before,kidsOf())&&before[0].textContent.indexOf('Changed while')<0;
btn($('action-sheet'),'Cancel').click();await sleep(60);
const after=kidsOf();
out.drawn=after[0]!==before[0]&&after[0].textContent.indexOf('Changed while')>=0&&after[1].textContent.indexOf('Also changed')>=0;
const now=select(after[0],'button').find(b=>b.textContent==='Approve');
out.focusOnNew=doc.activeElement===now&&now.isConnected;
"""
W4 = r"""
const before=kidsOf();ATTN=500;await tick();
const line=kidsOf();out.failure=line.length===1&&line[0].textContent.indexOf('could not be loaded')>=0;
await tick();out.sameLine=kidsOf()[0]===line[0];
ATTN=200;await tick();out.back=kidsOf().length===2&&kidsOf()[0]!==before[0];
ITEMS.length=0;await tick();out.empty=kidsOf().length===1&&kidsOf()[0].textContent==='Nothing needs you right now.';
"""


def w1(out: dict) -> list[str]:
    found = bad(out, "sameNodes")
    if out["mutations"] or out["cards"] != 2 or out["reads"] < 2:
        found.append("counts %s" % {k: out[k] for k in ("mutations", "cards", "reads")})
    return found


def w2(out: dict) -> list[str]:
    found = bad(out, "opened", "detailsStay", "stillOpen", "firstUntouched", "focusByKey")
    if out["changed"] != [1] or out["digest"] != "c" * 64:
        found.append("changed %s digest %s" % (out["changed"], out["digest"]))
    return found


def w3(out: dict) -> list[str]:
    found = bad(out, "sheetOpen", "untouched", "drawn", "focusOnNew")
    if out["read"] < 1:
        found.append("no read happened while the window was open")
    return found


def w4(out: dict) -> list[str]:
    return bad(out, "failure", "sameLine", "back", "empty")


FEED6 = BASE + WATCH + r"""
const VIEW=%s;
const EVENTS=[];const ev=n=>({seq:n,type:'message',body:{text:'event '+n}});
let CLUSTER=null;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/requests'))return [200,{requests:[VIEW]}];
  if(url.startsWith('/api/v1/attention'))return [200,{items:[]}];
  if(url.startsWith('/api/v1/repositories'))return [200,{data:[{repository_id:'example/repository'}]}];
  if(/^\/api\/v1\/attempts\/att-1\/activity/.test(url)){const after=Number((/after=(\d+)/.exec(url)||[0,0])[1]);const fresh=EVENTS.filter(e=>e.seq>after);return [200,{events:fresh,next_after:EVENTS.length?EVENTS[EVENTS.length-1].seq:0,truncated:false,cluster:CLUSTER}];}
  return common(url,method,body);};
boot(['shell.js','sidebar.js','dashboard.js']);await sleep(500);
['card-requests-body','card-needs-body'].forEach(id=>{const n=$(id);if(n)n.hidden=false;});
BOX=()=>select(doc.body,'.feed-list')[0]||null;
let WRITES=0;{const d=Object.getOwnPropertyDescriptor(El.prototype,'scrollTop');Object.defineProperty(El.prototype,'scrollTop',{get:d.get,set(v){if(inBox(this))WRITES+=1;d.set.call(this,v);},configurable:true});}
const poll=async()=>{await sleep(180);};
// FC-37.6c3: a real browser drops a list's scroll offset when the list is moved; the fake one must too, or a test of keeping it proves nothing
['append','prepend','insertBefore','replaceChildren'].forEach(m=>{const o=El.prototype[m];El.prototype[m]=function(...a){a.forEach(n=>{if(n&&/feed-list/.test(String(n.className||'')))n._st=0;});return o.apply(this,a);};});
const card=()=>$('requests').children[0];
const rebuild=async label=>{VIEW.state_label=label;for(let i=0;i<2;i++){fire(doc,'visibilitychange');await sleep(100);}};
""" % json.dumps(dict(REQUEST_VIEW, tasks=[{"task_id": "T-5", "title": "Test it", "state": "RUNNING", "state_label": "Being worked on", "running": True, "attempt_id": "att-1", "attempt": 1, "step": 1, "step_count": 1}]))
FEED_HOLD = r"""
let HOLD=true;{const d=Object.getOwnPropertyDescriptor(El.prototype,'scrollHeight');Object.defineProperty(El.prototype,'scrollHeight',{get(){return HOLD&&/feed-list/.test(String(this.className||''))?0:d.get.call(this);},configurable:true});}
boot(['shell.js'"""
FEED6_HOLD = FEED6.replace("boot(['shell.js'", FEED_HOLD, 1)
F_PATCH = ("dashboard.js", "FEED_POLL_MS=2000", "FEED_POLL_MS=60")
F1 = r"""
EVENTS.push(ev(1),ev(2),ev(3));await poll();
const before=kidsOf();out.rows=before.length;MUT=0;WRITES=0;
await poll();await poll();
out.sameNodes=same(before,kidsOf());out.mutations=MUT;out.writes=WRITES;
"""
F2 = r"""
EVENTS.push(ev(1),ev(2),ev(3));await poll();
const list=BOX();const before=kidsOf();WRITES=0;
EVENTS.push(ev(4));await poll();
const after=kidsOf();out.kept=same(before,after.slice(0,3))&&after.length===4;out.scrolled=WRITES>=1;out.text=after[3].textContent;
// scrolled up: the box is taller than what shows and the person is above the end
Object.defineProperty(list,'scrollHeight',{get:()=>2000,configurable:true});list.scrollTop=100;WRITES=0;
EVENTS.push(ev(5));await poll();out.scrolledUpKept=list.scrollTop===100&&WRITES===0&&kidsOf().length===5;
list.scrollTop=2000-400;WRITES=0;EVENTS.push(ev(6));await poll();out.atEndFollows=WRITES>=1&&list.scrollTop===2000;
for(let n=7;n<=40;n++)EVENTS.push(ev(n));await poll();await poll();
out.shown=kidsOf().length;out.oldGone=!kidsOf().some(k=>k.textContent.endsWith('event 1'));
"""
F3 = r"""
EVENTS.push(ev(1),ev(2));CLUSTER={pod:{name:'pod-a',phase:'Running'},events:[]};await poll();
const before=kidsOf();out.hasCluster=before[0].className.indexOf('feed-cluster')>=0;
CLUSTER={pod:{name:'pod-a',phase:'Succeeded'},events:[]};await poll();
const after=kidsOf();out.changed=differ(before,after);out.text=after[0].textContent.indexOf('Succeeded')>=0;
await poll();out.clusterStable=kidsOf()[0]===after[0];
"""


def f1(out: dict) -> list[str]:
    found = bad(out, "sameNodes")
    if out["mutations"] or out["writes"] or out["rows"] != 3:
        found.append("counts %s" % {k: out[k] for k in ("mutations", "writes", "rows")})
    return found


def f2(out: dict) -> list[str]:
    found = bad(out, "kept", "scrolled", "scrolledUpKept", "atEndFollows", "oldGone")
    if out["shown"] != 30 or not out["text"].endswith("event 4"):
        found.append("shown %s %s" % (out["shown"], out["text"]))
    return found


def f3(out: dict) -> list[str]:
    return bad(out, "hasCluster", "text", "clusterStable") + ([] if out["changed"] == [0] else ["changed %s" % out["changed"]])


F4 = r"""
EVENTS.push(ev(1));await poll();                       // drawn while the list has no height
const list=BOX();WRITES=0;HOLD=false;
await poll();out.settled=WRITES>=1&&list.scrollTop===list.scrollHeight;
WRITES=0;await poll();await poll();out.thenQuiet=WRITES===0&&kidsOf().length===1;
"""


def f4(out: dict) -> list[str]:
    return bad(out, "settled", "thenQuiet")


G_UP = r"""
EVENTS.push(ev(1),ev(2),ev(3));await poll();
const list=BOX();Object.defineProperty(list,'scrollHeight',{get:()=>2000,configurable:true});list.scrollTop=100;
const rows=kidsOf(),c0=card();WRITES=0;
await rebuild('Changed once');
out.rebuilt=card()!==c0;out.sameList=BOX()===list&&card().contains(list);out.sameRows=same(rows,kidsOf());out.top=list.scrollTop;
await poll();await poll();out.topLater=list.scrollTop;
EVENTS.push(ev(4));await poll();out.topAfterEvent=list.scrollTop;out.rowsAfter=kidsOf().length;
// A4: nothing changed and nothing redrawn: no scroll write at all
WRITES=0;await poll();await poll();out.quietWrites=WRITES;
"""
G_END = r"""
EVENTS.push(ev(1),ev(2),ev(3));await poll();
const list=BOX();Object.defineProperty(list,'scrollHeight',{get:()=>2000,configurable:true});list.scrollTop=2000;
const c0=card();
await rebuild('Changed once');
out.rebuilt=card()!==c0;out.sameList=BOX()===list;out.top=list.scrollTop;
WRITES=0;EVENTS.push(ev(4));await poll();out.follows=WRITES>=1&&list.scrollTop===2000&&kidsOf().length===4;
"""
G_HIDDEN = r"""
HOLD=false;EVENTS.push(ev(1));await poll();await poll();
const list=BOX();out.drawnToEnd=list.scrollTop===list.scrollHeight;
HOLD=true;const c0=card();await rebuild('Changed once');out.rebuilt=card()!==c0&&BOX()===list;
HOLD=false;WRITES=0;await poll();
out.settled=WRITES>=1&&list.scrollTop===list.scrollHeight;
WRITES=0;await poll();await poll();out.thenQuiet=WRITES===0;
"""


def g_up(out: dict) -> list[str]:
    found = bad(out, "rebuilt", "sameList", "sameRows")
    if out["top"] != 100 or out["topLater"] != 100 or out["topAfterEvent"] != 100 or out["rowsAfter"] != 4 or out["quietWrites"]:
        found.append("position %s" % {k: out[k] for k in ("top", "topLater", "topAfterEvent", "rowsAfter", "quietWrites")})
    return found


def g_end(out: dict) -> list[str]:
    return bad(out, "rebuilt", "sameList", "follows") + ([] if out["top"] == 2000 else ["top %s" % out["top"]])


def g_hidden(out: dict) -> list[str]:
    return bad(out, "drawnToEnd", "rebuilt", "settled", "thenQuiet")


def run6(case: unittest.TestCase, page: str, path: str, prefix: str, body: str, *patches: tuple[str, str, str]) -> dict:
    return run_scenario(case, page, path, patched(prefix + body, *patches), timeout=120)


class LiveRegionsTwo(unittest.TestCase):
    def test_b1_status_rows_ticks_with_the_same_data_touch_nothing(self) -> None:
        out = run6(self, "status.html", "/status", STATUS6, S1)
        self.assertEqual([], s1(out), out)

    def test_b2_status_one_row_changes_and_the_times_update_in_place(self) -> None:
        out = run6(self, "status.html", "/status", STATUS6, S2)
        self.assertEqual([], s2(out), out)

    def test_b7_status_a_failing_address_ticking_its_seen_seconds_is_not_redrawn(self) -> None:
        out = run6(self, "status.html", "/status", STATUS6, S3)
        self.assertEqual([], s3(out), out)

    def test_b8_status_a_disk_and_memory_row_whose_figures_move_each_read_is_not_redrawn(self) -> None:
        out = run6(self, "status.html", "/status", STATUS6, S5)
        self.assertEqual([], s5(out), out)

    def test_b8_without_the_narrow_signature_the_moving_figures_redraw_the_row(self) -> None:
        patch = ("status.js", "const flat=JSON.stringify([row.area,row.label,row.state_word,row.level,area==='disk_memory'?null:row.sentence,row.action,row.command,seen]);", "const flat=JSON.stringify(row);")
        self.assertNotEqual([], s5(run6(self, "status.html", "/status", STATUS6, S5, patch)))

    def test_b8_with_the_sentence_back_in_the_signature_the_row_is_redrawn(self) -> None:
        patch = ("status.js", "area==='disk_memory'?null:row.sentence", "row.sentence")
        self.assertNotEqual([], s5(run6(self, "status.html", "/status", STATUS6, S5, patch)))

    def test_b8_without_the_in_place_sentence_write_the_old_words_stay(self) -> None:
        patch = ("status.js", "times.push([span,fresh=>words(fresh.sentence)]);", "")
        self.assertNotEqual([], s5(run6(self, "status.html", "/status", STATUS6, S5, patch)))

    def test_b7_status_a_focused_card_toggle_keeps_focus_and_open_state_when_its_row_changes(self) -> None:
        out = run6(self, "status.html", "/status", STATUS6_CARDS, S4)
        self.assertEqual([], s4(out), out)

    def test_b7_feed_first_drawn_without_a_height_still_scrolls_once_it_has_one(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6_HOLD, F4, F_PATCH)
        self.assertEqual([], f4(out), out)

    def test_b1_account_who_and_sessions_ticks_touch_nothing(self) -> None:
        out = run6(self, "account.html", "/account", ACCOUNT6, C1)
        self.assertEqual([], c1(out), out)

    def test_b3_account_last_use_updates_in_place_and_a_session_added_or_gone_moves_only_itself(self) -> None:
        out = run6(self, "account.html", "/account", ACCOUNT6, C2)
        self.assertEqual([], c2(out), out)

    def test_b1_needs_you_ticks_with_the_same_data_touch_nothing(self) -> None:
        out = run6(self, "dashboard.html", "/work", WORK6, W1)
        self.assertEqual([], w1(out), out)

    def test_b4_needs_you_changed_card_keeps_its_open_details_and_focus_and_sends_the_current_digest(self) -> None:
        out = run6(self, "dashboard.html", "/work", WORK6, W2)
        self.assertEqual([], w2(out), out)

    def test_b4_needs_you_waits_for_an_open_window_and_draws_once_after_it(self) -> None:
        out = run6(self, "dashboard.html", "/work", WORK6, W3)
        self.assertEqual([], w3(out), out)

    def test_b4_needs_you_failure_and_empty_lines(self) -> None:
        out = run6(self, "dashboard.html", "/work", WORK6, W4)
        self.assertEqual([], w4(out), out)

    def test_b1_feed_polls_without_a_new_event_touch_nothing(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, F1, F_PATCH)
        self.assertEqual([], f1(out), out)

    def test_b5_feed_a_new_event_appends_one_row_and_scrolls_only_when_at_the_end(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, F2, F_PATCH)
        self.assertEqual([], f2(out), out)

    def test_b5_feed_a_changed_cluster_changes_only_its_block(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, F3, F_PATCH)
        self.assertEqual([], f3(out), out)

    def test_a1_a_rebuilt_card_leaves_a_scrolled_up_feed_where_it_was(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, G_UP, F_PATCH)
        self.assertEqual([], g_up(out), out)

    def test_a2_a_rebuilt_card_leaves_a_feed_at_its_end_at_its_end(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, G_END, F_PATCH)
        self.assertEqual([], g_end(out), out)

    def test_a3_a_card_rebuilt_without_height_settles_to_the_end_when_it_has_height(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6_HOLD, G_HIDDEN, F_PATCH)
        self.assertEqual([], g_hidden(out), out)

    def test_a5_without_the_one_list_the_read_or_the_put_back_the_tests_fail(self) -> None:
        new = ("dashboard.js", "let list=feed.list;", "let list=null;")
        read = ("dashboard.js", "if(list.isConnected&&list.scrollHeight>0)feed.keep=", "if(false)feed.keep=")
        put = ("dashboard.js", "if(k&&l&&'scrollTop' in l)l.scrollTop=", "if(false)l.scrollTop=")
        settle = ("dashboard.js", "if(feed.drawn===list)feed.settle=true;}", "}")
        for patch in (new, read, put):
            self.assertNotEqual([], g_up(run6(self, "dashboard.html", "/work", FEED6, G_UP, F_PATCH, patch)))
        for patch in (new, put):
            self.assertNotEqual([], g_end(run6(self, "dashboard.html", "/work", FEED6, G_END, F_PATCH, patch)))
        self.assertNotEqual([], g_hidden(run6(self, "dashboard.html", "/work", FEED6_HOLD, G_HIDDEN, F_PATCH, settle)))

    # ------------------------------------------------------------------------------------------ B6: each part removed must fail
    def test_b6_without_the_status_signature_compare_every_tick_replaces_the_rows(self) -> None:
        patch = ("status.js", "if(!have||have.sig!==sig||next.has(area)){", "if(true){")
        self.assertNotEqual([], s1(run6(self, "status.html", "/status", STATUS6, S1, patch)))
        self.assertNotEqual([], s2(run6(self, "status.html", "/status", STATUS6, S2, patch)))

    def test_b6_without_the_in_place_time_update_status_and_account_show_stale_times(self) -> None:
        self.assertNotEqual([], s2(run6(self, "status.html", "/status", STATUS6, S2, ("status.js", "span.setAttribute('aria-live','off');", ""))))
        self.assertNotEqual([], c2(run6(self, "account.html", "/account", ACCOUNT6, C2, ("account.js", "used.setAttribute('aria-live','off');", ""))))
        self.assertNotEqual([], s2(run6(self, "status.html", "/status", STATUS6, S2, ("status.js", "const value=get(fresh);if(span.textContent!==value)span.textContent=value;", ""))))
        self.assertNotEqual([], c2(run6(self, "account.html", "/account", ACCOUNT6, C2, ("account.js", "if(used.textContent!==text)used.textContent=text;", ""))))

    def test_b6_without_the_account_signature_compare_every_tick_replaces_the_blocks(self) -> None:
        who = ("account.js", "if(C.who&&C.who.sig===sig&&C.who.node.parentNode===target)return;", "")
        rows = ("account.js", "if(!have||have.sig!==sig){have=drawSession", "if(true){have=drawSession")
        self.assertNotEqual([], c1(run6(self, "account.html", "/account", ACCOUNT6, C1, who)))
        self.assertNotEqual([], c1(run6(self, "account.html", "/account", ACCOUNT6, C1, rows)))
        self.assertNotEqual([], c2(run6(self, "account.html", "/account", ACCOUNT6, C2, rows)))

    def test_b6_without_the_needs_you_signature_compare_or_hold_the_cards_are_lost(self) -> None:
        compare = ("dashboard.js", "if(!have||have.sig!==sig){", "if(true){")
        hold = ("dashboard.js", "if(ACT.sheet){NEEDS.held=true;return;}", "")
        self.assertNotEqual([], w1(run6(self, "dashboard.html", "/work", WORK6, W1, compare)))
        self.assertNotEqual([], w2(run6(self, "dashboard.html", "/work", WORK6, W2, compare)))
        self.assertNotEqual([], w3(run6(self, "dashboard.html", "/work", WORK6, W3, hold)))

    def test_b7_without_the_seen_exclusion_the_status_row_is_redrawn(self) -> None:
        patch = ("status.js", "[entry.address,entry.failures,!!entry.waiting_seconds]", "entry")
        self.assertNotEqual([], s3(run6(self, "status.html", "/status", STATUS6, S3, patch)))

    def test_b7_without_the_toggle_key_or_the_settle_flag_the_tests_fail(self) -> None:
        key = ("status.js", "if(box.ctl&&box.ctl.button)box.ctl.button.setAttribute('data-focus-key','health:'+String(row.area||'')+':toggle');", "")
        settle = ("dashboard.js", "if(first)feed.settle=true;", "")
        self.assertNotEqual([], s4(run6(self, "status.html", "/status", STATUS6_CARDS, S4, key)))
        self.assertNotEqual([], f4(run6(self, "dashboard.html", "/work", FEED6_HOLD, F4, F_PATCH, settle)))

    def test_b6_without_the_feed_caches_or_the_scroll_rule_the_feed_is_redrawn(self) -> None:
        rows = ("dashboard.js", "if(!row){const [label,detail]=feedLine(item);", "if(true){const [label,detail]=feedLine(item);")
        cluster = ("dashboard.js", "if(!feed.clusterNode||feed.clusterSig!==sig){", "if(true){")
        scroll = ("dashboard.js", "if(canScroll&&(first||added||feed.settle)&&(atEnd||feed.settle))", "if(canScroll)")
        self.assertNotEqual([], f1(run6(self, "dashboard.html", "/work", FEED6, F1, F_PATCH, rows)))
        self.assertNotEqual([], f2(run6(self, "dashboard.html", "/work", FEED6, F2, F_PATCH, rows)))
        self.assertNotEqual([], f3(run6(self, "dashboard.html", "/work", FEED6, F3, F_PATCH, cluster)))
        self.assertNotEqual([], f1(run6(self, "dashboard.html", "/work", FEED6, F1, F_PATCH, scroll)))
        self.assertNotEqual([], f2(run6(self, "dashboard.html", "/work", FEED6, F2, F_PATCH, scroll)))


# ---------------------------------------------------------------------------------------------------------------- FC-37.6c4: a redrawn request card keeps keyboard focus
H_SETUP = r"""
const VIEW2=Object.assign({},VIEW,{request_id:'rq-2123456789abcdef',text:'Second request',tasks:[{task_id:'T-6',title:'Other',state:'RUNNING',state_label:'Being worked on',running:true,attempt_id:'att-2',attempt:1,step:1,step_count:1}]});
let LISTV=[VIEW];const hwas=ROUTES;
ROUTES=(url,method,body)=>/^\/api\/v1\/attempts\/att-2\/activity/.test(url)?[200,{events:[],next_after:0,truncated:false,cluster:null}]:url.startsWith('/api/v1/requests')?[200,{requests:LISTV}]:hwas(url,method,body);
const hbtn=(c,re)=>select(c,'button').find(b=>re.test(b.getAttribute('aria-label')||b.textContent));
const hstatus=()=>$('action-status');
const htall=list=>{Object.defineProperty(list,'scrollHeight',{get:()=>2000,configurable:true});};
"""
H1 = H_SETUP + r"""
EVENTS.push(ev(1),ev(2));await poll();
const c0=card(),ctl=hbtn(c0,/to this request/);ctl.focus();
await rebuild('Changed once');
const c1=card(),nb=hbtn(c1,/to this request/);
out.rebuilt=c1!==c0;out.newControl=!!nb&&nb!==ctl&&doc.activeElement===nb;out.notBody=doc.activeElement!==doc.body;
// two controls with one label: the same one, by position
VIEW.tasks=[VIEW.tasks[0],Object.assign({},VIEW.tasks[0],{task_id:'T-7',attempt_id:'att-3'})];
ROUTES=(url,m,b)=>/^\/api\/v1\/attempts\/att-3\/activity/.test(url)?[200,{events:[],next_after:0,truncated:false,cluster:null}]:/^\/api\/v1\/attempts\/att-2\/activity/.test(url)?[200,{events:[],next_after:0,truncated:false,cluster:null}]:url.startsWith('/api/v1/requests')?[200,{requests:LISTV}]:hwas(url,m,b);
await rebuild('Changed twice');
const twin=select(card(),'summary').filter(n=>/Skills given/.test(n.textContent));out.twins=twin.length;
if(twin.length===2){twin[1].focus();await rebuild('Changed thrice');const again=select(card(),'summary').filter(n=>/Skills given/.test(n.textContent));out.sameByPosition=again.length===2&&again[0]!==twin[0]&&doc.activeElement===again[1];}
"""
H2 = H_SETUP + r"""
EVENTS.push(ev(1),ev(2),ev(3));await poll();
const list=BOX();htall(list);list.scrollTop=100;list.focus();
const c0=card();WRITES=0;
await rebuild('Changed once');
out.rebuilt=card()!==c0;out.onList=BOX()===list&&doc.activeElement===list;out.top=list.scrollTop;
await poll();out.stillOnList=doc.activeElement===list;out.topLater=list.scrollTop;
"""
H3 = H_SETUP + r"""
EVENTS.push(ev(1));await poll();
hbtn(card(),/to this request/).focus();VIEW.can_direct=false;
await rebuild('Changed once');
out.control=!hbtn(card(),/to this request/);out.onCard=doc.activeElement===card()&&doc.activeElement!==doc.body;out.cardTab=card().tabIndex;
// the card is gone and others are left: the status line
VIEW.can_direct=true;await rebuild('Changed twice');hbtn(card(),/to this request/).focus();
LISTV=[VIEW2];await rebuild('Changed thrice');
out.goneOthers=doc.activeElement===hstatus()&&$('requests').children.length===1;
// the list is now empty
hbtn(card(),/Add a direction for the next step|to this request/).focus();
LISTV=[];await rebuild('Changed four');
out.empty=doc.activeElement===hstatus()&&$('requests').children.length===1&&/not asked/.test($('requests').textContent);
"""
H4 = H_SETUP + r"""
LISTV=[VIEW,VIEW2];await rebuild('Changed once');
const two=$('requests').children,c1=two[1],list2=select(c1,'.feed-list')[0];htall(list2);list2.scrollTop=100;
out.twoCards=two.length===2&&!!list2;
const mine=hbtn(c1,/for the next step|to this request/);mine.focus();
BOX=()=>$('requests').children[1];MUT=0;let MOVED=0;{const o=El.prototype._adopt;El.prototype._adopt=function(n){if(n===c1)MOVED+=1;return o.call(this,n);};}      // (a card put into a parent again: a browser would blur it and reset its lists' scroll)
await rebuild('Changed twice');
out.otherKept=$('requests').children[1]===c1&&MUT===0&&MOVED===0;out.firstNew=$('requests').children.length===2;
out.keptFocus=doc.activeElement===mine&&mine.isConnected;out.keptList=select(c1,'.feed-list')[0]===list2&&list2.scrollTop===100;
// focus outside the cards is never moved by a redraw
const box=select(doc.body,'button,input,textarea').find(n=>!n._blocked()&&!$('requests').contains(n));if(box)box.focus();out.hasBox=!!box&&doc.activeElement===box;if(box){await rebuild('Changed thrice');out.boxKept=doc.activeElement===box;}
"""


def h1(out: dict) -> list[str]:
    return bad(out, "rebuilt", "newControl", "notBody", "sameByPosition") + ([] if out["twins"] == 2 else ["twins %s" % out["twins"]])


def h2(out: dict) -> list[str]:
    found = bad(out, "rebuilt", "onList", "stillOnList")
    if out["top"] != 100 or out["topLater"] != 100:
        found.append("position %s" % {k: out[k] for k in ("top", "topLater")})
    return found


def h3(out: dict) -> list[str]:
    return bad(out, "control", "onCard", "goneOthers", "empty") + ([] if out["cardTab"] == -1 else ["tabindex %s" % out["cardTab"]])


def h4(out: dict) -> list[str]:
    return bad(out, "twoCards", "otherKept", "firstNew", "keptFocus", "keptList", "hasBox", "boxKept")


class FocusAfterRebuild(unittest.TestCase):
    def test_c4_a1_a_control_with_no_written_key_keeps_focus_when_its_card_is_rebuilt(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, H1, F_PATCH)
        self.assertEqual([], h1(out), out)

    def test_c4_a2_a_feed_list_keeps_focus_and_its_place_when_its_card_is_rebuilt(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, H2, F_PATCH)
        self.assertEqual([], h2(out), out)

    def test_c4_a3_a_control_that_is_gone_hands_focus_to_its_card_and_a_gone_card_to_the_status_line(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, H3, F_PATCH)
        self.assertEqual([], h3(out), out)

    def test_c4_a4_a_card_that_was_not_rebuilt_is_not_moved_and_focus_outside_is_left_alone(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, H4, F_PATCH)
        self.assertEqual([], h4(out), out)

    def test_c4_a6_without_the_early_read_the_stamps_place_or_the_card_fallback_the_tests_fail(self) -> None:
        late = ("dashboard.js", "const back=shell?shell.holdFocus(target):null;", "let back=null;")
        late2 = ("dashboard.js", "  ACT.cards=keep;\n  const current=Array.from(target.children||[]);", "  ACT.cards=keep;back=shell?shell.holdFocus(target):null;\n  const current=Array.from(target.children||[]);")
        stamp = ("dashboard.js", "if(n.getAttribute('data-focus-key')||(typeof n.closest", "if(true||(typeof n.closest")
        move = ("dashboard.js", "if(shell)shell.place(target,nodes);else target.replaceChildren(...nodes);", "target.replaceChildren(...nodes);")
        card_fallback = ("dashboard.js", "back([mine,statusNode()],{preventScroll:true});", "back([statusNode()],{preventScroll:true});")
        self.assertNotEqual([], h2(run6(self, "dashboard.html", "/work", FEED6, H2, F_PATCH, late, late2)))
        self.assertNotEqual([], h1(run6(self, "dashboard.html", "/work", FEED6, H1, F_PATCH, stamp)))
        self.assertNotEqual([], h4(run6(self, "dashboard.html", "/work", FEED6, H4, F_PATCH, move)))
        self.assertNotEqual([], h3(run6(self, "dashboard.html", "/work", FEED6, H3, F_PATCH, card_fallback)))


# ---------------------------------------------------------------------------------------------------------------- FC-37.6c5: a Work sheet whose trigger was redrawn gives focus back to the same control
K_SETUP = H_SETUP + r"""
VIEW.can_clear=true;
EVENTS.push(ev(1));await poll();await rebuild('Cancellable');
const kctl=c=>hbtn(c,/Clear this request/),kdir=c=>hbtn(c,/to this request/);
const sheetCancel=()=>select($('action-sheet'),'button').find(b=>b.textContent==='Cancel');
"""
K1 = K_SETUP + r"""
const c0=card(),ctl=kctl(c0);ctl.focus();ctl.click();await sleep(60);
out.opened=!$('action-sheet').hidden;
await rebuild('Changed while open');
const c1=card(),nb=kctl(c1);out.rebuilt=c1!==c0&&nb!==ctl&&!ctl.isConnected;
sheetCancel().click();await sleep(40);
out.closed=$('action-sheet').hidden;out.onNew=!!nb&&doc.activeElement===nb;out.notStatus=doc.activeElement!==hstatus();
// the direction sheet, the same way
const d0=kdir(card());d0.focus();d0.click();await sleep(60);out.dirOpened=!$('direction-sheet').hidden;
await rebuild('Changed while the direction sheet is open');
const d1=kdir(card());out.dirRebuilt=d1!==d0&&!d0.isConnected;
$('direction-cancel').click();await sleep(40);
out.dirClosed=$('direction-sheet').hidden;out.dirOnNew=!!d1&&doc.activeElement===d1;
"""
K2 = K_SETUP + r"""
kctl(card()).focus();kctl(card()).click();await sleep(60);
VIEW.can_clear=false;await rebuild('The control is gone');
out.controlGone=!kctl(card());sheetCancel().click();await sleep(40);
out.onCard=doc.activeElement===card()&&doc.activeElement!==doc.body;
VIEW.can_clear=true;await rebuild('Back');
kctl(card()).focus();kctl(card()).click();await sleep(60);
LISTV=[VIEW2];await rebuild('The card is gone');
out.cardGone=$('requests').children.length===1&&!$('request-'+VIEW.request_id);
sheetCancel().click();await sleep(40);out.onStatus=doc.activeElement===hstatus();
// the direction sheet, the same two steps
LISTV=[VIEW];VIEW.can_clear=true;await rebuild('Again');
kdir(card()).focus();kdir(card()).click();await sleep(60);VIEW.can_direct=false;await rebuild('Direction gone');
$('direction-cancel').click();await sleep(40);out.dirOnCard=doc.activeElement===card();
VIEW.can_direct=true;await rebuild('Back again');kdir(card()).focus();kdir(card()).click();await sleep(60);
LISTV=[VIEW2];await rebuild('Gone again');$('direction-cancel').click();await sleep(40);out.dirOnStatus=doc.activeElement===hstatus();
"""
K3 = K_SETUP + r"""
const c0=card(),ctl=kctl(c0);ctl.focus();ctl.click();await sleep(60);
sheetCancel().click();await sleep(40);
out.same=card()===c0&&doc.activeElement===ctl;
// a close that does not restore (the controller no longer accepts the token) puts focus neither on the trigger nor on the status line
const kr=ROUTES;ROUTES=(url,m,b)=>url.startsWith('/api/v1/intents')&&m==='POST'?[401,{}]:kr(url,m,b);
ctl.focus();ctl.click();await sleep(60);$('sheet-confirm').click();await sleep(60);
out.noRestore=$('action-sheet').hidden&&doc.activeElement!==ctl&&doc.activeElement!==hstatus();
const d0=kdir(card());d0.focus();d0.click();await sleep(60);$('direction-text').value='A note';$('direction-send').click();await sleep(60);
out.dirNoRestore=$('direction-sheet').hidden&&doc.activeElement!==d0&&doc.activeElement!==hstatus();
"""


def k1(out: dict) -> list[str]:
    return bad(out, "opened", "rebuilt", "closed", "onNew", "notStatus", "dirOpened", "dirRebuilt", "dirClosed", "dirOnNew")


def k2(out: dict) -> list[str]:
    return bad(out, "controlGone", "onCard", "cardGone", "onStatus", "dirOnCard", "dirOnStatus")


def k3(out: dict) -> list[str]:
    return bad(out, "same", "noRestore", "dirNoRestore")


class SheetFocusAfterTriggerRedraw(unittest.TestCase):
    def test_c5_a1_a_sheet_whose_trigger_was_rebuilt_gives_focus_to_the_control_with_the_same_key(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, K1, F_PATCH)
        self.assertEqual([], k1(out), out)

    def test_c5_a2_a_gone_control_hands_focus_to_its_card_and_a_gone_card_to_the_status_line(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, K2, F_PATCH)
        self.assertEqual([], k2(out), out)

    def test_c5_a3_a_trigger_that_was_not_rebuilt_is_focused_and_a_close_without_restore_moves_nothing(self) -> None:
        out = run6(self, "dashboard.html", "/work", FEED6, K3, F_PATCH)
        self.assertEqual([], k3(out), out)

    def test_c5_a4_without_the_key_lookup_a_fresh_lookup_or_the_card_fallback_the_tests_fail(self) -> None:
        no_key = ("dashboard.js", "if(mark.key!==null&&document.body", "if(false&&document.body")
        stale = ("dashboard.js", "take(Array.from(document.body.querySelectorAll('[data-focus-key]')).find(n=>n.getAttribute('data-focus-key')===mark.key))", "take(mark.node)")
        stale2 = ("dashboard.js", "  const mark={key:null,request:null};\n", "  const mark={key:null,request:null,node:Array.from(document.body.querySelectorAll('[data-focus-key]')).find(n=>n===trigger)};\n")
        no_card = ("dashboard.js", "  if(take(card))return;\n", "")
        self.assertNotEqual([], k1(run6(self, "dashboard.html", "/work", FEED6, K1, F_PATCH, no_key)))
        self.assertNotEqual([], k2(run6(self, "dashboard.html", "/work", FEED6, K2, F_PATCH, no_card)))
        self.assertNotEqual([], k1(run6(self, "dashboard.html", "/work", FEED6, K1, F_PATCH, stale, stale2)))


if __name__ == "__main__":
    unittest.main()
