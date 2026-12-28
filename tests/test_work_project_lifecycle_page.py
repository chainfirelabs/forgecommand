"""FC-32.1a (D-092), slice B: sharing, archive, delete and recover on the page.

The real ``dashboard.js`` runs under node against the fake page of ``tests/work_page_world.py`` (the header: the people, the Shared mark, Share, Unarchive and the read-only archived view), and the real
``sidebar.js`` runs against the small DOM of ``tests/test_status_pages.py`` (the "more" menu of a project row, rename in place, the confirmation window, the sharing window, the Archived and Recently deleted
sections).  Nothing here reaches a network.

* **B1** Every member sees the people in the project and, when there are several, a Shared mark; the owner (and an administrator) has Share; the sharing window adds a person by the exact text typed.
* **B2** The menu shows only what the person's role and the project's state allow; rename is in place; archive, unarchive, delete (the name typed) and recover go through a confirmation and the intent
  path (digest, key of their own, 412 on a stale page); an archived project is read-only with an Unarchive action for the owner.
* **B3** The menu has roles, arrow keys, Escape returning focus; the stylesheet gives it room at 360 px and uses tokens only.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_shell_theme import SIDEBAR_SESSION, run_node
from tests.test_status_pages import SHELL_DOM
from tests.test_work_project_controls_page import EXTRA, ROLES
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ---------------------------------------------------------------------------------------------------- B1 and B2: the header
HEADER = EXTRA + ROLES + r"""
const shares=[];
const baseWin2=win;
win=function(pathname){const w=baseWin2(pathname);w.ForgeSidebar={share:(id,trigger)=>{shares.push({id:id,trigger:trigger&&trigger.id});}};return w;};
const people=(...list)=>list.map(([name,role])=>({member_id:'ac-'+name.toLowerCase(),role:role,name:name}));
"""


def header(case: unittest.TestCase, body: str) -> dict:
    return run_scenario(case, HEADER + body)


class HeaderTests(unittest.TestCase):
    def test_every_member_sees_the_people_and_a_project_with_several_says_shared(self) -> None:
        seen = header(self, r"""
(async()=>{
 const out={};const look=()=>({people:ids['project-members'].textContent,peopleShown:visible('project-members'),shared:visible('project-shared'),share:visible('ctl-share'),shareEnabled:visible('ctl-share')&&!ids['ctl-share'].disabled,box:visible('project-controls')});
 as('viewer','ACTIVE',{members:people(['Ada','owner'],['Bob','collaborator'],['Cy','viewer'])});start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.viewer=look();
 as('collaborator','ACTIVE',{members:people(['Ada','owner'],['Bob','collaborator'],['Cy','viewer'])});fire(ids.refresh,'click');await sleep(150);out.collaborator=look();
 as('owner','ACTIVE',{members:people(['Ada','owner'],['Bob','collaborator'],['Cy','viewer'])});fire(ids.refresh,'click');await sleep(150);out.owner=look();
 as('administrator','ACTIVE',{members:people(['Ada','owner'],['Bob','collaborator'])});fire(ids.refresh,'click');await sleep(150);out.administrator=look();
 as('owner','ACTIVE',{members:people(['Ada','owner'])});fire(ids.refresh,'click');await sleep(150);out.alone=look();
 as('owner','ACTIVE',{members:people(['<b>Ada</b>','owner'])});fire(ids.refresh,'click');await sleep(150);out.markup=ids['project-members'].textContent;
 as('owner','ACTIVE',{members:undefined});delete world.project.members;fire(ids.refresh,'click');await sleep(150);out.none=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        everyone = "People in this project: Ada (owner), Bob (collaborator), Cy (viewer)."
        self.assertEqual((everyone, True, True, False), (seen["viewer"]["people"], seen["viewer"]["peopleShown"], seen["viewer"]["shared"], seen["viewer"]["share"]))      # a viewer sees who is there, and cannot share
        self.assertEqual((everyone, True, False), (seen["collaborator"]["people"], seen["collaborator"]["shared"], seen["collaborator"]["share"]))
        self.assertEqual((everyone, True, True, True), (seen["owner"]["people"], seen["owner"]["shared"], seen["owner"]["share"], seen["owner"]["shareEnabled"]))
        self.assertEqual(("People in this project: Ada (owner), Bob (collaborator).", True), (seen["administrator"]["people"], seen["administrator"]["share"]))
        self.assertEqual(("People in this project: Ada (owner).", False, True), (seen["alone"]["people"], seen["alone"]["shared"], seen["alone"]["share"]))      # alone: no Shared mark
        self.assertEqual("People in this project: <b>Ada</b> (owner).", seen["markup"])      # text, never markup
        self.assertEqual((False, False), (seen["none"]["peopleShown"], seen["none"]["shared"]))

    def test_share_opens_the_sharing_window_of_the_sidebar_for_this_project(self) -> None:
        seen = header(self, r"""
(async()=>{
 const out={};as('owner','ACTIVE',{members:people(['Ada','owner'])});start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 ids['ctl-share'].click();await sleep(30);out.shares=shares.slice();out.posts=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([{"id": PROJECT, "trigger": "ctl-share"}], seen["shares"])
        self.assertEqual(0, seen["posts"], "opening the window sends nothing")

    def test_without_the_sidebar_script_share_says_so_in_plain_words(self) -> None:
        seen = run_scenario(self, EXTRA + ROLES + r"""
(async()=>{
 const out={};as('owner','ACTIVE',{members:people0()});start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 ids['ctl-share'].click();await sleep(30);out.status=ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
function people0(){return [{member_id:'ac-ada',role:'owner',name:'Ada'}];}
""")
        self.assertEqual("The sharing window did not load. Reload the page and try again.", seen["status"])

    def test_an_archived_project_is_read_only_with_unarchive_for_the_owner(self) -> None:
        seen = header(self, r"""
(async()=>{
 const out={};const look=()=>({shown:['ctl-pause','ctl-resume','ctl-end','ctl-continue','ctl-unarchive','ctl-share'].filter(visible),box:visible('project-controls'),unarchiveDisabled:ids['ctl-unarchive'].disabled,note:ids['project-controls-note'].textContent,
   archived:ids['project-archived-note'].textContent,archivedShown:visible('project-archived-note'),pill:ids['project-state'].textContent,composer:ids['composer-note'].textContent,sendDisabled:ids['msg-send'].disabled,textDisabled:ids['msg-text'].disabled});
 as('owner','ARCHIVED',{members:people(['Ada','owner'])});start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.owner=look();
 as('owner','ARCHIVED',{paused:true,members:people(['Ada','owner'])});fire(ids.refresh,'click');await sleep(150);out.pausedArchived=look();
 as('collaborator','ARCHIVED',{members:people(['Ada','owner'],['Bob','collaborator'])});fire(ids.refresh,'click');await sleep(150);out.collaborator=look();
 as('owner','ACTIVE',{members:people(['Ada','owner'])});fire(ids.refresh,'click');await sleep(150);out.active=look();
 as('owner','ARCHIVED',{members:people(['Ada','owner'])});fire(ids.refresh,'click');await sleep(150);
 world.facts={state:'ARCHIVED',name:'Documentation cleanup'};
 ids['ctl-unarchive'].click();await sleep(60);
 out.sheet={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,confirm:ids['sheet-confirm'].textContent,disabled:ids['sheet-confirm'].disabled,reason:visible('sheet-reason-wrap')};
 ids['sheet-confirm'].click();await sleep(80);
 out.sent=posts();out.closed=ids['action-sheet'].hidden;out.status=ids['project-status'].textContent;
 as('owner','ACTIVE',{members:people(['Ada','owner'])});fire(ids.refresh,'click');await sleep(150);world.facts={state:'ACTIVE'};
 out.afterwards=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        owner = seen["owner"]
        self.assertEqual((["ctl-unarchive", "ctl-share"], False, "Archived"), (owner["shown"], owner["unarchiveDisabled"], owner["pill"]))      # nothing of Pause, End or Continue
        self.assertTrue(owner["archivedShown"])
        self.assertIn("This project is archived. It is read-only", owner["archived"])
        self.assertIn("Select Unarchive to work in it again.", owner["archived"])
        self.assertEqual("This project is archived. Unarchive it to continue.", owner["composer"])
        self.assertEqual((True, True), (owner["sendDisabled"], owner["textDisabled"]))
        self.assertEqual(["ctl-unarchive", "ctl-share"], seen["pausedArchived"]["shown"], "Resume is not offered for an archived project")
        collaborator = seen["collaborator"]
        self.assertEqual(([], False), (collaborator["shown"], collaborator["box"]))      # no Unarchive for anyone but the owner (or an administrator); the note explains
        self.assertEqual("", collaborator["note"])
        self.assertIn("Ask the owner to unarchive it.", collaborator["archived"])
        self.assertFalse(seen["active"]["archivedShown"])
        self.assertEqual(("Unarchive this project", "Unarchive the project", False, False), (seen["sheet"]["title"], seen["sheet"]["confirm"], seen["sheet"]["disabled"], seen["sheet"]["reason"]))
        self.assertIn("back to the state it had", seen["sheet"]["intro"])
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.unarchive", PROJECT, {}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertTrue(sent["key"])
        self.assertTrue(seen["closed"])
        self.assertTrue(seen["status"].startswith("Unarchived. The project is back in the state it had"))
        self.assertEqual(["ctl-pause", "ctl-resume", "ctl-end", "ctl-share"], seen["afterwards"]["shown"])      # (FC-31.7c: Resume is shown, disabled, while not paused)

    def test_an_unarchive_of_a_project_that_is_not_archived_is_refused_before_anything_is_sent(self) -> None:
        seen = header(self, r"""
(async()=>{
 const out={};as('owner','ARCHIVED',{members:people(['Ada','owner'])});start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 world.facts={state:'ACTIVE'};
 ids['ctl-unarchive'].click();await sleep(60);
 out.error=ids['sheet-error'].textContent;out.disabled=ids['sheet-confirm'].disabled;out.posts=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("This project is not archived, so there is nothing to unarchive. Nothing was changed.", seen["error"])
        self.assertEqual(0, seen["posts"])

    def test_the_header_reads_again_when_the_sidebar_says_a_project_changed(self) -> None:
        seen = header(self, r"""
(async()=>{
 const out={};as('owner','ACTIVE',{members:people(['Ada','owner'])});start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const projectReads=()=>world.reads.filter(u=>u==='/api/v1/work-projects/'+PROJECT).length;
 const before=projectReads();
 as('owner','ACTIVE',{members:people(['Ada','owner'],['Bob','viewer'])});
 (doc.listeners['forgecommand:projects-changed']||[]).forEach(f=>f({}));await sleep(200);
 out.reread=projectReads()>before;out.people=ids['project-members'].textContent;out.shared=visible('project-shared');
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertTrue(seen["reread"])
        self.assertEqual(("People in this project: Ada (owner), Bob (viewer).", True), (seen["people"], seen["shared"]))


# ---------------------------------------------------------------------------------------------------- B1 to B3: the sidebar
SIDEBAR = SHELL_DOM + SIDEBAR_SESSION + r"""
// FC-37.6a (D-111): the shell's real modal helper runs under this page, so the fake DOM answers the one selector it asks for the controls with, and knows a node's parent element, as a browser does
const CONTROLS='button,input,select,textarea,a[href],[tabindex]';
Object.defineProperty(Node_.prototype,'parentElement',{get(){return this.parent||null;}});
Node_.prototype.querySelectorAll=function(sel){return sel!==CONTROLS?[]:all(this,x=>x!==this&&(['button','input','select','textarea'].includes(x.tag)||(x.tag==='a'&&x.attrs.href!==undefined)||x.attrs.tabindex!==undefined));};
const focusLog=[];
Node_.prototype.focus=function(){focusLog.push(this.className+'|'+this.textContent.slice(0,24));doc.activeElement=this;};
const baseWin=win;let keyCounter=0;
win=function(pathname){const w=baseWin(pathname);w.crypto={getRandomValues:a=>{keyCounter+=1;for(let i=0;i<a.length;i++)a[i]=(i+keyCounter)&255;return a;}};return w;};      // (a new key every time, as a real browser makes)
let postReply=null;
function boot2(files,pathname,routes){
  const window=win(pathname);
  const fetchImpl=async(url,options)=>{
    fetches.push({url,method:options&&options.method||'GET'});
    if(options&&options.method==='POST'){const envelope=JSON.parse(options.body);posts.push(envelope);return postReply?postReply(envelope):response(200,{outcome:'SUCCEEDED',result:{}});}
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{});
    const value=routes[key];
    if(typeof value==='function')return value(url);
    return value&&value.status?value:response(200,value);};
  files.forEach(file=>new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(file,'utf8'))(doc,window,fetchImpl,fakeSetTimeout,fakeClearTimeout));
  return window;
}
let FACTS={};
const DIGEST='e'.repeat(64);
const listing=(items,deleted,detail)=>url=>{
  if(url.indexOf('state=deleted')>=0)return response(200,{has_more:false,work_projects:deleted||[]});
  if(url.indexOf('/api/v1/work-projects/pj-')===0)return detail?response(200,{schema_version:'1.0',work_project:typeof detail==='function'?detail():detail}):response(404,{});
  return response(200,{has_more:false,work_projects:items});
};
const precondition=url=>{const q=new URL(url,'http://x').searchParams;const target=q.get('target');return response(200,{precondition_digest:DIGEST,facts:Object.assign({exists:true},FACTS[target]||{})});};
function open2(routes,extra,path){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;focusLog.length=0;postReply=null;
  const opened=boot2(['SHELL','SIDEBAR'],path||'/work',Object.assign({'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':WHO(extra),'/api/v1/intents/precondition':precondition},routes));
  doc.body.append(doc.getElementById('nav-project-list'));      // (the list is part of the page, so a focus given back to a control in it is a real one)
  return opened;
}
const pid=n=>'pj-'+String(n).padStart(16,'0');
const rowFor=id=>rows().concat(...rows().filter(r=>r.tag==='details').map(r=>r.children.slice(1))).find(r=>r.dataset&&r.dataset.project===id);
const moreOf=r=>r&&r.children.find(x=>x.tag==='button'&&x.className.indexOf('proj-menu')===0);
const popupOf=r=>r&&r.children.find(x=>x.className==='proj-popup');
const itemsOf=r=>{const p=popupOf(r);return p?p.children.map(x=>x.textContent):null;};
const key=(node,name)=>{const e={key:name,prevented:false,shiftKey:false,preventDefault(){this.prevented=true;}};(node.listeners.keydown||[]).forEach(f=>f(e));return e;};
const choose=(r,label)=>{popupOf(r).children.find(x=>x.textContent===label).click();};
const sheets=()=>doc.body.children.filter(x=>x.className==='sheet proj-sheet');
const sheet=()=>{const all_=sheets();return all_[all_.length-1];};
const part=(node,pred)=>all(node,pred)[0];
const sheetTitle=()=>part(sheet(),x=>x.tag==='h3').textContent;
const sheetError=()=>part(sheet(),x=>x.className==='error').textContent;
const sheetButtons=()=>all(sheet(),x=>x.tag==='button').map(b=>b.textContent);
const confirmButton=()=>all(sheet(),x=>x.tag==='button'&&x.parent&&x.parent.className==='buttons')[0];
const posted=()=>posts.map(e=>({intent:e.intent_type,target:e.target,params:e.params,digest:e.precondition_digest||null,key:e.idempotency_key}));
const said=()=>doc.getElementById('bar-message').textContent;
"""


def sidebar(case: unittest.TestCase, body: str) -> dict:
    return run_node(case, SIDEBAR + "(async()=>{\nconst out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);\n})();\n")


class MenuTests(unittest.TestCase):
    def test_the_menu_offers_only_what_the_role_and_the_state_allow(self) -> None:
        seen = sidebar(self, r"""
const items=[PROJECT(1),PROJECT(2,{state:'ARCHIVED'}),PROJECT(3,{state:'ENDED'}),PROJECT(4,{role:'collaborator'}),PROJECT(5,{role:'viewer'}),PROJECT(6,{role:'administrator'}),PROJECT(7,{member_count:3}),PROJECT(8,{state:'COMPLETED'}),PROJECT(9,{state:'SOMETHING_NEW'})];
const deleted=[PROJECT(10,{state:'DELETED',recoverable:true,purge_on:'2027-01-25T09:30:00+00:00',deleted_at:'2026-10-27T09:30:00+00:00'}),PROJECT(11,{state:'DELETED',recoverable:false,purge_on:'2026-10-01T09:30:00+00:00'}),
  PROJECT(12,{state:'DELETED',role:'viewer',recoverable:true})];
open2({'/api/v1/work-projects':listing(items,deleted)});await sleep(120);
const describe=n=>{const r=rowFor(pid(n));const more=moreOf(r);if(!more)return {button:false};more.click();const list=itemsOf(r);more.click();return {button:true,items:list,label:more.getAttribute('aria-label'),haspopup:more.getAttribute('aria-haspopup'),expanded:more.getAttribute('aria-expanded'),text:more.textContent};};
out.owner=describe(1);out.archived=describe(2);out.ended=describe(3);out.collaborator=describe(4);out.viewer=describe(5);out.administrator=describe(6);out.completed=describe(8);out.unknown=describe(9);
out.recoverable=describe(10);out.pastDate=describe(11);out.deletedViewer=describe(12);
out.noButtonsFor=[4,5,9,11,12].every(n=>!moreOf(rowFor(pid(n))));
// a sign-in that may not send work gets no menu at all
open2({'/api/v1/work-projects':listing(items,deleted)},{actions:['task.cancel']});await sleep(120);
out.readOnly=[1,2,3,6,10].map(n=>!!moreOf(rowFor(pid(n))));
""")
        self.assertEqual(["Rename", "Share", "Archive", "Delete"], seen["owner"]["items"])
        self.assertEqual(["Rename", "Share", "Unarchive", "Delete"], seen["archived"]["items"])      # an archived project is unarchived, never archived again
        self.assertEqual(["Rename", "Share", "Archive", "Delete"], seen["ended"]["items"])
        self.assertEqual(["Rename", "Share", "Archive", "Delete"], seen["completed"]["items"])
        self.assertEqual(["Rename", "Share", "Archive", "Delete"], seen["administrator"]["items"])
        self.assertEqual(["Recover"], seen["recoverable"]["items"])      # under Recently deleted
        self.assertTrue(seen["noButtonsFor"], "a collaborator, a viewer, an unknown state, a past date and a deleted project of someone else's have no menu")
        self.assertEqual(("Actions for Project 1", "menu", "false"), (seen["owner"]["label"], seen["owner"]["haspopup"], seen["owner"]["expanded"]))
        self.assertEqual("⋯", seen["owner"]["text"])
        self.assertEqual([False] * 5, seen["readOnly"])

    def test_a_project_of_several_members_says_shared_and_archived_and_deleted_ones_have_their_own_sections(self) -> None:
        seen = sidebar(self, r"""
const items=[PROJECT(1),PROJECT(2,{state:'ARCHIVED',name:'Old docs'}),PROJECT(3,{member_count:3})];
const deleted=[PROJECT(10,{name:'Gone',state:'DELETED',recoverable:true,purge_on:'2027-01-25T09:30:00+00:00'}),PROJECT(11,{name:'Too late',state:'DELETED',recoverable:false,purge_on:'2026-10-01T09:30:00+00:00'})];
open2({'/api/v1/work-projects':listing(items,deleted)});await sleep(120);
const labelsOf=r=>all(r,x=>x.className==='proj-shared').map(x=>x.textContent);
out.shared=[1,3].map(n=>labelsOf(rowFor(pid(n))));
out.top=rows().map(r=>r.tag==='details'?'['+r.children[0].textContent+']':r.className);
const archived=rows().find(r=>r.tag==='details'&&r.children[0].textContent.indexOf('Archived')===0);
out.archivedGroup={summary:archived.children[0].textContent,open:archived.open,rows:archived.children.slice(1).map(r=>all(r,x=>x.className==='label').map(x=>x.textContent))};
const gone=rows().find(r=>r.tag==='details'&&r.children[0].textContent.indexOf('Recently deleted')===0);
out.deletedGroup={summary:gone.children[0].textContent,open:gone.open,rows:gone.children.slice(1).map(r=>r.textContent),links:all(gone,x=>x.tag==='a').length,buttons:gone.children.slice(1).map(r=>!!moreOf(r))};
out.asked=fetches.map(f=>f.url).filter(u=>u.indexOf('/api/v1/work-projects')===0);
""")
        self.assertEqual([[], ["Shared"]], seen["shared"])
        self.assertEqual(["proj-row", "proj-row", "[Archived (1)]", "[Recently deleted (2)]"], seen["top"])      # (the two live projects, then the two collapsed sections)
        self.assertEqual({"summary": "Archived (1)", "open": False, "rows": [["Old docs"]]}, seen["archivedGroup"])
        self.assertEqual(("Recently deleted (2)", False, 0), (seen["deletedGroup"]["summary"], seen["deletedGroup"]["open"], seen["deletedGroup"]["links"]))      # nothing to open: a deleted project has no page
        self.assertEqual([True, False], seen["deletedGroup"]["buttons"])
        self.assertIn("Recover until ", seen["deletedGroup"]["rows"][0])
        self.assertIn("Past its recovery date; waiting to be purged", seen["deletedGroup"]["rows"][1])
        self.assertEqual(["/api/v1/work-projects?limit=50", "/api/v1/work-projects?state=deleted&limit=20"], seen["asked"])

    def test_the_menu_is_keyboard_and_screen_reader_operable(self) -> None:
        seen = sidebar(self, r"""
open2({'/api/v1/work-projects':listing([PROJECT(1),PROJECT(2)])});await sleep(120);
const r=rowFor(pid(1)),more=moreOf(r);
more.click();
const popup=popupOf(r);
out.opened={role:popup.getAttribute('role'),label:popup.getAttribute('aria-label'),expanded:more.getAttribute('aria-expanded'),roles:popup.children.map(x=>x.getAttribute('role')),focus:focusLog[focusLog.length-1]};
const entries=popup.children;
key(entries[0],'ArrowDown');out.down=focusLog[focusLog.length-1];
key(entries[1],'End');out.end=focusLog[focusLog.length-1];
key(entries[3],'ArrowDown');out.wrapDown=focusLog[focusLog.length-1];
key(entries[0],'ArrowUp');out.wrapUp=focusLog[focusLog.length-1];
key(entries[3],'Home');out.home=focusLog[focusLog.length-1];
const escape=key(entries[0],'Escape');
out.escaped={prevented:escape.prevented,gone:!popupOf(r),expanded:more.getAttribute('aria-expanded'),focus:focusLog[focusLog.length-1]};
more.click();key(popupOf(r).children[1],'Tab');out.tab={gone:!popupOf(r),expanded:more.getAttribute('aria-expanded')};
const arrow=key(more,'ArrowDown');out.arrow={prevented:arrow.prevented,open:!!popupOf(r),focus:focusLog[focusLog.length-1]};
(doc.listeners.click||[]).forEach(f=>f({target:doc.getElementById('main')}));out.outside={gone:!popupOf(r),expanded:more.getAttribute('aria-expanded')};
const menuEvent={prevented:false,preventDefault(){this.prevented=true;}};(rowFor(pid(2)).listeners.contextmenu||[]).forEach(f=>f(menuEvent));
out.context={prevented:menuEvent.prevented,items:itemsOf(rowFor(pid(2)))};
more.click();out.onlyOne={first:!!popupOf(r),second:!!popupOf(rowFor(pid(2)))};
out.clickInside=(()=>{(doc.listeners.click||[]).forEach(f=>f({target:popupOf(r).children[0]}));return !!popupOf(r);})();
const second=moreOf(rowFor(pid(2)));second.click();out.switched={first:!!popupOf(r),second:!!popupOf(rowFor(pid(2)))};second.click();out.toggled=!popupOf(rowFor(pid(2)));
""")
        self.assertEqual({"role": "menu", "label": "Actions for Project 1", "expanded": "true", "roles": ["menuitem"] * 4, "focus": "|Rename"}, seen["opened"])      # focus goes to the first choice
        self.assertEqual(("|Share", "danger|Delete", "|Rename", "danger|Delete", "|Rename"), (seen["down"], seen["end"], seen["wrapDown"], seen["wrapUp"], seen["home"]))
        self.assertEqual({"prevented": True, "gone": True, "expanded": "false", "focus": "proj-menu secondary|⋯"}, seen["escaped"])      # Escape returns the focus to the button
        self.assertEqual({"gone": True, "expanded": "false"}, seen["tab"])
        self.assertEqual({"prevented": True, "open": True, "focus": "|Rename"}, seen["arrow"])
        self.assertEqual({"gone": True, "expanded": "false"}, seen["outside"])
        self.assertEqual({"prevented": True, "items": ["Rename", "Share", "Archive", "Delete"]}, seen["context"])      # right-click: the same menu
        self.assertEqual({"first": True, "second": False}, seen["onlyOne"])      # one menu at a time: opening this one closed the other
        self.assertTrue(seen["clickInside"])
        self.assertEqual({"first": False, "second": True}, seen["switched"])
        self.assertTrue(seen["toggled"])


class RenameTests(unittest.TestCase):
    def test_rename_in_place_sends_the_intent_with_its_digest_and_key_and_refreshes_the_list(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Rename');
const box=r.children.find(x=>x.className==='proj-rename');const input=all(box,x=>x.tag==='input')[0];
out.editing={linkHidden:r.children[0].hidden,buttonHidden:moreOf(r).hidden,value:input.value,max:input.maxLength,label:all(box,x=>x.tag==='label')[0].textContent,focus:focusLog[focusLog.length-1]};
input.value='   ';key(input,'Enter');await sleep(40);out.empty={error:all(box,x=>x.className==='error')[0].textContent,posts:posts.length};
input.value='x'.repeat(121);key(input,'Enter');await sleep(40);out.long={error:all(box,x=>x.className==='error')[0].hidden,posts:posts.length};
input.value='Docs   cleanup\tv2';const reads=fetches.length;key(input,'Enter');await sleep(150);
out.sent=posted();out.said=said();out.editorGone=!r.children.find(x=>x.className==='proj-rename');out.rereads=fetches.slice(reads).map(f=>f.url).filter(u=>u.indexOf('/api/v1/work-projects')===0);
""")
        self.assertEqual({"linkHidden": True, "buttonHidden": True, "value": "Project 1", "max": 120, "label": "New name for Project 1"}, {key: seen["editing"][key] for key in ("linkHidden", "buttonHidden", "value", "max", "label")})
        self.assertEqual("A project name is 1 to 120 characters on one line.", seen["empty"]["error"])
        self.assertEqual(0, seen["empty"]["posts"])
        self.assertEqual(0, seen["long"]["posts"])
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.rename", "pj-0000000000000001", {"name": "Docs cleanup v2"}, "e" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))      # spaces collapsed
        self.assertTrue(sent["key"].startswith("ui-"))
        self.assertEqual('Renamed to "Docs cleanup v2".', seen["said"])
        self.assertTrue(seen["editorGone"])
        self.assertIn("/api/v1/work-projects?limit=50", seen["rereads"])

    def test_escape_cancels_an_unchanged_name_sends_nothing_and_a_stale_project_is_refused(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
let r=rowFor(pid(1));moreOf(r).click();choose(r,'Rename');
let input=all(r,x=>x.tag==='input')[0];key(input,'Escape');
out.escaped={editorGone:!r.children.find(x=>x.className==='proj-rename'),linkShown:!r.children[0].hidden,focus:focusLog[focusLog.length-1],posts:posts.length};
moreOf(r).click();choose(r,'Rename');input=all(r,x=>x.tag==='input')[0];key(input,'Enter');await sleep(40);out.same={posts:posts.length,editorGone:!r.children.find(x=>x.className==='proj-rename')};
FACTS[pid(1)]={state:'ENDED',name:'Project 1'};
moreOf(r).click();choose(r,'Rename');input=all(r,x=>x.tag==='input')[0];input.value='Other';key(input,'Enter');await sleep(150);
out.stale={posts:posts.length,said:said()};
""")
        self.assertEqual({"editorGone": True, "linkShown": True, "focus": "proj-menu secondary|⋯", "posts": 0}, seen["escaped"])
        self.assertEqual({"posts": 0, "editorGone": True}, seen["same"])
        self.assertEqual(0, seen["stale"]["posts"])
        self.assertIn("This project changed since the list was drawn, so nothing was changed.", seen["stale"]["said"])

    def test_a_refusal_of_the_controller_is_shown_in_place_and_the_editor_stays(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
postReply=()=>response(422,{error:{message:'That project is not known to you.',type:'WorkProjectNotFound'}});
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Rename');const input=all(r,x=>x.tag==='input')[0];input.value='New';key(input,'Enter');await sleep(150);
const error=all(r,x=>x.className==='error')[0];
out.shown={text:error.textContent,hidden:error.hidden,editor:!!r.children.find(x=>x.className==='proj-rename')};
""")
        self.assertEqual({"text": "That project is not known to you.", "hidden": False, "editor": True}, seen["shown"])


class ConfirmTests(unittest.TestCase):
    def test_archive_reads_the_state_then_confirms_and_sends_with_its_digest_and_key(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');
out.opening={title:sheetTitle(),hidden:sheet().hidden,role:sheet().getAttribute('role'),labelled:sheet().getAttribute('aria-labelledby'),focusTitle:focusLog.filter(x=>x.indexOf('|Archive this project')>=0).length>0};
await sleep(60);
const confirm=confirmButton();
out.ready={confirm:confirm.textContent,disabled:confirm.disabled,cls:confirm.className,facts:all(sheet(),x=>x.className==='item').map(x=>x.textContent),field:all(sheet(),x=>x.className==='stack')[0].hidden,
  reads:fetches.filter(f=>f.url.indexOf('/api/v1/intents/precondition')===0).map(f=>f.url),posts:posts.length};
confirm.click();await sleep(150);
out.sent=posted();out.closed=sheet().hidden;out.said=said();out.focusBack=focusLog[focusLog.length-1];
""")
        self.assertEqual(("Archive this project", False, "alertdialog", "proj-sheet-title", True), (seen["opening"]["title"], seen["opening"]["hidden"], seen["opening"]["role"], seen["opening"]["labelled"], seen["opening"]["focusTitle"]))
        self.assertEqual(("Archive the project", False, ""), (seen["ready"]["confirm"], seen["ready"]["disabled"], seen["ready"]["cls"]))
        self.assertEqual(["ProjectProject 1"], seen["ready"]["facts"])
        self.assertTrue(seen["ready"]["field"], "archive asks for no typing")
        self.assertEqual(["/api/v1/intents/precondition?type=work_project.archive&target=pj-0000000000000001"], seen["ready"]["reads"])
        self.assertEqual(0, seen["ready"]["posts"], "nothing is sent until Confirm")
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.archive", "pj-0000000000000001", {}, "e" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertTrue(sent["key"].startswith("ui-"))
        self.assertTrue(seen["closed"])
        self.assertTrue(seen["said"].startswith("Archived. The project is read-only"))

    def test_unarchive_and_recover_are_plain_confirmations(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(2)]={state:'ARCHIVED',name:'Project 2'};FACTS[pid(10)]={state:'DELETED',name:'Gone'};
open2({'/api/v1/work-projects':listing([PROJECT(2,{state:'ARCHIVED'})],[PROJECT(10,{name:'Gone',state:'DELETED',recoverable:true,purge_on:'2027-01-25T09:30:00+00:00'})])});await sleep(120);
let r=rowFor(pid(2));moreOf(r).click();choose(r,'Unarchive');await sleep(60);
out.unarchive={title:sheetTitle(),confirm:confirmButton().textContent};confirmButton().click();await sleep(120);out.first=posted();out.firstSaid=said();
r=rowFor(pid(10));moreOf(r).click();choose(r,'Recover');await sleep(60);
out.recover={title:sheetTitle(),confirm:confirmButton().textContent,intro:part(sheet(),x=>x.id==='proj-sheet-intro').textContent};confirmButton().click();await sleep(120);out.second=posted().slice(1);out.secondSaid=said();
""")
        self.assertEqual({"title": "Unarchive this project", "confirm": "Unarchive the project"}, seen["unarchive"])
        self.assertEqual([("work_project.unarchive", "pj-0000000000000002", {}, "e" * 64)], [(i["intent"], i["target"], i["params"], i["digest"]) for i in seen["first"]])
        self.assertTrue(seen["firstSaid"].startswith("Unarchived."))
        self.assertEqual(("Recover this project", "Recover the project"), (seen["recover"]["title"], seen["recover"]["confirm"]))
        self.assertIn("You can recover it until ", seen["recover"]["intro"])
        self.assertEqual([("work_project.recover", "pj-0000000000000010", {}, "e" * 64)], [(i["intent"], i["target"], i["params"], i["digest"]) for i in seen["second"]])
        self.assertTrue(seen["secondSaid"].startswith("Recovered."))

    def test_delete_needs_the_name_typed_and_says_what_follows(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Delete');await sleep(60);
const field=all(sheet(),x=>x.className==='stack')[0];const input=all(field,x=>x.tag==='input')[0];
out.sheet={title:sheetTitle(),intro:part(sheet(),x=>x.id==='proj-sheet-intro').textContent,confirm:confirmButton().textContent,cls:confirmButton().className,fieldShown:!field.hidden,label:all(field,x=>x.tag==='label')[0].textContent,max:input.maxLength};
confirmButton().click();await sleep(60);out.empty={error:sheetError(),posts:posts.length,open:!sheet().hidden};
input.value='Project 1';confirmButton().click();await sleep(150);
out.sent=posted();out.closed=sheet().hidden;out.said=said();
""")
        self.assertEqual(("Delete this project", "Delete the project", "danger", True), (seen["sheet"]["title"], seen["sheet"]["confirm"], seen["sheet"]["cls"], seen["sheet"]["fieldShown"]))
        self.assertIn("kept for 90 days, so you can recover it", seen["sheet"]["intro"])
        self.assertIn("A project with work in progress cannot be deleted: end it first.", seen["sheet"]["intro"])
        self.assertEqual("Type the project's name to confirm: Project 1", seen["sheet"]["label"])
        self.assertEqual(120, seen["sheet"]["max"])
        self.assertEqual({"error": "Type the project's name exactly as it is shown. Nothing was deleted.", "posts": 0, "open": True}, seen["empty"])
        (sent,) = seen["sent"]
        self.assertEqual(("work_project.delete", "pj-0000000000000001", {"confirm_name": "Project 1"}, "e" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertTrue(seen["closed"])
        self.assertTrue(seen["said"].startswith("Deleted. It waits under Recently deleted"))

    def test_a_refusal_stays_in_the_window_with_a_new_key_and_a_stale_page_is_told_to_look_again(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const words='This project still has work in progress (1 unfinished step), so it cannot be archived. End the project to stop them, then archive it. Nothing was changed.';
postReply=()=>response(422,{error:{message:words,type:'WorkProjectError'}});
let r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(60);confirmButton().click();await sleep(120);
out.refused={error:sheetError(),open:!sheet().hidden,enabled:!confirmButton().disabled};
confirmButton().click();await sleep(120);
out.keys=posted().map(p=>p.key);
postReply=()=>response(412,{message:'stale'});
confirmButton().click();await sleep(120);
out.stale={closed:sheet().hidden,said:said()};
postReply=()=>{throw new Error('network');};
r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(60);confirmButton().click();await sleep(120);
out.noAnswer={error:sheetError(),open:!sheet().hidden,enabled:!confirmButton().disabled};
postReply=()=>response(401,{});confirmButton().click();await sleep(120);out.signedOut=sheetError();
""")
        self.assertIn("End the project to stop them, then archive it.", seen["refused"]["error"])
        self.assertEqual((True, True), (seen["refused"]["open"], seen["refused"]["enabled"]))
        self.assertEqual(2, len(seen["keys"]))
        self.assertNotEqual(seen["keys"][0], seen["keys"][1], "after a refusal the next try is a new request")
        self.assertTrue(seen["stale"]["closed"])
        self.assertTrue(seen["stale"]["said"].startswith("This changed while you were looking, so nothing was changed. The list was refreshed"))
        self.assertIn("it is not known whether this was done", seen["noAnswer"]["error"])
        self.assertEqual((True, True), (seen["noAnswer"]["open"], seen["noAnswer"]["enabled"]))
        self.assertIn("Your sign-in ended or is not accepted.", seen["signedOut"])

    def test_a_project_that_moved_since_the_list_was_drawn_is_not_confirmed(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ENDED',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Archive');await sleep(80);
out.error=sheetError();out.confirmDisabled=confirmButton().disabled;out.posts=posts.length;
""")
        self.assertIn("This project changed since the list was drawn, so nothing was changed.", seen["error"])
        self.assertEqual((True, 0), (seen["confirmDisabled"], seen["posts"]))

    def test_escape_closes_the_window_and_returns_the_focus_to_the_button_that_opened_it(self) -> None:
        seen = sidebar(self, r"""
FACTS[pid(1)]={state:'ACTIVE',name:'Project 1'};
open2({'/api/v1/work-projects':listing([PROJECT(1)])});await sleep(120);
const r=rowFor(pid(1)),more=moreOf(r);more.click();choose(r,'Archive');await sleep(60);
const escape=key(sheet(),'Escape');
out.closed={hidden:sheet().hidden,prevented:escape.prevented,focus:focusLog[focusLog.length-1],posts:posts.length};
more.click();choose(r,'Delete');await sleep(60);
const buttons=all(sheet(),x=>x.tag==='button'),first=all(sheet(),x=>x.tag==='input')[0],last=buttons[buttons.length-1];
doc.activeElement=last;const tab=key(sheet(),'Tab');out.trapForward={prevented:tab.prevented,focus:focusLog[focusLog.length-1],wentToFirst:doc.activeElement===(first||buttons[0])};
""")
        self.assertEqual({"hidden": True, "prevented": True, "posts": 0}, {key: seen["closed"][key] for key in ("hidden", "prevented", "posts")})
        self.assertEqual("proj-menu secondary|⋯", seen["closed"]["focus"])
        self.assertTrue(seen["trapForward"]["prevented"], "Tab on the last control goes back to the first")
        self.assertTrue(seen["trapForward"]["wentToFirst"], "...and the focus really is on the first control (it was only checked that Tab was used)")      # FC-37.6a: the trap is the shell helper's now, so this is checked for real


class ShareTests(unittest.TestCase):
    DETAIL = r"""
const members=()=>[{member_id:'ac-ada',role:'owner',name:'Ada'},{member_id:'ac-bob',role:'collaborator',name:'Bob'},{member_id:'ac-cy',role:'viewer',name:'Cy'}];
const detail=(role)=>()=>({work_project_id:pid(1),name:'Project 1',state:'ACTIVE',role:role||'owner',members:members()});
const memberRows=()=>all(sheet(),x=>x.tag==='li').map(li=>({name:li.children[0].textContent,controls:li.children.slice(1).map(x=>x.tag+':'+(x.getAttribute('aria-label')||x.textContent))}));
"""

    def test_the_owner_sees_every_member_with_a_role_choice_and_can_add_change_and_remove(self) -> None:
        seen = sidebar(self, self.DETAIL + r"""
open2({'/api/v1/work-projects':listing([PROJECT(1,{member_count:3})],[],detail('owner'))});await sleep(120);
const opener=moreOf(rowFor(pid(1)));moreOf(rowFor(pid(1))).click();choose(rowFor(pid(1)),'Share');await sleep(120);
out.opened={title:sheetTitle(),members:memberRows(),addLabel:all(sheet(),x=>x.tag==='label').map(x=>x.textContent),confirmHidden:confirmButton().hidden,close:all(sheet(),x=>x.tag==='button').map(b=>b.textContent).slice(-1)[0],
  reads:fetches.map(f=>f.url).filter(u=>u.indexOf('/api/v1/work-projects/pj-')===0),posts:posts.length,intro:part(sheet(),x=>x.id==='proj-sheet-intro').textContent};
const find=label=>all(sheet(),x=>x.tag==='button'&&x.getAttribute('aria-label')===label)[0];
// change Bob to viewer
const selects=all(sheet(),x=>x.tag==='select');out.selectValues=selects.map(s=>s.value);out.options=selects[0].children.map(o=>[o.value,o.textContent]);
selects[0].value='viewer';find('Save the role of Bob').click();await sleep(150);
out.changed=posted();out.status=part(sheet(),x=>x.getAttribute('role')==='status'&&!x.hidden).textContent;
// remove Cy
find('Remove Cy from this project').click();await sleep(150);out.removed=posted().slice(1);
// add by the exact text typed
const input=all(sheet(),x=>x.tag==='input')[0];input.value='Dana';const role=all(sheet(),x=>x.tag==='select').slice(-1)[0];role.value='collaborator';
all(sheet(),x=>x.tag==='button'&&x.textContent==='Add person')[0].click();await sleep(150);out.added=posted().slice(2);out.addedSaid=said();
out.allReads=fetches.map(f=>f.url).filter(u=>u.indexOf('/api/v1/')===0&&u.indexOf('precondition')<0&&u.indexOf('/intents')<0&&u.indexOf('health')<0&&u.indexOf('session')<0);
""")
        self.assertEqual("Share this project", seen["opened"]["title"])
        self.assertEqual([{"name": "Ada", "controls": ["span:Owner"]},
                          {"name": "Bob", "controls": ["select:Role of Bob", "button:Save the role of Bob", "button:Remove Bob from this project"]},
                          {"name": "Cy", "controls": ["select:Role of Cy", "button:Save the role of Cy", "button:Remove Cy from this project"]}], seen["opened"]["members"])
        self.assertIn("account name or account id", " ".join(seen["opened"]["addLabel"]))
        self.assertIn("nothing lists the accounts for you", seen["opened"]["intro"])
        self.assertEqual((True, "Close", 0), (seen["opened"]["confirmHidden"], seen["opened"]["close"], seen["opened"]["posts"]))
        self.assertEqual(["collaborator", "viewer", "viewer"], seen["selectValues"][:3])
        self.assertEqual([["viewer", "Viewer (can read)"], ["collaborator", "Collaborator (can read and ask for work)"]], seen["options"])
        (changed,) = seen["changed"]
        self.assertEqual(("work_project.member_set", "pj-0000000000000001", {"member_id": "ac-bob", "role": "viewer"}, "e" * 64), (changed["intent"], changed["target"], changed["params"], changed["digest"]))
        self.assertTrue(changed["key"].startswith("ui-"))
        self.assertEqual("The role of Bob is now viewer.", seen["status"])
        (removed,) = seen["removed"]
        self.assertEqual(("work_project.member_remove", {"member_id": "ac-cy"}, "e" * 64), (removed["intent"], removed["params"], removed["digest"]))
        (added,) = seen["added"]
        self.assertEqual(("work_project.member_set", {"member_id": "Dana", "role": "collaborator"}, "e" * 64), (added["intent"], added["params"], added["digest"]))      # the text as typed
        self.assertEqual("Added. They can open this project now.", seen["addedSaid"])
        # no account list or search is ever read: the only reads are the project list, the deleted list and this one project
        # (FC-31.8d: plus the sidebar Review badge's waiting-for-review list, which carries no accounts)
        self.assertEqual({"/api/v1/work-projects?limit=50", "/api/v1/work-projects?state=deleted&limit=20", "/api/v1/work-projects/pj-0000000000000001", "/api/v1/requests?waiting=review"}, set(seen["allReads"]))

    def test_an_unknown_person_gets_the_controllers_answer_and_nothing_else_changes(self) -> None:
        seen = sidebar(self, self.DETAIL + r"""
open2({'/api/v1/work-projects':listing([PROJECT(1)],[],detail('owner'))});await sleep(120);
const r=rowFor(pid(1));moreOf(r).click();choose(r,'Share');await sleep(120);
postReply=()=>response(422,{error:{message:'That person is not known to the controller. Type the name or id of an account exactly as it is spelled (an administrator can list the accounts with: forgecommand account list). Nothing was changed.',type:'WorkProjectError'}});
const input=all(sheet(),x=>x.tag==='input')[0];
all(sheet(),x=>x.tag==='button'&&x.textContent==='Add person')[0].click();await sleep(60);out.empty={error:sheetError(),posts:posts.length};
input.value='Nobody';all(sheet(),x=>x.tag==='button'&&x.textContent==='Add person')[0].click();await sleep(120);
out.refused={error:sheetError(),members:all(sheet(),x=>x.tag==='li').length,open:!sheet().hidden,typed:input.value};
""")
        self.assertEqual({"error": "Type the name or id of the account to add.", "posts": 0}, seen["empty"])
        self.assertIn("That person is not known to the controller.", seen["refused"]["error"])
        self.assertEqual((3, True, "Nobody"), (seen["refused"]["members"], seen["refused"]["open"], seen["refused"]["typed"]))

    def test_a_member_who_is_not_the_owner_sees_the_people_and_no_controls(self) -> None:
        seen = sidebar(self, self.DETAIL + r"""
open2({'/api/v1/work-projects':listing([PROJECT(1,{role:'collaborator'})],[],detail('collaborator'))});await sleep(120);
const share=moreOf(rowFor(pid(1)));out.menuButton=!!share;
""")
        self.assertFalse(seen["menuButton"], "a collaborator has no menu; the header shows the people and no Share button")

    def test_the_header_share_button_reaches_the_same_window_and_a_viewer_sees_no_controls(self) -> None:
        seen = sidebar(self, self.DETAIL + r"""
const win_=open2({'/api/v1/work-projects':listing([PROJECT(1,{role:'viewer'})],[],detail('viewer'))});await sleep(120);
const trigger=doc.getElementById('ctl-share');doc.body.append(trigger);
win_.ForgeSidebar.share(pid(1),trigger);await sleep(150);
out.title=sheetTitle();out.members=memberRows();out.note=all(sheet(),x=>x.className==='quiet').map(x=>x.textContent).filter(t=>t.indexOf('Only the owner')===0);
out.controls=all(sheet(),x=>x.tag==='select'||x.className==='stack'&&!x.hidden||(x.tag==='button'&&!x.hidden&&x.textContent!=='Close')).length;      // (the hidden Confirm and the hidden typing box do not count)
all(sheet(),x=>x.tag==='button'&&x.textContent==='Close')[0].click();await sleep(50);
out.closed=sheet().hidden;out.focus=focusLog[focusLog.length-1];
""")
        self.assertEqual("Share this project", seen["title"])
        self.assertEqual([{"name": "Ada", "controls": ["span:Owner"]}, {"name": "Bob", "controls": ["span:Collaborator"]}, {"name": "Cy", "controls": ["span:Viewer"]}], seen["members"])
        self.assertEqual(["Only the owner of this project can change who is in it."], seen["note"])
        self.assertEqual(0, seen["controls"])
        self.assertTrue(seen["closed"])
        self.assertEqual("|", seen["focus"], "the focus went back to the control that opened the window")

    def test_a_project_that_is_gone_says_so(self) -> None:
        seen = sidebar(self, self.DETAIL + r"""
const win_=open2({'/api/v1/work-projects':listing([PROJECT(1)],[],null)});await sleep(120);
win_.ForgeSidebar.share(pid(1),null);await sleep(150);
out.error=sheetError();out.members=all(sheet(),x=>x.tag==='li').length;
""")
        self.assertIn("This project was not found.", seen["error"])
        self.assertEqual(0, seen["members"])


# ---------------------------------------------------------------------------------------------------- B3: the stylesheet and the scripts
class StaticTests(unittest.TestCase):
    def test_the_stylesheet_gives_the_menu_and_the_window_room_at_360_px_and_uses_tokens_only(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        section = css[css.index("FC-32.1a (D-092)"):]
        self.assertNotRegex(section, r"#[0-9a-fA-F]{3,8}(?![\w-])")
        self.assertIn("@media (max-width:39.99rem){.proj-popup{inset-inline-end:0;inline-size:100%}", section)
        self.assertIn("button.proj-menu{", section)
        self.assertIn("min-inline-size:44px", section)      # a touch target
        self.assertIn('body .sheet[aria-modal="true"]{position:fixed;', section)      # FC-37.6a (D-111): the window is placed by the one modal-sheet rule (still fixed, now centred over a backdrop), not by a rule of its own
        self.assertIn("@media (prefers-contrast:more),(forced-colors:active){.proj-popup", section)

    def test_the_page_carries_the_new_controls_and_the_notes(self) -> None:
        html = page_text("dashboard.html")
        for needed in ('id="ctl-unarchive"', 'id="ctl-share"', 'id="project-shared"', 'id="project-members"', 'id="project-archived-note"'):
            self.assertIn(needed, html)
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("'work_project.unarchive':", js)
        self.assertEqual([], re.findall(r"innerHTML|outerHTML|insertAdjacentHTML", js + (TEMPLATES / "sidebar.js").read_text()))


if __name__ == "__main__":
    unittest.main()
