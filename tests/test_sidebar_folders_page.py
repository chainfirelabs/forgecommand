"""FC-32.1b (D-093), slice B: a person's own folders in the sidebar, and the line in a project's header that says what it was started on.

The real ``sidebar.js`` runs under node against the small DOM of ``tests/test_status_pages.py`` (as in ``test_work_project_lifecycle_page``), with a fake controller that keeps the folders and their version; the
real ``dashboard.js`` runs against the fake page of ``tests/work_page_world.py``.  Nothing here reaches a network.

* **B1** Each folder is a collapsible section between the live projects and Archived; a filed project is shown there and not in the list; an archived project stays under Archived; the choices are in the menu
  of every role (folders are personal) and a folder has a menu of its own; moving, removing, making, renaming and deleting go through ``ui.layout.save`` with the version last read, a stale version reloads the
  folders and says so, and everything works from the keyboard (there is no drag and drop).
* **B2** The project header says what the project was started on, as text, and never names a group the controller kept back.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_work_project_controls_page import EXTRA, ROLES
from tests.test_work_project_lifecycle_page import SIDEBAR
from tests.test_shell_theme import run_node
from tests.work_page_world import TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


FOLDERS = SIDEBAR + r"""
const SAVE=['ui.layout.save'];
let FOLDERS=[],VERSION=0,RACE=null,REFUSE=null;
const copy=value=>JSON.parse(JSON.stringify(value));
const folderRoute=()=>response(200,{schema_version:'1.0',page:'sidebar-folders',project:null,folders:copy(FOLDERS),version:VERSION,updated_at:VERSION?'2026-10-27T09:30:00+00:00':null});
const serve=()=>{postReply=envelope=>{
  if(envelope.intent_type!=='ui.layout.save')return response(200,{outcome:'SUCCEEDED',result:{}});
  if(REFUSE)return response(REFUSE.status,REFUSE.body);
  if(RACE){const other=RACE;RACE=null;FOLDERS=other;VERSION+=1;}      // (another window saved first)
  if(envelope.params.expected_version!==VERSION)return response(409,{error:'conflict',message:'Your folders changed in another window; they were reloaded. (The saved layout is at version '+VERSION+'.)'});
  FOLDERS=copy(envelope.params.folders);VERSION+=1;
  return response(200,{outcome:'SUCCEEDED',result:{page:'sidebar-folders',project:null,version:VERSION,folders:FOLDERS.length}});
};};
const fo=(id,name,projects,open)=>({id:'f-'+id,name:name,open:open!==false,projects:projects||[]});
const ALLOWED=['work.submit','ui.layout.save','ui.layout.reset'];
function show(items,opts){
  opts=opts||{};
  open2({'/api/v1/work-projects':listing(items,opts.deleted||[]),'/api/v1/ui-layouts':opts.layout||folderRoute},{actions:opts.actions||ALLOWED});serve();
}
const everyRow=()=>all(doc.getElementById('nav-project-list'),x=>x.className.indexOf('proj-row')===0&&x.dataset&&x.dataset.project);
const find=id=>everyRow().find(r=>r.dataset.project===id);
const names=node=>all(node,x=>x.className==='label').map(x=>x.textContent);
const layoutOf=()=>rows().map(r=>r.tag==='details'?'['+r.children[0].textContent+']':r.className==='proj-folder'?'folder:'+r.children[0].children[0].textContent:r.className+(r.tag==='button'?':'+r.textContent:''));
const folderBox=id=>rows().find(r=>r.className==='proj-folder'&&r.dataset.folder===id);
const folderButton=id=>folderBox(id).children.find(x=>x.tag==='button');
const folderPopup=id=>folderBox(id).children.find(x=>x.className==='proj-popup');
const pickItems=id=>{const p=folderPopup(id);return p?p.children.map(x=>x.textContent):null;};
const sheetInput=()=>part(sheet(),x=>x.tag==='input');
const sheetIntro=()=>part(sheet(),x=>x.tag==='p'&&x.className==='quiet').textContent;
const sheetChoices=()=>all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder).map(b=>b.textContent);
const saves=()=>posts.filter(e=>e.intent_type==='ui.layout.save');
const saved=n=>{const e=saves()[n===undefined?saves().length-1:n];return e?{target:e.target,folders:e.params.folders,expected:e.params.expected_version,digest:e.precondition_digest||null,key:e.idempotency_key,keys:Object.keys(e.params).sort()}:null;};
"""


def page(case: unittest.TestCase, body: str) -> dict:
    return run_node(case, FOLDERS + "(async()=>{\nconst out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);\n})();\n")


class RenderingTests(unittest.TestCase):
    def test_folders_sit_between_the_live_projects_and_archived_and_a_filed_project_is_not_repeated(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(2),pid(3),pid(9)]),fo('00000002','Empty',[],false),fo('00000003','Old',[pid(4)])];VERSION=3;
show([PROJECT(1),PROJECT(2),PROJECT(3),PROJECT(4,{state:'ARCHIVED',name:'Old docs'}),PROJECT(5)],{deleted:[PROJECT(10,{state:'DELETED',recoverable:true,purge_on:'2027-01-25T09:30:00+00:00'})]});await sleep(150);
out.layout=layoutOf();
out.live=rows().filter(r=>r.className==='proj-row').map(r=>names(r));
out.docs={label:folderBox('f-00000001').children[0].children[0].textContent,open:folderBox('f-00000001').children[0].open,rows:names(folderBox('f-00000001'))};
out.empty={label:folderBox('f-00000002').children[0].children[0].textContent,open:folderBox('f-00000002').children[0].open,note:all(folderBox('f-00000002'),x=>x.className==='proj-note').map(x=>x.textContent)};
out.old={label:folderBox('f-00000003').children[0].children[0].textContent,rows:names(folderBox('f-00000003'))};
const archived=rows().find(r=>r.tag==='details'&&r.children[0].textContent.indexOf('Archived')===0);out.archived=names(archived);
out.asked=fetches.map(f=>f.url).filter(u=>u.indexOf('/api/v1/ui-layouts')===0);
""")
        self.assertEqual(["proj-row", "proj-row", "proj-new-folder secondary:New folder", "folder:Docs (2)", "folder:Empty (0)", "folder:Old (0)", "[Archived (1)]", "[Recently deleted (1)]"], seen["layout"])
        self.assertEqual([["Project 1"], ["Project 5"]], seen["live"], "the filed projects are in their folders, not in the list")
        self.assertEqual({"label": "Docs (2)", "open": True, "rows": ["Project 2", "Project 3"]}, seen["docs"], "a project the list does not hold (the third id) is not invented")
        self.assertEqual({"label": "Empty (0)", "open": False, "note": ["No projects in this folder."]}, seen["empty"])
        self.assertEqual({"label": "Old (0)", "rows": []}, seen["old"], "an archived project filed in a folder stays under Archived")
        self.assertEqual(["Old docs"], seen["archived"])
        self.assertEqual(["/api/v1/ui-layouts?page=sidebar-folders"], seen["asked"])

    def test_without_the_permission_to_save_a_layout_or_when_the_folders_cannot_be_read_there_are_no_folders_at_all(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(2)])];VERSION=1;
show([PROJECT(1),PROJECT(2)],{actions:['work.submit']});await sleep(120);
out.noPermission={layout:layoutOf(),asked:fetches.filter(f=>f.url.indexOf('ui-layouts')>=0).length,menu:itemsOf((moreOf(find(pid(1))).click(),find(pid(1))))};
show([PROJECT(1),PROJECT(2)],{layout:response(404,{})});await sleep(120);
out.unreadable=layoutOf();
show([PROJECT(1),PROJECT(2)],{layout:response(200,{folders:'nope',version:1})});await sleep(120);
out.unusable=layoutOf();
show([PROJECT(1),PROJECT(2)],{layout:()=>{throw new Error('net');}});await sleep(120);
out.noAnswer=layoutOf();
""")
        self.assertEqual({"layout": ["proj-row", "proj-row"], "asked": 0, "menu": ["Rename", "Share", "Archive", "Delete"]}, seen["noPermission"])
        for key in ("unreadable", "unusable", "noAnswer"):
            self.assertEqual(["proj-row", "proj-row"], seen[key], key)

    def test_names_are_text_and_a_folder_in_a_read_only_view_changes_nothing(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','<b>Docs</b> & "notes"',[pid(1)])];VERSION=1;
show([PROJECT(1)]);await sleep(150);
out.label=folderBox('f-00000001').children[0].children[0].textContent;out.markup=all(doc.getElementById('nav-project-list'),x=>x.tag==='b'||x.tag==='script').length;
out.posts=posts.length;
""")
        self.assertEqual('<b>Docs</b> & "notes" (1)', seen["label"])
        self.assertEqual((0, 0), (seen["markup"], seen["posts"]))


class MenuTests(unittest.TestCase):
    def test_every_role_has_the_folder_choices_and_only_the_owner_has_the_rest(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(2),pid(3),pid(5),pid(6)])];VERSION=1;
const items=[PROJECT(1),PROJECT(2),PROJECT(3,{role:'collaborator'}),PROJECT(4,{role:'viewer'}),PROJECT(5,{role:'viewer'}),PROJECT(6,{state:'ARCHIVED'}),PROJECT(7,{state:'ARCHIVED',role:'viewer'}),PROJECT(8,{role:'administrator'})];
show(items,{deleted:[PROJECT(10,{state:'DELETED',recoverable:true,purge_on:'2027-01-25T09:30:00+00:00'})]});await sleep(150);
const describe=n=>{const r=find(pid(n));const more=moreOf(r);if(!more)return null;more.click();const list=itemsOf(r);more.click();return list;};
out.owner=describe(1);out.ownerFiled=describe(2);out.collaboratorFiled=describe(3);out.viewer=describe(4);out.viewerFiled=describe(5);out.archivedFiled=describe(6);out.archivedUnfiled=describe(7);out.administrator=describe(8);
out.recoverable=itemsOf((moreOf(find(pid(10))).click(),find(pid(10))));
// a sign-in that may send work but not save a layout gets the project choices only
show(items);postReply=null;
""")
        self.assertEqual(["Rename", "Share", "Move to folder…", "Archive", "Delete"], seen["owner"])
        self.assertEqual(["Rename", "Share", "Move to folder…", "Remove from folder", "Archive", "Delete"], seen["ownerFiled"])
        self.assertEqual(["Move to folder…", "Remove from folder"], seen["collaboratorFiled"])
        self.assertEqual(["Move to folder…"], seen["viewer"])
        self.assertEqual(["Move to folder…", "Remove from folder"], seen["viewerFiled"])
        self.assertEqual(["Rename", "Share", "Remove from folder", "Unarchive", "Delete"], seen["archivedFiled"], "an archived project can be taken out of a folder but not moved into one")
        self.assertIsNone(seen["archivedUnfiled"])
        self.assertEqual(["Rename", "Share", "Move to folder…", "Archive", "Delete"], seen["administrator"])
        self.assertEqual(["Recover"], seen["recoverable"], "a deleted project is not filed")

    def test_a_viewer_whose_sign_in_may_not_send_work_still_has_the_folder_choices(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[])];VERSION=1;
show([PROJECT(1,{role:'viewer'})],{actions:['ui.layout.save']});await sleep(150);
const r=find(pid(1)),more=moreOf(r);more.click();out.items=itemsOf(r);
""")
        self.assertEqual(["Move to folder…"], seen["items"])

    def test_a_folders_menu_is_keyboard_and_screen_reader_operable_and_a_project_row_keeps_its_own(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(1)]),fo('00000002','Other',[])];VERSION=2;
show([PROJECT(1)]);await sleep(150);
const more=folderButton('f-00000001');
out.button={label:more.getAttribute('aria-label'),haspopup:more.getAttribute('aria-haspopup'),expanded:more.getAttribute('aria-expanded'),text:more.textContent};
more.click();const popup=folderPopup('f-00000001');
out.opened={role:popup.getAttribute('role'),label:popup.getAttribute('aria-label'),items:pickItems('f-00000001'),roles:popup.children.map(x=>x.getAttribute('role')),expanded:more.getAttribute('aria-expanded'),focus:focusLog[focusLog.length-1]};
key(popup.children[0],'ArrowDown');out.down=focusLog[focusLog.length-1];
key(popup.children[1],'ArrowDown');out.wrap=focusLog[focusLog.length-1];
key(popup.children[0],'End');out.end=focusLog[focusLog.length-1];
const escaped=key(popup.children[0],'Escape');out.escaped={prevented:escaped.prevented,gone:!folderPopup('f-00000001'),focus:focusLog[focusLog.length-1]};
const arrow=key(more,'ArrowDown');out.arrow={prevented:arrow.prevented,open:!!folderPopup('f-00000001')};
key(folderPopup('f-00000001').children[1],'Tab');out.tab=!folderPopup('f-00000001');
// right-click on the heading opens the folder's menu; on a project inside it, that project's menu only
const heading=folderBox('f-00000001').children[0].children[0];const event={prevented:false,preventDefault(){this.prevented=true;}};
(heading.listeners.contextmenu||[]).forEach(f=>f(event));out.heading={prevented:event.prevented,open:!!folderPopup('f-00000001')};
const row=find(pid(1));const rowEvent={prevented:false,preventDefault(){this.prevented=true;}};
(row.listeners.contextmenu||[]).forEach(f=>f(rowEvent));
out.row={prevented:rowEvent.prevented,projectMenu:!!popupOf(row),folderMenu:!!folderPopup('f-00000001'),items:itemsOf(row)};
out.draggable=all(doc.getElementById('nav-project-list'),x=>x.getAttribute&&(x.getAttribute('draggable')||x.listeners&&x.listeners.dragstart)).length;
""")
        self.assertEqual({"label": "Actions for folder Docs", "haspopup": "menu", "expanded": "false", "text": "⋯"}, seen["button"])
        self.assertEqual({"role": "menu", "label": "Actions for folder Docs", "items": ["Rename folder", "Delete folder"], "roles": ["menuitem", "menuitem"], "expanded": "true", "focus": "|Rename folder"}, seen["opened"])
        self.assertEqual(("|Delete folder", "|Rename folder", "|Delete folder"), (seen["down"], seen["wrap"], seen["end"]))
        self.assertEqual({"prevented": True, "gone": True, "focus": "proj-menu secondary|⋯"}, seen["escaped"])
        self.assertEqual({"prevented": True, "open": True}, seen["arrow"])
        self.assertTrue(seen["tab"])
        self.assertEqual({"prevented": True, "open": True}, seen["heading"])
        self.assertEqual({"prevented": True, "projectMenu": True, "folderMenu": False, "items": ["Rename", "Share", "Move to folder…", "Remove from folder", "Archive", "Delete"]}, seen["row"], "opening the project's menu closed the folder's")
        self.assertEqual(0, seen["draggable"], "there is no drag and drop")


class ChangeTests(unittest.TestCase):
    def test_moving_a_project_into_a_folder_saves_with_the_version_and_shows_it_there(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(5)]),fo('00000002','Other',[],false)];VERSION=4;
show([PROJECT(1),PROJECT(2),PROJECT(5)]);await sleep(150);
let r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
out.sheet={title:sheetTitle(),choices:sheetChoices(),field:sheetInput().maxLength,confirm:confirmButton().textContent,confirmDisabled:confirmButton().disabled,intro:sheetIntro(),focus:focusLog[focusLog.length-1]};
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000002')[0].click();await sleep(120);
out.saved=saved();out.closed=sheets().every(s=>s.hidden);out.said=said();
out.layout=layoutOf();out.other={label:folderBox('f-00000002').children[0].children[0].textContent,open:folderBox('f-00000002').children[0].open,rows:names(folderBox('f-00000002'))};
// moving it again to the folder it is in is a move from one to the other, never a copy
r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
out.again=sheetChoices();
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000001')[0].click();await sleep(120);
out.second=saved();out.version=VERSION;
""")
        self.assertEqual("Move to a folder", seen["sheet"]["title"])
        self.assertEqual(["Docs", "Other"], seen["sheet"]["choices"])
        self.assertEqual((60, "Make the folder and move the project", False), (seen["sheet"]["field"], seen["sheet"]["confirm"], seen["sheet"]["confirmDisabled"]))
        self.assertIn("Folders are only for you", seen["sheet"]["intro"])
        first = seen["saved"]
        self.assertEqual(("sidebar-folders", 4, None, ["expected_version", "folders"]), (first["target"], first["expected"], first["digest"], first["keys"]))
        self.assertEqual([{"id": "f-00000001", "name": "Docs", "open": True, "projects": ["pj-0000000000000005"]}, {"id": "f-00000002", "name": "Other", "open": True, "projects": ["pj-0000000000000001"]}], first["folders"])
        self.assertTrue(first["key"].startswith("ui-"))
        self.assertTrue(seen["closed"])
        self.assertEqual('"Project 1" is in the folder "Other".', seen["said"])
        self.assertEqual(["proj-row", "proj-new-folder secondary:New folder", "folder:Docs (1)", "folder:Other (1)"], seen["layout"])
        self.assertEqual({"label": "Other (1)", "open": True, "rows": ["Project 1"]}, seen["other"], "the folder it went into is opened")
        self.assertEqual(["Docs", "Other (current)"], seen["again"])
        self.assertEqual(5, seen["second"]["expected"])
        self.assertEqual([["pj-0000000000000005", "pj-0000000000000001"], []], [folder["projects"] for folder in seen["second"]["folders"]])
        self.assertEqual(6, seen["version"])

    def test_a_new_folder_made_from_the_move_window_gets_an_id_of_the_right_shape_and_the_project(self) -> None:
        seen = page(self, r"""
FOLDERS=[];VERSION=0;
show([PROJECT(1)]);await sleep(150);
let r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
out.noFolders=part(sheet(),x=>x.className==='quiet'&&x.textContent.indexOf('no folders')>=0)?true:false;
sheetInput().value='   ';confirmButton().click();await sleep(40);out.empty={error:sheetError(),posts:saves().length};
sheetInput().value='x'.repeat(61);confirmButton().click();await sleep(40);out.long={error:sheetError(),posts:saves().length};
sheetInput().value='bell\u0007';confirmButton().click();await sleep(40);out.control={posts:saves().length};
sheetInput().value='  Release   notes ';confirmButton().click();await sleep(120);
out.saved=saved();out.layout=layoutOf();out.said=said();
""")
        self.assertTrue(seen["noFolders"])
        self.assertEqual({"error": "A folder name is 1 to 60 characters on one line.", "posts": 0}, seen["empty"])
        self.assertEqual({"error": "A folder name is 1 to 60 characters on one line.", "posts": 0}, seen["long"])
        self.assertEqual(0, seen["control"]["posts"])
        (folder,) = seen["saved"]["folders"]
        self.assertRegex(folder["id"], r"^f-[0-9a-f]{8}$")
        self.assertEqual(("Release notes", True, ["pj-0000000000000001"]), (folder["name"], folder["open"], folder["projects"]))
        self.assertEqual(0, seen["saved"]["expected"])
        self.assertEqual(["proj-new-folder secondary:New folder", "folder:Release notes (1)"], seen["layout"])
        self.assertEqual('"Project 1" is in the folder "Release notes".', seen["said"])

    def test_removing_a_project_from_its_folder_puts_it_back_in_the_list(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(1),pid(2)])];VERSION=1;
show([PROJECT(1),PROJECT(2),PROJECT(3)]);await sleep(150);
const r=find(pid(2));moreOf(r).click();choose(r,'Remove from folder');await sleep(120);
out.saved=saved();out.said=said();out.layout=layoutOf();out.live=rows().filter(x=>x.className==='proj-row').map(x=>names(x));out.folder=names(folderBox('f-00000001'));
""")
        self.assertEqual(1, seen["saved"]["expected"])
        self.assertEqual([{"id": "f-00000001", "name": "Docs", "open": True, "projects": ["pj-0000000000000001"]}], seen["saved"]["folders"])
        self.assertEqual('"Project 2" is back in your list.', seen["said"])
        self.assertEqual([["Project 2"], ["Project 3"]], seen["live"], "back in the order of the list")
        self.assertEqual(["Project 1"], seen["folder"])

    def test_choosing_remove_from_folder_closes_the_menu_and_the_project_leaves_the_folders_list(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(1),pid(2)])];VERSION=1;
show([PROJECT(1),PROJECT(2)]);await sleep(150);
const r=find(pid(2));moreOf(r).click();out.openBefore=!!popupOf(r);out.expandedBefore=moreOf(r).getAttribute('aria-expanded');out.inFolderBefore=names(folderBox('f-00000001'));
choose(r,'Remove from folder');await sleep(120);
const again=find(pid(2));
out.openAfter=!!(popupOf(r)||popupOf(again));out.anyPopup=all(doc.getElementById('nav-project-list'),x=>x.className==='proj-popup').length;
out.inFolderAfter=names(folderBox('f-00000001'));out.inListAfter=rows().filter(x=>x.className==='proj-row').map(x=>names(x));
""")
        self.assertEqual((True, "true", ["Project 1", "Project 2"]), (seen["openBefore"], seen["expandedBefore"], seen["inFolderBefore"]))
        self.assertEqual((False, 0), (seen["openAfter"], seen["anyPopup"]), "the menu closes once the entry is chosen")
        self.assertEqual(["Project 1"], seen["inFolderAfter"], "the project is gone from the folder's list")
        self.assertEqual([["Project 2"]], seen["inListAfter"])

    def test_the_new_folder_button_makes_an_empty_folder(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[])];VERSION=1;
show([PROJECT(1)]);await sleep(150);
const add=rows().find(x=>x.className==='proj-new-folder secondary');add.click();
out.sheet={title:sheetTitle(),label:part(sheet(),x=>x.tag==='label').textContent,confirm:confirmButton().textContent,posts:posts.length};
sheetInput().value='Reading';confirmButton().click();await sleep(120);
out.saved=saved();out.layout=layoutOf();out.said=said();
""")
        self.assertEqual({"title": "New folder", "label": "Folder name (1 to 60 characters)", "confirm": "Make the folder", "posts": 0}, seen["sheet"])
        self.assertEqual(["Docs", "Reading"], [folder["name"] for folder in seen["saved"]["folders"]])
        self.assertEqual(["proj-row", "proj-new-folder secondary:New folder", "folder:Docs (0)", "folder:Reading (0)"], seen["layout"])
        self.assertEqual('The folder "Reading" was made.', seen["said"])

    def test_at_most_30_folders_are_offered_and_the_window_says_so(self) -> None:
        seen = page(self, r"""
FOLDERS=Array.from({length:30},(_,i)=>fo(String(i).padStart(8,'0'),'Folder '+i,[]));VERSION=1;
show([PROJECT(1)]);await sleep(150);
rows().find(x=>x.className==='proj-new-folder secondary').click();sheetInput().value='One more';confirmButton().click();await sleep(80);
out.error=sheetError();out.posts=saves().length;
""")
        self.assertEqual("You can keep at most 30 folders. Delete a folder first; nothing was changed.", seen["error"])
        self.assertEqual(0, seen["posts"])

    def test_rename_a_folder_and_delete_it_after_a_confirmation_and_its_projects_come_back(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(1),pid(2)]),fo('00000002','Other',[])];VERSION=7;
show([PROJECT(1),PROJECT(2),PROJECT(3)]);await sleep(150);
folderButton('f-00000001').click();popupOfFolder=folderPopup('f-00000001');popupOfFolder.children.find(x=>x.textContent==='Rename folder').click();
out.rename={title:sheetTitle(),value:sheetInput().value,confirm:confirmButton().textContent};
sheetInput().value='   ';confirmButton().click();await sleep(30);out.emptyError=sheetError();out.emptyPosts=saves().length;
sheetInput().value='Docs';confirmButton().click();await sleep(60);out.sameName={posts:saves().length,closed:sheets().every(s=>s.hidden)};
folderButton('f-00000001').click();folderPopup('f-00000001').children.find(x=>x.textContent==='Rename folder').click();
sheetInput().value=' Written   docs ';confirmButton().click();await sleep(120);
out.renamed={saved:saved(),layout:layoutOf(),said:said()};
folderButton('f-00000001').click();folderPopup('f-00000001').children.find(x=>x.textContent==='Delete folder').click();
out.delete={title:sheetTitle(),intro:sheetIntro(),confirm:confirmButton().textContent,cls:confirmButton().className,posts:saves().length};
all(sheet(),x=>x.tag==='button'&&x.textContent==='Cancel')[0].click();out.cancelled={posts:saves().length,layout:layoutOf()};
folderButton('f-00000001').click();folderPopup('f-00000001').children.find(x=>x.textContent==='Delete folder').click();
confirmButton().click();await sleep(120);
out.deleted={saved:saved(),layout:layoutOf(),live:rows().filter(x=>x.className==='proj-row').map(x=>names(x)),said:said()};
""")
        self.assertEqual({"title": "Rename this folder", "value": "Docs", "confirm": "Rename the folder"}, seen["rename"])
        self.assertEqual(("A folder name is 1 to 60 characters on one line.", 0), (seen["emptyError"], seen["emptyPosts"]))
        self.assertEqual({"posts": 0, "closed": True}, seen["sameName"], "an unchanged name sends nothing")
        self.assertEqual(7, seen["renamed"]["saved"]["expected"])
        self.assertEqual(["Written docs", "Other"], [folder["name"] for folder in seen["renamed"]["saved"]["folders"]])
        self.assertEqual([["pj-0000000000000001", "pj-0000000000000002"], []], [folder["projects"] for folder in seen["renamed"]["saved"]["folders"]], "only the name changed")
        self.assertEqual('The folder is now called "Written docs".', seen["renamed"]["said"])
        self.assertEqual("Delete this folder", seen["delete"]["title"])
        self.assertIn("Its projects go back to your list; nothing else changes", seen["delete"]["intro"])
        self.assertEqual(("Delete the folder", "danger", 1), (seen["delete"]["confirm"], seen["delete"]["cls"], seen["delete"]["posts"]))
        self.assertEqual(1, seen["cancelled"]["posts"], "cancel sends nothing")
        self.assertEqual(["Other"], [folder["name"] for folder in seen["deleted"]["saved"]["folders"]])
        self.assertEqual(8, seen["deleted"]["saved"]["expected"])
        self.assertEqual([["Project 1"], ["Project 2"], ["Project 3"]], seen["deleted"]["live"], "the projects are back in the list, and none was changed")
        self.assertEqual('The folder "Written docs" was deleted. Its projects are back in your list.', seen["deleted"]["said"])

    def test_opening_and_closing_a_folder_is_saved_a_moment_later_in_one_save(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[pid(1)],true),fo('00000002','Other',[pid(2)],false)];VERSION=2;
show([PROJECT(1),PROJECT(2)]);await sleep(150);
const toggle=(id,open)=>{const box=folderBox(id).children[0];box.open=open;(box.listeners.toggle||[]).forEach(f=>f());};
toggle('f-00000001',true);toggle('f-00000002',false);out.unchanged={posts:saves().length,timers:pending().filter(t=>t.ms===700).length};
toggle('f-00000001',false);toggle('f-00000002',true);toggle('f-00000001',true);toggle('f-00000001',false);
out.waiting={posts:saves().length,timers:pending().filter(t=>t.ms===700).length};
await fire(700);await sleep(80);
out.saved=saved();out.count=saves().length;
toggle('f-00000002',false);await fire(700);await sleep(80);out.second={expected:saved().expected,open:saved().folders.map(f=>f.open)};
""")
        self.assertEqual({"posts": 0, "timers": 0}, seen["unchanged"], "setting a folder to the state it is in saves nothing")
        self.assertEqual({"posts": 0, "timers": 1}, seen["waiting"], "a few clicks wait for one save")
        self.assertEqual(1, seen["count"])
        self.assertEqual((2, [False, True]), (seen["saved"]["expected"], [folder["open"] for folder in seen["saved"]["folders"]]))
        self.assertEqual({"expected": 3, "open": [False, False]}, seen["second"])


class StaleTests(unittest.TestCase):
    def test_a_stale_version_reloads_the_folders_and_says_so(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[])];VERSION=1;
show([PROJECT(1),PROJECT(2)]);await sleep(150);
RACE=[fo('00000001','Docs',[pid(2)]),fo('00000009','From elsewhere',[])];
let r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000001')[0].click();await sleep(150);
out.saves=saves().length;out.said=said();out.layout=layoutOf();out.closed=sheets().every(s=>s.hidden);
out.rereads=fetches.map(f=>f.url).filter(u=>u.indexOf('ui-layouts')>=0).length;
out.names=rows().filter(x=>x.className==='proj-folder').map(x=>names(x));
// the next change is based on the version just read
r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000009')[0].click();await sleep(150);
out.next={expected:saved().expected,projects:saved().folders.map(f=>f.projects)};
""")
        self.assertEqual(1, seen["saves"], "the stale save is not sent again by itself")
        self.assertEqual("Your folders changed in another window; they were reloaded.", seen["said"])
        self.assertEqual(["proj-row", "proj-new-folder secondary:New folder", "folder:Docs (1)", "folder:From elsewhere (0)"], seen["layout"])
        self.assertTrue(seen["closed"])
        self.assertGreaterEqual(seen["rereads"], 2)
        self.assertEqual([["Project 2"], []], seen["names"])
        self.assertEqual({"expected": 2, "projects": [["pj-0000000000000002"], ["pj-0000000000000001"]]}, seen["next"])

    def test_a_refusal_is_said_in_the_window_and_nothing_changes_on_the_page(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[])];VERSION=1;
show([PROJECT(1)]);await sleep(150);
REFUSE={status:400,body:{error:'invalid_intent',message:'One of the projects in your folders is not known to you, so the folders were not saved. Reload the page and file the project again.'}};
let r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000001')[0].click();await sleep(150);
out.error=sheetError();out.open=sheets().some(s=>!s.hidden);out.layout=layoutOf();out.confirmEnabled=!confirmButton().disabled;
REFUSE={status:401,body:{}};
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000001')[0].click();await sleep(150);
out.signedOut=sheetError();
REFUSE={status:500,body:{}};
all(sheet(),x=>x.tag==='button'&&x.dataset&&x.dataset.folder==='f-00000001')[0].click();await sleep(150);
out.server=sheetError();
""")
        self.assertIn("One of the projects in your folders is not known to you", seen["error"])
        self.assertTrue(seen["open"])
        self.assertEqual(["proj-row", "proj-new-folder secondary:New folder", "folder:Docs (0)"], seen["layout"])
        self.assertTrue(seen["confirmEnabled"])
        self.assertEqual("Your sign-in ended or is not accepted. Sign in again; nothing was changed.", seen["signedOut"])
        self.assertIn("status 500", seen["server"])
        self.assertIn("Your folders were not changed", seen["server"])

    def test_the_move_window_is_keyboard_operable(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','Docs',[]),fo('00000002','Other',[])];VERSION=1;
show([PROJECT(1)]);await sleep(150);
const r=find(pid(1));moreOf(r).click();choose(r,'Move to folder…');
const box=sheet();out.role=box.getAttribute('role');out.focus=focusLog[focusLog.length-1];
const buttons=all(box,x=>x.tag==='button').map(b=>b.textContent);out.buttons=buttons;
const escape={key:'Escape',prevented:false,preventDefault(){this.prevented=true;}};(box.listeners.keydown||[]).forEach(f=>f(escape));
out.escaped={prevented:escape.prevented,hidden:box.hidden,focus:focusLog[focusLog.length-1]};
""")
        self.assertEqual("alertdialog", seen["role"])
        self.assertEqual(["Docs", "Other", "Make the folder and move the project", "Cancel"], seen["buttons"])
        self.assertEqual({"prevented": True, "hidden": True}, {key: seen["escaped"][key] for key in ("prevented", "hidden")})
        self.assertIn("proj-menu", seen["escaped"]["focus"], "Escape returns the focus to the button that opened it")


# ---------------------------------------------------------------------------------------------------- B2: the header
HEADER = EXTRA + ROLES


class SubjectLineTests(unittest.TestCase):
    def test_the_header_says_what_the_project_was_started_on_as_text(self) -> None:
        seen = run_scenario(self, HEADER + r"""
(async()=>{
 const out={};const line=()=>({text:ids['project-subject'].textContent,shown:!ids['project-subject'].hidden});
 as('owner','ACTIVE',{subject:{kind:'group',label:'Example group'}});start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.group=line();
 as('owner','ACTIVE',{subject:{kind:'group',label:'A repository group'}});fire(ids.refresh,'click');await sleep(150);out.hiddenGroup=line();
 as('owner','ACTIVE',{subject:{kind:'repository',label:'example/example-project'}});fire(ids.refresh,'click');await sleep(150);out.repository=line();
 as('owner','ACTIVE',{subject:{kind:'new',label:'my-notes'}});fire(ids.refresh,'click');await sleep(150);out.fresh=line();
 as('owner','ACTIVE',{subject:{kind:'group',label:'<b>Odd</b> "name"'}});fire(ids.refresh,'click');await sleep(150);out.markup=ids['project-subject'].textContent;
 as('owner','ACTIVE',{subject:null});fire(ids.refresh,'click');await sleep(150);out.none=line();
 as('owner','ACTIVE',{subject:{kind:'other',label:'x'}});fire(ids.refresh,'click');await sleep(150);out.unknown=line();
 as('owner','ACTIVE',{subject:{kind:'repository',label:''}});fire(ids.refresh,'click');await sleep(150);out.empty=line();
 as('owner','ACTIVE',{subject:'nope'});fire(ids.refresh,'click');await sleep(150);out.bad=line();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        other = "To start work on another folder, open New project in the menu. The folder choice is on that screen."      # issue 193: said under every project
        self.assertEqual({"text": 'Started on the repository group "Example group". ' + other, "shown": True}, seen["group"])
        self.assertEqual({"text": "Started on a repository group. " + other, "shown": True}, seen["hiddenGroup"], "a group the controller kept back is not named")
        self.assertEqual({"text": "Started on the repository example/example-project. " + other, "shown": True}, seen["repository"])
        self.assertEqual({"text": 'Started as a new project named "my-notes". ' + other, "shown": True}, seen["fresh"])
        self.assertEqual('Started on the repository group "<b>Odd</b> "name"". ' + other, seen["markup"], "text, never markup")
        for key in ("none", "unknown", "empty", "bad"):
            self.assertEqual({"text": other, "shown": True}, seen[key], key)

    def test_the_header_and_the_sidebar_files_carry_the_pieces(self) -> None:
        html = page_text("dashboard.html")
        self.assertIn('id="project-subject"', html)
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        for selector in (".proj-folder", "button.proj-new-folder"):
            self.assertIn(selector, css)
        folder_rules = css[css.index("FC-32.1b (D-093): a person's own folders"):]
        if "/* ECO-D-567" in folder_rules:
            folder_rules = folder_rules[:folder_rules.index("/* ECO-D-567")]
        self.assertFalse(re.search(r"#[0-9a-fA-F]{3,8}(?![\w-])|rgb\(|hsl\(", folder_rules), "tokens only: no color of its own")
        script = (TEMPLATES / "sidebar.js").read_text(encoding="utf-8")
        self.assertNotIn("draggable", script)
        self.assertNotIn("dragstart", script)


PROJECTS_OPEN = r"""
let POPEN,RACE_OPEN;
const toggleButton=()=>doc.getElementById('nav-projects-toggle'),listBox=()=>doc.getElementById('nav-project-list'),badgeBox=()=>doc.getElementById('nav-projects-badge');
const heading=()=>({expanded:toggleButton().getAttribute('aria-expanded'),listHidden:listBox().hidden,badge:badgeBox().hidden?null:badgeBox().textContent,words:all(badgeBox(),x=>x.className==='visually-hidden').map(x=>x.textContent)});
const openRoute=()=>{const body={schema_version:'1.0',page:'sidebar-folders',project:null,folders:copy(FOLDERS),version:VERSION,updated_at:VERSION?'2026-10-27T09:30:00+00:00':null};if(POPEN!==undefined)body.projects_open=POPEN;return response(200,body);};
const serveOpen=()=>{postReply=envelope=>{
  if(envelope.intent_type!=='ui.layout.save')return response(200,{outcome:'SUCCEEDED',result:{}});
  if(REFUSE)return response(REFUSE.status,REFUSE.body);
  if(RACE_OPEN!==undefined){POPEN=RACE_OPEN;RACE_OPEN=undefined;VERSION+=1;}      // (another window saved first)
  if(envelope.params.expected_version!==VERSION)return response(409,{error:'conflict',message:'Your folders changed in another window; they were reloaded. (The saved layout is at version '+VERSION+'.)'});
  FOLDERS=copy(envelope.params.folders);if(envelope.params.projects_open!==undefined)POPEN=envelope.params.projects_open;VERSION+=1;
  return response(200,{outcome:'SUCCEEDED',result:{page:'sidebar-folders',project:null,version:VERSION,folders:FOLDERS.length}});
};};
const showOpen=(items,opts)=>{opts=Object.assign({layout:openRoute},opts||{});show(items,opts);serveOpen();};
const WAITING=[PROJECT(1,{pending_decisions:2}),PROJECT(2,{pending_decisions:1}),PROJECT(3),PROJECT(4,{state:'ARCHIVED',pending_decisions:1})];
"""


class ProjectsToggleTests(unittest.TestCase):
    """FC-32.1d: the "Your projects" heading is a button that collapses the whole list, with a badge for the decisions waiting, remembered per person in the folders document."""

    def test_the_heading_toggles_the_list_and_shows_the_waiting_count_only_while_collapsed(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[fo('00000001','Docs',[pid(2)])];VERSION=2;
showOpen(WAITING);await sleep(150);
out.start=heading();out.rows=rows().length;
toggleButton().click();out.collapsed=heading();out.rowsKept=rows().length;out.name='Your projects'+badgeBox().textContent;      // (the page's own markup holds the name; the fake page holds only the badge)
toggleButton().click();out.reopened=heading();
toggleButton().click();
showOpen([PROJECT(1),PROJECT(2)]);await sleep(150);toggleButton().click();out.none=heading();
showOpen([PROJECT(1,{pending_decisions:5})]);await sleep(150);toggleButton().click();out.one=heading();
""")
        self.assertEqual({"expanded": "true", "listHidden": False, "badge": None, "words": []}, seen["start"], "open by default, no badge")
        self.assertGreater(seen["rows"], 3)
        self.assertEqual({"expanded": "false", "listHidden": True, "badge": ", 3 projects have decisions waiting", "words": [", ", " projects have decisions waiting"]}, seen["collapsed"],
                         "a project in a folder and an archived one are counted: nothing waiting is hidden")
        self.assertEqual("Your projects, 3 projects have decisions waiting", seen["name"], "the button's name reads with a separator, not run together")
        self.assertEqual(seen["rows"], seen["rowsKept"], "collapsing hides the list; it does not remove or change it")
        self.assertEqual({"expanded": "true", "listHidden": False, "badge": None, "words": []}, seen["reopened"])
        self.assertEqual({"expanded": "false", "listHidden": True, "badge": None, "words": []}, seen["none"], "no badge when nothing waits")
        self.assertEqual({"expanded": "false", "listHidden": True, "badge": ", 1 project has a decision waiting", "words": [", ", " project has a decision waiting"]}, seen["one"])

    def test_the_choice_is_saved_a_moment_later_with_the_version_last_read_and_back_to_the_start_saves_nothing(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[fo('00000001','Docs',[pid(1)])];VERSION=4;
showOpen([PROJECT(1),PROJECT(2)]);await sleep(150);
toggleButton().click();toggleButton().click();out.back={posts:saves().length,timers:pending().filter(t=>t.ms===700).length};await fire(700);await sleep(60);out.backPosts=saves().length;
toggleButton().click();out.waiting={posts:saves().length,timers:pending().filter(t=>t.ms===700).length};
await fire(700);await sleep(80);out.first=saved();out.stored=POPEN;out.state=heading().expanded;
toggleButton().click();await fire(700);await sleep(80);out.second=saved();out.storedAgain=POPEN;
// a folder save by the same person carries the choice
toggleButton().click();await fire(700);await sleep(80);
const box=folderBox('f-00000001').children[0];box.open=false;(box.listeners.toggle||[]).forEach(f=>f());await fire(700);await sleep(80);out.withFolder=saved();
// a page that is read again (a reload, or another window) shows the saved choice
showOpen([PROJECT(1)]);await sleep(150);out.reloaded=heading();
""")
        self.assertEqual({"posts": 0, "timers": 1}, seen["back"])
        self.assertEqual(0, seen["backPosts"], "the choice came back to what is saved: nothing to save")
        self.assertEqual({"posts": 0, "timers": 1}, seen["waiting"])
        self.assertEqual((4, False, ["expected_version", "folders", "projects_open"]), (seen["first"]["expected"], seen["stored"], seen["first"]["keys"]))
        self.assertEqual([True, "false"], [seen["storedAgain"], seen["state"]])
        self.assertEqual(5, seen["second"]["expected"])
        self.assertEqual((["expected_version", "folders", "projects_open"], [False]), (seen["withFolder"]["keys"], [folder["open"] for folder in seen["withFolder"]["folders"]]), "a folder save names the choice too")
        self.assertEqual("false", seen["reloaded"]["expanded"], "the saved choice is what the page shows after a reload")
        self.assertTrue(seen["reloaded"]["listHidden"])

    def test_a_saved_choice_of_closed_is_shown_closed_with_its_badge_and_open_is_the_default(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[];VERSION=1;POPEN=false;
showOpen(WAITING);await sleep(150);out.closed=heading();out.listed=rows().length>0;
POPEN=true;showOpen(WAITING);await sleep(150);out.open=heading();
POPEN='nope';showOpen(WAITING);await sleep(150);out.odd=heading();
""")
        self.assertEqual(", 3 projects have decisions waiting", seen["closed"]["badge"])
        self.assertEqual(("false", True), (seen["closed"]["expanded"], seen["closed"]["listHidden"]))
        self.assertTrue(seen["listed"])
        self.assertEqual(("true", False), (seen["open"]["expanded"], seen["open"]["listHidden"]))
        self.assertEqual(("true", False), (seen["odd"]["expanded"], seen["odd"]["listHidden"]), "something that is not true or false is read as absent: open")

    def test_a_stale_save_reloads_and_the_latest_choice_is_kept_by_one_more_save(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[fo('00000001','Docs',[])];VERSION=3;
showOpen([PROJECT(1)]);await sleep(150);
RACE_OPEN=true;      // another window saved first
toggleButton().click();await fire(700);await sleep(200);
out.saves=saves().map(e=>({expected:e.params.expected_version,open:e.params.projects_open}));out.stored=POPEN;out.version=VERSION;out.heading=heading();out.said=said();
""")
        self.assertEqual([{"expected": 3, "open": False}, {"expected": 4, "open": False}], seen["saves"], "one more save, on the version just read")
        self.assertEqual((False, 5), (seen["stored"], seen["version"]))
        self.assertEqual(("false", True), (seen["heading"]["expanded"], seen["heading"]["listHidden"]))
        self.assertEqual("Your folders changed in another window; they were reloaded.", seen["said"])

    def test_a_save_that_fails_says_so_and_the_section_still_toggles_for_this_page(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[];VERSION=1;
showOpen([PROJECT(1,{pending_decisions:1})]);await sleep(150);
REFUSE={status:500,body:{error:'server',message:'The controller could not save this. Try again.'}};
toggleButton().click();await fire(700);await sleep(80);
out.said=said();out.heading=heading();out.posts=saves().length;
toggleButton().click();out.again=heading().expanded;
""")
        self.assertEqual("The controller could not save this. Try again.", seen["said"])
        self.assertEqual({"expanded": "false", "listHidden": True, "badge": ", 1 project has a decision waiting", "words": [", ", " project has a decision waiting"]}, seen["heading"])
        self.assertEqual(1, seen["posts"])
        self.assertEqual("true", seen["again"])

    def test_without_readable_folders_or_the_permission_to_save_it_still_toggles_and_sends_nothing(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[];VERSION=1;
showOpen(WAITING,{layout:response(404,{})});await sleep(150);
toggleButton().click();out.unreadable=heading();out.timers=pending().filter(t=>t.ms===700).length;out.posts=posts.length;
showOpen(WAITING,{actions:['work.submit']});await sleep(150);
toggleButton().click();out.noPermission=heading();out.timers2=pending().filter(t=>t.ms===700).length;out.posts2=posts.length;
toggleButton().click();out.reopened=heading().expanded;
""")
        for key in ("unreadable", "noPermission"):
            self.assertEqual({"expanded": "false", "listHidden": True, "badge": ", 3 projects have decisions waiting"}, {k: seen[key][k] for k in ("expanded", "listHidden", "badge")}, key)
        self.assertEqual((0, 0, 0, 0), (seen["timers"], seen["posts"], seen["timers2"], seen["posts2"]))
        self.assertEqual("true", seen["reopened"])

    def test_the_heading_is_a_real_button_on_every_page_and_the_arrow_stands_still_under_reduced_motion(self) -> None:
        for name in sorted(path.name for path in TEMPLATES.glob("*.html")):
            html = page_text(name)
            if 'id="nav-project-list"' not in html:
                continue
            with self.subTest(name):
                self.assertRegex(html, r'<button type="button" id="nav-projects-toggle" class="projects-toggle" aria-expanded="true" aria-controls="nav-project-list"><span class="projects-name" id="nav-projects-label">Your projects</span>'
                                       r'<span class="badge projects-badge" id="nav-projects-badge" hidden></span></button>')
                self.assertIn('<div class="nav-projects" role="group" aria-labelledby="nav-projects-label">', html)
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        mine = css[css.index("FC-32.1d: the"):]
        if "/* ECO-D-567" in mine:
            mine = mine[:mine.index("/* ECO-D-567")]
        self.assertIn("button.projects-toggle", mine)
        self.assertIn("@media (prefers-reduced-motion:reduce){:is(summary,button.card-toggle,button.projects-toggle,.queued-toggle,button.fold-toggle)::before{transition:none}}", css)
        self.assertFalse(re.search(r"#[0-9a-fA-F]{3,8}(?![\w-])|rgb\(|hsl\(", mine), "tokens only: no color of its own")
        self.assertIn("min-inline-size:0", mine, "the name can shrink, so the button fits a 360 px screen")


class FrontProbeTests(unittest.TestCase):
    """Verification probe (FC-32.1b, B1): a project name and a folder name that carry markup are shown as text in the list, in a folder and in the move window."""

    def test_probe_markup_in_project_and_folder_names_is_text(self) -> None:
        seen = page(self, r"""
FOLDERS=[fo('00000001','<i>Docs</i>',[pid(1)])];VERSION=1;
show([PROJECT(1,{name:'<img src=x onerror="boom()"><b>One</b>'}),PROJECT(2,{name:'<script>boom()</script>Two'})]);await sleep(150);
out.markup=all(doc.getElementById('nav-project-list'),x=>x.tag==='img'||x.tag==='script'||x.tag==='b'||x.tag==='i').length;
out.posts=posts.length;
out.folderLabel=folderBox('f-00000001').children[0].children[0].textContent;
out.rowTwo=find(pid(2)).textContent.indexOf('boom()')>=0;
let r=find(pid(2));moreOf(r).click();choose(r,'Move to folder…');
out.sheet=sheetIntro();
out.choices=sheetChoices();
""")
        self.assertEqual(0, seen["markup"], "no element was made from the names")
        self.assertEqual(0, seen["posts"])
        self.assertEqual("<i>Docs</i> (1)", seen["folderLabel"])
        self.assertEqual(["<i>Docs</i>"], seen["choices"], "the move window names the folder as text")
        self.assertTrue(seen["rowTwo"], "the project name is shown as its own text")


if __name__ == "__main__":
    unittest.main()
