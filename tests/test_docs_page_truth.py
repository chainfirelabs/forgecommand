"""R22-WORK-TRUTH: the sentences and small behaviors of the Docs page, and the address field of the Skills page.

The Docs scenarios run the served page with the shell, so the upload sheet is modal as a person meets it.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from forgecommand import skill_store
from tests import fast_fixtures
from tests.test_post_refusal_step_up import run_page

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


WORLD = r"""
const posts=[];let failures=__FAILURES__;let held=null;
const GUIDE=(id,title)=>({id:id,title:title,summary:'',sections:[{id:'one',title:'One',blocks:[{type:'p',text:'Words of '+title}]}]});
const FINDINGS={status:'refused',message:'The document was not added because of problems.',refused:1,loaded:0,log:[1,2,3,4,5,6,7].map(n=>({rule:'lint-x',line:n,message:'Problem '+n,file:'notes.md'}))};
ROUTES=async(url,method,body)=>{
  if(method==='POST'){posts.push(url);if(__HOLD__)await new Promise(done=>{held=done;});return [422,FINDINGS];}
  if(url.startsWith('/api/v1/docs-sync/last'))return [200,{run:{finished_at:'2026-01-02T03:04:00+00:00',actor:'alex',loaded:0,refused:1,withdrawn:0,unchanged:0,items:[{file:'notes.md',line:7,rule:'lint-x',message:'Problem 7'}]}}];
  if(url==='/api/v1/docs')return [200,{documents:[{id:'first',title:'First',origin:'shipped'},{id:'second',title:'Second',origin:'uploaded'}]}];
  if(url==='/api/v1/docs/first'){if(failures>0){failures--;return [500,{}];}return [200,GUIDE('first','First')];}
  if(url==='/api/v1/docs/second')return [200,GUIDE('second','Second')];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['docs.add'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','docs.js']);await sleep(500);
"""
OPEN_SHEET = r"""
$('docs-upload').click();await sleep(60);
$('docs-upload-file').files=[{name:'notes.md',size:9,text:async()=>'# Notes\n'}];$('docs-upload-path').value='notes.md';
"""
ESCAPE = "fire($('docs-upload-sheet'),'keydown',{key:'Escape'});await sleep(60);\n"


def play(case: unittest.TestCase, scenario: str, *, failures: int = 0, hold: bool = False) -> dict:
    world = WORLD.replace("__FAILURES__", str(failures)).replace("__HOLD__", "true" if hold else "false")
    return run_page(case, "docs.html", "/docs", world + scenario)


class SubtitleTests(unittest.TestCase):
    def test_the_subtitle_names_every_source_the_page_lists(self) -> None:
        page = (TEMPLATES / "docs.html").read_text()
        self.assertIn('<p class="quiet">The guides and operator reference that came with this release, and documents that were uploaded, synced or mounted.</p>', page)
        self.assertNotIn("bundled with this release", page)


class UploadSheetTests(unittest.TestCase):
    def test_escape_closes_the_upload_sheet_and_sends_nothing(self) -> None:
        seen = play(self, OPEN_SHEET + ESCAPE + "out.open=!!$('docs-upload-sheet');out.posts=posts;")
        self.assertFalse(seen["open"])
        self.assertEqual([], seen["posts"])

    def test_escape_leaves_the_sheet_open_while_the_file_is_being_sent(self) -> None:
        seen = play(self, OPEN_SHEET + "$('docs-upload-go').click();await sleep(150);\n" + ESCAPE + "out.open=!!$('docs-upload-sheet');out.posts=posts;if(held)held();await sleep(150);", hold=True)
        self.assertEqual(["/api/v1/docs"], seen["posts"])
        self.assertTrue(seen["open"])

    def test_a_long_list_of_findings_offers_a_link_that_closes_the_sheet_and_shows_the_log(self) -> None:
        seen = play(self, OPEN_SHEET + r"""$('docs-upload-go').click();await sleep(250);
out.error=$('docs-upload-error').textContent;
const link=select($('docs-upload-error'),'a')[0];out.link=link?link.textContent:null;
if(link){link.click();await sleep(200);}
out.open=!!$('docs-upload-sheet');out.logHidden=$('docs-sync-log').hidden;out.log=$('docs-sync-log').textContent;""")
        self.assertIn("and 2 more. ", seen["error"])
        self.assertEqual("Close this window and see the sync log.", seen["link"])
        self.assertFalse(seen["open"])
        self.assertFalse(seen["logHidden"])
        self.assertIn("Problem 7", seen["log"])


class ReadErrorTests(unittest.TestCase):
    UNREAD = "This document could not be read. Select Refresh to try again."
    LOOK = "out.state=$('docs-state').textContent;out.article=$('docs-article').textContent;"

    def test_no_read_error_is_shown_when_the_second_try_at_load_reads_the_document(self) -> None:
        seen = play(self, self.LOOK, failures=1)
        self.assertIn("Words of First", seen["article"])
        self.assertEqual("", seen["state"])

    def test_the_read_error_goes_when_another_document_is_read(self) -> None:
        seen = play(self, "out.before=$('docs-state').textContent;win.location.hash='#second';win.dispatchEvent(new Ev('hashchange'));await sleep(250);" + self.LOOK, failures=2)
        self.assertEqual(self.UNREAD, seen["before"])
        self.assertIn("Words of Second", seen["article"])
        self.assertEqual("", seen["state"])


class InPageLinkTests(unittest.TestCase):
    PARAGRAPH = (
        "{type:'p',text:'Use bold and code then jump to Setup now',runs:["
        "{t:'text',text:'Use '},{t:'bold',text:'bold'},{t:'text',text:' and '},{t:'code',text:'code'},"
        "{t:'text',text:' then jump to '},{t:'doc',text:'Setup',doc:'',anchor:'setup'},{t:'text',text:' now'}]}"
    )
    SCENE = r"""
ROUTES=(url,method,body)=>{
  if(url==='/api/v1/docs')return [200,{documents:[{id:'first',title:'First',origin:'shipped'}]}];
  if(url==='/api/v1/docs/first')return [200,{id:'first',title:'First',summary:'',sections:[{id:'setup',title:'Setup',blocks:[__PARAGRAPH__]}]}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['docs.add'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','docs.js']);await sleep(500);
const found=[];const walk=node=>{(node.children||[]).forEach(child=>{found.push([child.tagName,child.textContent,child.getAttribute?child.getAttribute('href'):null]);walk(child);});};
walk($('docs-article'));out.parts=found;
"""

    def test_a_link_inside_the_page_is_a_link_and_the_other_styles_stay(self) -> None:
        seen = run_page(self, "docs.html", "/docs", self.SCENE.replace("__PARAGRAPH__", self.PARAGRAPH))
        parts = [(str(tag).lower(), text, href) for tag, text, href in seen["parts"]]
        self.assertIn(("strong", "bold", None), parts)
        self.assertIn(("code", "code", None), parts)
        self.assertIn(("a", "Setup", "#first/setup"), parts)


class AddressLabelTests(unittest.TestCase):
    def test_the_label_names_both_kinds_of_address_the_controller_records(self) -> None:
        for address in ("https://tools.example.test/mcp", "http://tools.example.test/mcp"):
            self.assertEqual(address, skill_store.checked_url(address, "The address"))
        page = (TEMPLATES / "skills.html").read_text()
        self.assertIn('<label for="conn-url">Address (http or https)</label>', page)
        self.assertIn("Checking a connection over http works only for an address on the controller's own machine or a private network, and a stored key goes over http only to the controller's own machine.", page)


if __name__ == "__main__":
    unittest.main()
