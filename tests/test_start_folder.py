"""RC-START-FOLDER (issues 193 and 195): the folder choice on the Work start screen, the request kept in the browser, and the project list after a project is added.

The real ``dashboard.js`` runs under node against the fake page and fake controller of ``tests/work_page_world.py``.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.composed_pages import page_text
from tests.test_new_project_view import OPEN
from tests.work_page_world import TEMPLATES, run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


ADD_ON = r"""world.session.project_add={folders:true,web_addresses:false};world.session.sign_in={kind:'password'};"""
FOLDERS = r"""world.caps=Object.assign(defaultCaps(),{writable_folders:{available:true,folders:[{path:'/srv/example/work'}]}});"""


class FolderBlockMarkup(unittest.TestCase):
    def test_the_folder_block_sits_in_the_dock_before_the_closed_options(self) -> None:
        html = page_text("dashboard.html")
        wrap = html.index('id="work-folder-wrap"')
        self.assertLess(html.index('id="start-dock"'), wrap)
        self.assertLess(wrap, html.index('id="start-options"'))                                  # outside the collapsed Options
        self.assertLess(html.index('id="work-folder-check"'), html.index('id="start-options"'))
        self.assertIn("Work on a folder", html)
        self.assertNotIn('id="work-folder-where"', html)                                         # RC-START-WORDS: no permanent sentence about where folders come from
        self.assertNotIn('id="work-folder-none"', html)
        self.assertIn("An administrator approves a location once.", html)                       # it is in the info text instead

    def test_the_draft_is_kept_in_the_browser_and_the_sign_out_clears_that_store(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        sidebar = (TEMPLATES / "sidebar.js").read_text(encoding="utf-8")
        self.assertIn("window.localStorage.setItem(DRAFT_KEY", js)
        self.assertIn("window.localStorage.getItem(DRAFT_KEY", js)
        self.assertNotIn("sessionStorage.setItem(DRAFT_KEY", js)
        self.assertIn("window.localStorage.removeItem('forgecommand.new-project-draft')", sidebar)


class FolderBlockScenarios(unittest.TestCase):
    def test_the_block_shows_only_when_a_folder_is_set_aside(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 const out={};
 world.caps=defaultCaps();await open();out.neither=ids['work-folder-wrap'].hidden;
 reset();""" + ADD_ON + r"""world.caps=defaultCaps();await open();
 out.addOnly={hidden:ids['work-folder-wrap'].hidden};
 reset();""" + ADD_ON + FOLDERS + r"""await open();
 out.both={hidden:ids['work-folder-wrap'].hidden,fields:ids['work-folder-fields'].hidden};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertTrue(seen["neither"])                                                         # nothing approved and nothing set aside: no block
        self.assertTrue(seen["addOnly"]["hidden"])                                               # an approved location and no folder set aside: no folder block at all
        self.assertEqual((False, False), (seen["both"]["hidden"], seen["both"]["fields"]))

    def test_a_new_tab_gets_the_unsent_request_back(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();ids['msg-text'].value='Tidy the example notes';fire(ids['msg-text'],'input',{});await sleep(60);
 const kept=store['forgecommand.new-project-draft'];
 reset();await open();      // a new tab: the page is built again over the same browser store
 console.log(JSON.stringify({kept:!!kept,box:ids['msg-text'].value}));process.exit(0);})();
""")
        self.assertTrue(seen["kept"])
        self.assertEqual("Tidy the example notes", seen["box"])

    def test_a_project_added_while_the_page_was_away_is_offered_when_it_comes_back(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.repositories=['example/first'];ids['work-repository'].append(Object.assign(new Node_('option'),{value:''}));await open();      // (the page is served with the "Let the controller choose" option)
 const before=ids['work-repository'].children.map(n=>n.value);
 world.repositories=['example/first','example/added'];
 (doc.listeners.visibilitychange||[]).forEach(f=>f({}));await sleep(150);
 console.log(JSON.stringify({before,after:ids['work-repository'].children.map(n=>n.value)}));process.exit(0);})();
""")
        self.assertEqual(["", "example/first"], seen["before"])
        self.assertEqual(["", "example/first", "example/added"], seen["after"])


if __name__ == "__main__":
    unittest.main()
