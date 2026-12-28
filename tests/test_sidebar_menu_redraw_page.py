"""The menu on a narrow screen stays open when a control inside it is redrawn or removed by its own click.

The shell closes the menu on a click outside it.  Several controls in the sidebar take themselves out of the page while the click is still being delivered, so the shell has to judge
the click by where it was made, not by where its target is by then.  The real served page, ``shell.js`` and ``sidebar.js`` run on the tree of ``tests/modal_world.py``.
"""
from __future__ import annotations

import unittest

from tests.modal_world import run_scenario
from tests.test_modal_sheets import BASE

SCENARIO = BASE + r"""
PJ.pending_decisions=1;
ROUTES=common;
boot(['shell.js','sidebar.js']);await sleep(500);
const nav=()=>doc.body.getAttribute('data-nav');
const reopen=()=>{if(nav()!=='open')$('menu-button').click();};
const list=()=>$('nav-project-list');
reopen();out.opened=nav();
$('nav-projects-toggle').click();await sleep(50);      // the list is folded away, and the button shows how many projects have a decision waiting
const figure=Array.from($('nav-projects-badge').children).find(n=>n.className!=='visually-hidden');
figure.click();await sleep(50);
out.figure={nav:nav(),expanded:$('nav-projects-toggle').getAttribute('aria-expanded'),removed:!figure.isConnected};
reopen();
select(list(),'.proj-menu')[0].click();
const rename=btn(list(),'Rename');rename.click();await sleep(50);
out.rename={nav:nav(),removed:!rename.isConnected,editing:!!btn(list(),'Cancel')};
reopen();
const cancel=btn(list(),'Cancel');cancel.click();await sleep(50);
out.cancel={nav:nav(),removed:!cancel.isConnected};
reopen();$('main').click();out.outside=nav();
"""


class SidebarMenuRedrawTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen: dict = {}

    def scenario(self) -> dict:
        if not self.seen:
            self.seen.update(run_scenario(self, "dashboard.html", "/work", SCENARIO))
        return self.seen

    def test_the_decision_figure_on_the_projects_button_opens_the_list_and_keeps_the_menu(self) -> None:
        seen = self.scenario()
        self.assertEqual("open", seen["opened"])
        self.assertEqual({"nav": "open", "expanded": "true", "removed": True}, seen["figure"])

    def test_choosing_rename_keeps_the_menu_open_on_the_name_box(self) -> None:
        self.assertEqual({"nav": "open", "removed": True, "editing": True}, self.scenario()["rename"])

    def test_cancelling_the_rename_keeps_the_menu_open(self) -> None:
        self.assertEqual({"nav": "open", "removed": True}, self.scenario()["cancel"])

    def test_a_click_on_the_page_behind_still_closes_the_menu(self) -> None:
        self.assertEqual("closed", self.scenario()["outside"])


if __name__ == "__main__":
    unittest.main()
