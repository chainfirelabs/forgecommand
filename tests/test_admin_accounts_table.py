"""FC-31.9c (FC-31.9 D4, D5): the Admin page's Accounts table, the masthead's "Create an account" and the one panel a non-administrator sees.

Run under node against the page's own script and the same fake DOM and controller the other Admin page tests use.  The roster carries no email field today, so the Email column
is drawn only where at least one account carries one.  The look (the stacked rows under 40rem, the masthead) was checked in a real browser; see the slice's result record.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.modal_world import TEMPLATES
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


NODE = ADMIN_NODE + r"""
const ROUTES=(overview,session)=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':session||ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview||OVERVIEW});
const may=(w,list)=>{w.ForgeShell.allowed=intent=>list.indexOf(intent)!==-1;return w;};
const kidsOf=(n,tag)=>all(n,x=>x.tag===tag);
const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');
const tableOf=()=>{const t=kidsOf(E('people'),'table')[0];return t?{label:t.attrs['aria-label'],heads:kidsOf(t,'th').filter(h=>h.attrs.scope==='col').map(h=>h.textContent),
  rows:kidsOf(t,'tbody').length?kidsOf(kidsOf(t,'tbody')[0],'tr').map(r=>({name:textOf(kidsOf(r,'th')[0]),labels:kidsOf(r,'td').map(c=>c.attrs['data-label']),cells:kidsOf(r,'td').map(textOf),
    buttons:kidsOf(r,'button').map(b=>b.textContent),pills:all(r,x=>(x.className||'').indexOf('pill')!==-1).length})):[]}:null;};
const PANEL=()=>({shown:!E('denied-panel').hidden,reason:E('denied-reason').textContent,
  sections:E('admin-sections').hidden,token:E('token-panel').hidden,session:E('session-panel').hidden,create:E('people-create').hidden});
"""


class AccountsTableTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_accounts_are_a_table_with_one_row_per_person_its_pill_and_its_actions(self) -> None:
        seen = self.scenario("""
          may(boot(ROUTES()),['admin.account.create']);await sleep(120);
          out.table=tableOf();
        """)
        table = seen["table"]
        self.assertEqual("Accounts", table["label"])
        self.assertEqual(["Name", "Role", "State", "Actions"], table["heads"])                    # (no email on the roster: no Email column)
        self.assertEqual(3, len(table["rows"]))
        alex, reviewer, gone = table["rows"]
        self.assertIn("Alex", alex["name"])
        self.assertIn("The last active administrator", alex["name"])                               # (the per-person lines stay, in the name cell)
        self.assertIn("Devices: alex-phone, alex-reader", alex["name"])
        self.assertEqual(["Role", "State", "Actions"], alex["labels"])
        self.assertGreaterEqual(alex["pills"], 1)
        self.assertIn("Active", alex["cells"][1])
        for button in ("Rename", "Make an operator", "Disable", "Issue a token", "Remove account"):
            self.assertIn(button, alex["buttons"])
        self.assertIn("Make an administrator", reviewer["buttons"])
        self.assertEqual([], gone["buttons"])                                                      # (a removed account offers nothing)
        self.assertIn("Removed", gone["cells"][1])

    def test_the_email_column_appears_only_when_an_account_carries_an_email(self) -> None:
        seen = self.scenario("""
          const rows=JSON.parse(JSON.stringify(OVERVIEW.people));rows[0].email='alex@example.test';
          may(boot(ROUTES(Object.assign({},OVERVIEW,{people:rows}))),[]);await sleep(120);
          out.table=tableOf();
        """)
        self.assertEqual(["Name", "Email", "Role", "State", "Actions"], seen["table"]["heads"])
        first = seen["table"]["rows"][0]
        self.assertEqual(["Email", "Role", "State", "Actions"], first["labels"])
        self.assertEqual("alex@example.test", first["cells"][0])
        self.assertEqual("", seen["table"]["rows"][1]["cells"][0])

    def test_the_masthead_button_needs_an_admin_session_and_the_accounts_tab(self) -> None:
        html = (TEMPLATES / "admin.html").read_text(encoding="utf-8")
        masthead = re.search(r'<div class="masthead">.*?</div>\s*</div>', html, re.S).group(0)
        self.assertIn('id="people-create"', masthead)
        self.assertEqual(1, html.count('id="people-create"'))                                      # (and no longer inside the Accounts card)
        seen = self.scenario("""
          boot(ROUTES());
          out.before=E('people-create').hidden;await sleep(120);
          out.onAccounts=E('people-create').hidden;
          E('atab-projects').click();out.onProjects=E('people-create').hidden;
          E('atab-accounts').click();out.back=E('people-create').hidden;
          const idle=ADMINSESSION({available:true,reason:null,needs_session:true,session:null});
          boot(ROUTES(null,idle));await sleep(120);
          out.noSession=E('people-create').hidden;
        """)
        self.assertTrue(seen["before"])
        self.assertFalse(seen["onAccounts"])
        self.assertTrue(seen["onProjects"])
        self.assertFalse(seen["back"])
        self.assertTrue(seen["noSession"])                                                        # (no admin session: the sections, and so the button, stay hidden)

    def test_the_masthead_button_opens_the_create_sheet_for_the_create_intent(self) -> None:
        seen = self.scenario("""
          boot(ROUTES());await sleep(120);
          E('people-create').click();await sleep(40);
          out.title=said_('admin-sheet-title');out.open=!E('admin-sheet').hidden;
          const named=all(E('admin-fields'),n=>n.tag==='input');if(named[0])named[0].value='Sam';
          E('admin-review').click();await sleep(80);
          out.posts=log.map(c=>c.url+' '+JSON.stringify(c.body));
        """)
        self.assertEqual("Create an account", seen["title"])
        self.assertTrue(seen["open"])
        self.assertTrue(any("admin.account.create" in call for call in seen["posts"]), seen["posts"])

    def test_a_session_that_may_not_use_admin_sees_one_panel_with_the_reason(self) -> None:
        seen = self.scenario("""
          may(boot(ROUTES(null,ADMINSESSION({available:false,reason:'Only an administrator can use the admin page, and team-reviewer is an operator.',session:null}))),['admin.account.create']);
          await sleep(100);out.panel=PANEL();
          may(boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':response(403,{message:'This device may not use the admin page.'})}),[]);
          await sleep(100);out.refused=PANEL();
        """)
        html = (TEMPLATES / "admin.html").read_text(encoding="utf-8")
        self.assertIn('<p id="denied-next">Ask an administrator of this installation.</p>', html)
        self.assertIn('<h2 id="denied-heading">Admin is for administrators</h2>', html)
        for key in ("panel", "refused"):
            found = seen[key]
            self.assertTrue(found["shown"], key)
            self.assertTrue(found["sections"], key)                                                # (no tabs, no cards)
            self.assertTrue(found["token"], key)                                                   # (no token prompt)
            self.assertTrue(found["session"], key)
            self.assertTrue(found["create"], key)
        self.assertIn("Only an administrator can use the admin page", seen["panel"]["reason"])
        self.assertEqual("This device may not use the admin page.", seen["refused"]["reason"])

    def test_no_token_yet_still_shows_the_token_panel_and_not_the_not_an_administrator_panel(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':response(401,{message:'no token'})});await sleep(100);
          out.panel=PANEL();
        """)
        self.assertFalse(seen["panel"]["shown"])
        self.assertFalse(seen["panel"]["token"])
        self.assertTrue(seen["panel"]["sections"])


if __name__ == "__main__":
    unittest.main()
