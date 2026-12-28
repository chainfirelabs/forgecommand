"""R22-API-LISTENER: more posts refused by a proxy in front of ForgeCommand (the Status sheets, the sidebar, docs, Admin and Skills).

Each scenario loads the shared reader from theme.js into the page's own fake world.  A 401 that is not the controller's JSON is a proxy's answer: the page shows the
shared proxy words and keeps the saved token.  One case on each page sends the controller's own 401 instead and checks that the page reads it as before.

The Status page draws its folded cards with ForgeCards from theme.js.  A card stays open across a redraw only when it was opened through its toggle, so these
scenarios open the cards by clicking the toggles (the older Status boot sets ``hidden`` by hand, which is enough only without theme.js).
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from tests import fast_fixtures, modal_world
from tests.test_admin_pages import run_node
from tests.test_post_refusal_scenarios import ADMIN_WITH_READER, PROXY_401, SIGNED_OUT_WORDS, with_reader
from tests.test_post_refusal_step_up import LENIENT_DOM, PROXY_PAGE, patched, proxy_words, run_page


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


OWN_401 = "[401,{schema_version:'1.0',error:'unauthenticated',message:'Not signed in.'}]"
OPEN_CARDS = r"""
for(const toggle of select(doc.body,'.card-toggle')){if(toggle.getAttribute('aria-expanded')!=='true'&&!toggle._blocked())toggle.click();}
await sleep(150);
"""
SEND = r"""
const inner=ROUTES;ROUTES=(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&!url.startsWith('/api/v1/intents/precondition')&&method==='POST')return __ANSWER__;return inner(url,method,body);};
select(box,'textarea').forEach(t=>{t.value='Look at the tests first.';fire(t,'input',{});});
select(box,'input').filter(i=>i.type!=='checkbox'&&i.type!=='radio'&&i.type!=='hidden').forEach(i=>{i.value='Project 1';fire(i,'input',{});});
const go=__PRESS__;
out.found=!!go;if(go){go.disabled=false;go.click();await sleep(400);}
out.text=doc.body.textContent;out.token=store['forgecommand.token']||null;
out.posted=FETCHES.filter(f=>f.method==='POST'&&f.url==='/api/v1/intents').length;
"""
LAST_BUTTON = "select(box,'button').filter(b=>b.textContent!=='Cancel'&&!b._blocked()).pop()"


def sheet_rows(names: tuple) -> list:
    from tests.test_modal_sheets import ROWS
    return [row for row in ROWS if row["name"] in names]


def run_sheet_page(case: unittest.TestCase, page: str, path: str, scenario: str) -> dict:
    """The served page with the modal-sheet boots, which declare their own constants: only the proxy's page is added."""
    with mock.patch.object(modal_world, "DOM", LENIENT_DOM):
        return modal_world.run_scenario(case, page, path, "const PROXY=" + json.dumps(PROXY_PAGE) + ";\n" + scenario)


def send_in_sheet(case: unittest.TestCase, row: dict, answer: str, press: str = LAST_BUTTON, before_open: str = "") -> dict:
    body = (with_reader(row["boot"]) + "\nawait sleep(300);\n" + before_open + row["open"] + "\n"
            + SEND.replace("__ANSWER__", answer).replace("__PRESS__", press))
    seen = run_sheet_page(case, row["page"], row["path"], body)
    case.assertTrue(seen["found"], "no confirm button in " + row["name"])
    return seen


class StatusSheetTests(unittest.TestCase):
    """fleet.js (the Requalify sheet) and status.js (the job lists sheet and the qualify sheet) on the Status page."""

    # (the job lists sheet sends only after its preview: Review first, then Confirm)
    CONFIRM = {"rq-sheet": "$('rq-confirm')", "qualify sheet": LAST_BUTTON,
               "jobs-sheet": "await (async()=>{if(!$('jobs-review').hidden){$('jobs-review').click();await sleep(250);}return $('jobs-confirm');})()"}

    def play(self, row: dict, answer: str) -> dict:
        return send_in_sheet(self, row, answer, self.CONFIRM[row["name"]], OPEN_CARDS)

    def test_a_proxy_401_in_each_status_sheet_shows_the_proxy_words_and_keeps_the_token(self) -> None:
        for row in sheet_rows(tuple(self.CONFIRM)):
            with self.subTest(row["name"]):
                seen = self.play(row, "[401,PROXY]")
                self.assertEqual(1, seen["posted"])
                self.assertIn(PROXY_401, seen["text"])
                for words in SIGNED_OUT_WORDS:
                    self.assertNotIn(words, seen["text"])
                self.assertEqual("tok", seen["token"])

    def test_the_controllers_own_401_still_asks_for_a_new_token(self) -> None:
        for row in sheet_rows(tuple(self.CONFIRM)):
            with self.subTest(row["name"]):
                seen = self.play(row, OWN_401)
                self.assertEqual(1, seen["posted"])
                self.assertIn("This controller no longer accepts the saved access token. Enter a new one on the page.", seen["text"])
                self.assertNotIn("A proxy or other server", seen["text"])


class SidebarProjectSheetTests(unittest.TestCase):
    """sidebar.js: the project sheet (Archive), sent through the sidebar's own post."""

    def test_a_proxy_401_shows_the_proxy_words_and_keeps_the_token(self) -> None:
        seen = send_in_sheet(self, sheet_rows(("proj-sheet",))[0], "[401,PROXY]")
        self.assertEqual(1, seen["posted"])
        self.assertIn(PROXY_401, seen["text"])
        self.assertNotIn("Your sign-in ended or is not accepted", seen["text"])
        self.assertEqual("tok", seen["token"])

    def test_the_controllers_own_401_still_says_the_sign_in_ended(self) -> None:
        seen = send_in_sheet(self, sheet_rows(("proj-sheet",))[0], OWN_401)
        self.assertIn("Your sign-in ended or is not accepted. Sign in again; nothing was changed.", seen["text"])
        self.assertNotIn("A proxy or other server", seen["text"])


class DocsSyncTests(unittest.TestCase):
    """docs.js: Sync (docs.sync), sent as an intent."""

    SCENARIO = r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{precondition_digest:D,facts:{}}];
  if(url.startsWith('/api/v1/intents')&&method==='POST')return __ANSWER__;
  if(url.startsWith('/api/v1/docs-sync/last'))return [200,{}];
  if(url.startsWith('/api/v1/docs'))return [200,{docs:[]}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['docs.sync','docs.add'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','docs.js']);await sleep(500);
const sync=$('docs-sync');out.offered=!!sync&&!sync._blocked();
if(out.offered){sync.click();await sleep(300);out.note=$('docs-sync-note').textContent;}
out.token=store['forgecommand.token']||null;
"""

    def play(self, answer: str) -> dict:
        seen = run_page(self, "docs.html", "/docs", self.SCENARIO.replace("__ANSWER__", answer))
        self.assertTrue(seen["offered"], "the Sync button was not offered")
        return seen

    def test_a_proxy_401_on_sync_shows_the_proxy_words_and_does_not_blame_the_sign_in(self) -> None:
        seen = self.play("[401,PROXY]")
        self.assertEqual(PROXY_401, seen["note"])
        self.assertEqual("tok", seen["token"])

    def test_the_controllers_own_401_on_sync_still_says_the_sign_in_may_not_sync(self) -> None:
        seen = self.play(OWN_401)
        self.assertEqual("The sync was not allowed for this sign-in, so nothing was loaded. Sign in again or ask an administrator.", seen["note"])


class AdminConnectFlowTests(unittest.TestCase):
    """admin.js 631: a step of Connect an assistant, refused on its post."""

    def scenario(self, body: str) -> dict:
        from tests.test_ak2b_connect_sheet import CODE, SENTINEL, WORLD, WORLD_FIX
        from tests.test_key_admin_page import KEYS
        world = patched(WORLD, "const answer=intentAnswer(body);",
                        "const answer=W.proxy?HTML(401):(W.own?response(401,{schema_version:'1.0',error:'unauthenticated',message:'Not signed in.'}):intentAnswer(body));")
        prelude = (ADMIN_WITH_READER + KEYS + WORLD_FIX + world.replace("__SENTINEL__", SENTINEL).replace("__CODE__", CODE))
        return run_node(self, prelude + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    STEPS = """
      await opened();fill();await review();__SET__await confirmNow(300);
      out.text=bodyText();out.steps=steps();out.token=stores['forgecommand.token']||null;out.panel=E('token-panel').hidden;
    """

    def test_a_proxy_401_on_a_step_shows_the_proxy_words_and_keeps_the_sign_in(self) -> None:
        seen = self.scenario(self.STEPS.replace("__SET__", "W.proxy=true;"))
        self.assertEqual(["admin.keys.add"], seen["steps"])
        self.assertIn("The answer for /api/v1/intents was status 401", seen["text"])
        self.assertIn("Nothing was changed.", seen["text"])
        self.assertNotIn("no longer accepts this sign-in", seen["text"])
        self.assertIsNotNone(seen["token"])
        self.assertTrue(seen["panel"])

    def test_the_controllers_own_401_on_a_step_still_says_sign_in_again(self) -> None:
        seen = self.scenario(self.STEPS.replace("__SET__", "W.own=true;"))
        self.assertIn("The controller no longer accepts this sign-in. Sign in again, then open Connect an assistant to continue.", seen["text"])
        self.assertNotIn("A proxy or other server", seen["text"])


class AdminPostedPreviewTests(unittest.TestCase):
    """admin.js 2882: a preview sent by POST (the Checks card) refused by a proxy; the session is read again only after the controller's own refusal."""

    def scenario(self, preview: str) -> dict:
        from tests.test_checks_card_page import CARD
        from tests.test_policy_admin_page import SECTIONS
        body = r"""
          boot(ROUTE({'/api/v1/admin/preview':()=>__PREVIEW__}));await sleep(120);
          await click('Remove');const before=log.filter(c=>c.url.startsWith('/api/v1/session')).length;
          E('admin-review').click();await sleep(200);
          out.error=said_('admin-sheet-error');out.sessionReads=log.filter(c=>c.url.startsWith('/api/v1/session')).length-before;
          out.posted=posted().length;out.token=stores['forgecommand.token']||null;out.panel=E('token-panel').hidden;
        """.replace("__PREVIEW__", preview)
        return run_node(self, ADMIN_WITH_READER + SECTIONS + CARD + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_a_proxy_401_on_the_preview_shows_the_proxy_words_and_does_not_read_the_session_again(self) -> None:
        seen = self.scenario("HTML(401)")
        self.assertEqual(1, seen["posted"])
        self.assertEqual(proxy_words("/api/v1/admin/preview", 401), seen["error"])
        self.assertEqual(0, seen["sessionReads"])
        self.assertIsNotNone(seen["token"])
        self.assertTrue(seen["panel"])

    def test_the_controllers_own_401_on_the_preview_still_reads_the_session_again(self) -> None:
        seen = self.scenario("response(401,{schema_version:'1.0',error:'unauthenticated',message:'Not signed in.'})")
        self.assertNotIn("A proxy or other server", seen["error"])
        self.assertGreaterEqual(seen["sessionReads"], 1)


class SkillsPreviewTests(unittest.TestCase):
    """skills.js: the previews are reads (GET), and the controller's own 401 on one reads as before."""

    def test_the_preview_is_a_read_and_the_controllers_own_401_still_says_the_sign_in_ended(self) -> None:
        row = sheet_rows(("confirm-sheet",))[0]
        scenario = with_reader(row["boot"]) + r"""
await sleep(300);
const inner=ROUTES;ROUTES=(url,method,body)=>{if(url.startsWith('/api/v1/admin/preview'))return __ANSWER__;return inner(url,method,body);};
$('conn-id').value='example-tool';$('conn-name').value='Example tool';$('conn-url').value='https://example.test/mcp';fire($('connection-form'),'submit',{});await sleep(200);
out.state=$('state')?$('state').textContent:null;out.methods=FETCHES.filter(f=>f.url.startsWith('/api/v1/admin/preview')).map(f=>f.method);
""".replace("__ANSWER__", OWN_401)
        seen = run_sheet_page(self, row["page"], row["path"], scenario)
        self.assertEqual(["GET"], seen["methods"])
        self.assertEqual("Your sign-in ended. Sign in again.", seen["state"])


if __name__ == "__main__":
    unittest.main()
