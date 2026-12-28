"""R22-READ-REFUSALS (row 73): a read refused by something in front of the controller (a proxy) reads as that, on every page.

A refused read that did not come from the controller names the address, never says the sign-in ended, never asks for a token and never leaves for the sign-in page.
The controller's own refusals do what they did before.  The real served pages and their real scripts, ``theme.js`` included, run on the small DOM of ``tests/modal_world.py``.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.modal_world import run_scenario
from tests.test_admin_pages import run_node
from tests.test_modal_sheets import BASE
from tests.test_post_refusal_scenarios import READER


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PROXY = "A proxy or other server in front of ForgeCommand probably refused this request."
SIGNED_OUT_WORDS = ("Your sign-in ended", "Sign in to see", "Sign in with an access token", "refused the saved access token", "no longer accepts the saved access token",
                    "needs an access token", "does not have the read scope", "not allowed to read", "This page is for operators", "Sign in again")


def words_for(path: str, status: int = 401) -> str:
    return (PROXY + " The answer for " + path + " was status " + str(status) + ", without the usual reply from ForgeCommand. "
            "Nothing was read. Ask whoever runs that server to allow this address.")


PAGES = {
    "skills": ("skills.html", "/skills", ["skills.js"]),
    "status": ("status.html", "/status", ["fleet.js", "status.js"]),
    "admin": ("admin.html", "/admin", ["fleet.js", "admin.js"]),
    "work": ("dashboard.html", "/work", ["dashboard.js"]),
    "review": ("review.html", "/review/rq-0123456789abcdef", ["review.js"]),
    "map": ("agent-map.html", "/agent-map", ["agent-map.js"]),
    "docs": ("docs.html", "/docs", ["docs.js"]),
    "environments": ("environments.html", "/environments", ["environments.js"]),
    "account": ("account.html", "/account", ["account.js"]),
}

# what a text node shows when no element above it is hidden
VISIBLE = r"""
const visible=node=>{if(!node||node.hidden||node.tag==='script'||node.tag==='style')return '';if(node.tag==='#text')return node.textContent;const kids=node.kids||[];return kids.length?kids.map(visible).join(' '):(node.textContent||'');};
"""


class ReadRefusalPages(unittest.TestCase):
    def open(self, name: str, refused: list[str], status: int, answer: str) -> dict:
        page, path, scripts = PAGES[name]
        scenario = BASE + VISIBLE + r"""
ROUTES=(url,method,body)=>{
  if(method==='GET'&&__REFUSED__.some(start=>url.startsWith(start)))return [__STATUS__,__ANSWER__];
  if(url.startsWith('/api/v1/session'))return [200,Object.assign(SESSION(ACTIONS),{admin_page:{available:true,session:{active:true}}})];
  return common(url,method,body)||[404,{schema_version:'1.0',error:'not_found'}];};
const moved=[];win.location.replace=to=>moved.push(to);store['forgecommand.token']='fcs1.abc';
boot(__SCRIPTS__);await sleep(700);
out.text=visible(doc.body);out.token=store['forgecommand.token']||null;out.moved=moved;
out.veiled=doc.documentElement.getAttribute('data-refused')!==null;
out.panel=$('token-panel')?!$('token-panel').hidden:null;out.denied=$('denied-panel')?!$('denied-panel').hidden:null;
out.signInFree=win.ForgeShell.signInFree();out.signedIn=win.ForgeShell.signedIn();
out.all=doc.body.textContent;out.capacity=$('capacity')?$('capacity').textContent:null;
"""
        for mark, value in (("__REFUSED__", repr(refused)), ("__STATUS__", str(status)), ("__ANSWER__", answer),
                            ("__SCRIPTS__", repr(["theme.js", "shell.js", "sidebar.js", *scripts]))):
            scenario = scenario.replace(mark, value)
        return run_scenario(self, page, path, scenario)

    def proxy(self, name: str, refused: list[str], status: int = 401) -> dict:
        return self.open(name, refused, status, "'<html><body><h1>Authorization Required</h1></body></html>'")

    def controller(self, name: str, refused: list[str], status: int = 401, error: str = "unauthenticated") -> dict:
        return self.open(name, refused, status, "{schema_version:'1.0',error:'%s'}" % error)

    def check_proxy(self, seen: dict, path: str, status: int = 401, where: str = "text") -> None:
        self.assertIn(words_for(path, status), seen[where])
        for words in SIGNED_OUT_WORDS:
            self.assertNotIn(words, seen["text"])
        self.assertEqual("fcs1.abc", seen["token"])                      # (the controller never refused the credential, so it is kept)
        self.assertEqual([], seen["moved"])                              # (no trip to the sign-in page)
        self.assertFalse(seen["veiled"])
        self.assertFalse(seen["panel"])
        self.assertFalse(seen["denied"])
        self.assertNotEqual(False, seen["signedIn"])
        self.assertFalse(seen["signInFree"])

    def test_skills_a_proxy_401_on_the_registry_read(self) -> None:
        self.check_proxy(self.proxy("skills", ["/api/v1/skills/registry"]), "/api/v1/skills/registry")

    def test_skills_the_controllers_own_401_asks_for_a_sign_in_as_before(self) -> None:
        seen = self.controller("skills", ["/api/v1/skills/registry"])
        self.assertIn("Sign in to see the skills and tools.", seen["text"])
        self.assertTrue(seen["panel"])
        self.assertNotIn(PROXY, seen["text"])

    def test_status_a_proxy_401_on_a_card_read_and_on_the_snapshot(self) -> None:
        self.check_proxy(self.proxy("status", ["/api/v1/capacity"]), "/api/v1/capacity", where="capacity")      # (its card is folded on this screen, so the card's own text is read)
        self.check_proxy(self.proxy("status", ["/api/v1/dashboard"]), "/api/v1/dashboard")

    def test_status_the_controllers_own_401_asks_for_a_token_as_before(self) -> None:
        seen = self.controller("status", ["/api/v1/capacity"])
        self.assertIn("This controller refused the saved access token", seen["text"])
        self.assertTrue(seen["panel"])
        self.assertNotIn(PROXY, seen["text"])

    def test_admin_a_proxy_401_and_403_on_the_overview_read(self) -> None:
        for status in (401, 403):
            with self.subTest(status):
                self.check_proxy(self.proxy("admin", ["/api/v1/admin/overview"], status), "/api/v1/admin/overview", status)

    def test_admin_the_controllers_own_401_asks_for_a_token_as_before(self) -> None:
        seen = self.controller("admin", ["/api/v1/admin/overview"])
        self.assertTrue(seen["panel"])
        self.assertNotIn(PROXY, seen["text"])

    def test_every_page_with_every_read_refused_by_a_proxy(self) -> None:
        for name in PAGES:
            for status in (401, 403, 404):
                with self.subTest(page=name, status=status):
                    seen = self.proxy(name, ["/api/"], status)
                    self.assertIn("without the usual reply from ForgeCommand", seen["text"])
                    for words in SIGNED_OUT_WORDS:
                        self.assertNotIn(words, seen["text"])
                    self.assertEqual("fcs1.abc", seen["token"])
                    self.assertEqual([], seen["moved"])
                    self.assertFalse(seen["veiled"])
                    self.assertFalse(seen["panel"])
                    self.assertFalse(seen["denied"])
                    self.assertNotEqual(False, seen["signedIn"])
                    self.assertFalse(seen["signInFree"])

    def test_the_controllers_own_401_on_every_read_still_goes_to_sign_in(self) -> None:
        for name in PAGES:
            with self.subTest(name):
                seen = self.controller(name, ["/api/"])
                self.assertTrue(seen["moved"] and seen["moved"][0].startswith("/sign-in?next="), seen["moved"])
                self.assertIsNone(seen["token"])
                self.assertNotIn(PROXY, seen["text"])


class ReaderOnReads(unittest.TestCase):
    def test_what_a_refused_read_is_taken_for(self) -> None:
        seen = run_node(self, READER + r"""
(async()=>{const out={};const w={};loadReader(w);const R=w.ForgeAnswer;
  const ours=(status,text)=>Object.assign(raw(status,text),{headers:{get:name=>name==='X-ForgeCommand-Data-Boundary'?'private-network':null}});
  const look=async(response,init)=>{const a=await R.read('/api/v1/session?x=1',init,response);let body;try{body=await a.json();}catch(error){body='unreadable';}return {not:a.notController,status:a.status,body:body};};
  out.proxy=await look(HTML(401));
  out.noInit=await look(HTML(403),undefined);
  out.controller=await look(raw(401,'{"schema_version":"1.0","error":"unauthenticated"}'));
  out.empty405=await look(ours(405,''),{method:'GET'});
  out.bare405=await look(EMPTY(405));
  out.headerPage=await look(ours(403,'<html>no</html>'));
  out.busy=await look(HTML(429));
  out.gateway=await look(HTML(502));
  out.ok=await look(raw(200,'<html>page</html>'));
  out.none=await look(EMPTY(204));
  out.postEmpty=await look(ours(405,''),{method:'POST'});
  console.log(JSON.stringify(out));process.exit(0);})();""", "theme.js")
        for name in ("proxy", "noInit", "bare405", "headerPage", "busy", "gateway", "postEmpty"):
            self.assertTrue(seen[name]["not"], name)
        for name in ("controller", "empty405", "ok", "none"):
            self.assertFalse(seen[name]["not"], name)
        self.assertEqual(words_for("/api/v1/session"), seen["proxy"]["body"]["message"])
        self.assertEqual("unreadable", seen["empty405"]["body"])           # (the controller's own empty 405 is passed on as it came)
        self.assertEqual("unreadable", seen["ok"]["body"])                 # (a 2xx is never relabelled)
        self.assertTrue(seen["busy"]["body"]["message"].endswith("Wait a few minutes, then try again."))
        self.assertTrue(seen["gateway"]["body"]["message"].endswith("It could not be read. Try again."))
        self.assertIn("probably answered this request", seen["gateway"]["body"]["message"])
        for name in ("busy", "gateway", "proxy"):
            self.assertNotIn("changed", seen[name]["body"]["message"])     # (a read says nothing about changes)
        self.assertIn("Nothing was changed.", seen["postEmpty"]["body"]["message"])


if __name__ == "__main__":
    unittest.main()
