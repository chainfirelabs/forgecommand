"""R22-API-LISTENER: a post refused by something in front of the controller (a proxy) reads as that, on every page.

The pages read the answer to every post through one reader in theme.js (``window.ForgeAnswer``).  These scenarios load that reader, cut from the real file, into the
same fake pages the other node tests use, and check what the person is told: the address and the status are named, a 4xx says nothing was changed, a 502 says it is
not known, and no page asks for the password or the code again.  The controller's own JSON refusals are shown exactly as before.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.modal_world import TEMPLATES
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_sign_in_pages import PAGE_NODE, node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


READER = r"""
const THEME_SRC=fs.readFileSync(__THEME__,'utf8');
function loadReader(w){const at=THEME_SRC.indexOf('/* R22-API-LISTENER');if(at<0)throw new Error('the shared reader was not found in theme.js');new Function('window',THEME_SRC.slice(at))(w);}
const raw=(status,text)=>({status:status,ok:status>=200&&status<300,headers:{get:()=>null},text:async()=>text,json:async()=>JSON.parse(text)});
const HTML=status=>raw(status,'<html><body><h1>'+status+' Forbidden</h1></body></html>');
const EMPTY=status=>raw(status,'');
""".replace("__THEME__", json.dumps(str(TEMPLATES / "theme.js")))

PAGE_RUN = "  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);\n  return w;"
if PAGE_RUN not in ADMIN_NODE:
    raise AssertionError("the admin harness changed: the reader is loaded just before the page script runs")
ADMIN_WITH_READER = ADMIN_NODE.replace(PAGE_RUN, "  loadReader(w);\n" + PAGE_RUN) + READER

PROXY_403 = "A proxy or other server in front of ForgeCommand probably refused this request. The answer for /api/v1/step-up was status 403, without the usual reply from ForgeCommand. Nothing was changed. Ask whoever runs that server to allow this address."
GATEWAY_502 = ("A proxy or other server in front of ForgeCommand probably answered this request. The answer for /api/v1/step-up was status 502, without the usual reply from ForgeCommand. "
               "The request may have reached ForgeCommand, so it is not known whether anything was changed. Check before you try again.")


class SharedReaderTests(unittest.TestCase):
    def test_only_a_refusal_without_the_controllers_json_is_replaced(self) -> None:
        seen = run_node(self, READER + r"""
(async()=>{const out={};const w={};loadReader(w);const R=w.ForgeAnswer;const POST={method:'POST'};
  const look=async(path,init,response)=>{const a=await R.read(path,init,response);let body;try{body=await a.json();}catch(error){body='unreadable';}return {not:a.notController,flag:R.notController({body:body}),body:body,status:a.status};};
  out.html403=await look('/api/v1/step-up',POST,HTML(403));
  out.empty405=await look('/api/v1/intents',POST,EMPTY(405));
  out.gateway502=await look('/api/v1/step-up',POST,HTML(502));
  out.gateway504=await look('/api/v1/sign-in',POST,EMPTY(504));
  out.proxy429=await look('/api/v1/sign-in',POST,HTML(429));
  out.foreignJson=await look('/api/v1/intents',POST,raw(403,'{"detail":"Forbidden"}'));
  out.arrayJson=await look('/api/v1/intents',POST,raw(400,'[1]'));
  out.query=await look('/api/v1/docs?x=1',POST,HTML(403));
  out.controller=await look('/api/v1/step-up',POST,raw(401,'{"schema_version":"1.0","error":"unauthenticated","message":"That password or code was not accepted."}'));
  out.outcome=await look('/api/v1/intents',POST,raw(422,'{"outcome":"FAILED","message":"It did not run."}'));
  out.docs=await look('/api/v1/docs',POST,raw(422,'{"status":"refused","message":"Refused."}'));
  out.busy=await look('/api/v1/intents',POST,raw(503,'{"schema_version":"1.0","error":"unavailable"}'));
  out.ok=await look('/api/v1/intents',POST,raw(200,'{"outcome":"SUCCEEDED"}'));
  out.read=await look('/api/v1/session',{method:'GET'},HTML(403));
  out.noInit=await look('/api/v1/session',undefined,HTML(403));
  console.log(JSON.stringify(out));process.exit(0);})();""", "theme.js")
        self.assertTrue(seen["html403"]["not"])
        self.assertTrue(seen["html403"]["flag"])
        self.assertEqual(403, seen["html403"]["status"])                                     # (the status is passed on as it came)
        self.assertEqual(PROXY_403, seen["html403"]["body"]["message"])
        self.assertIn("/api/v1/intents was status 405", seen["empty405"]["body"]["message"])
        self.assertIn("Nothing was changed.", seen["empty405"]["body"]["message"])
        self.assertEqual(GATEWAY_502, seen["gateway502"]["body"]["message"])
        self.assertNotIn("Nothing was changed", seen["gateway504"]["body"]["message"])
        self.assertIn("status 504", seen["gateway504"]["body"]["message"])
        self.assertIn("Wait a few minutes, then try again.", seen["proxy429"]["body"]["message"])
        self.assertTrue(seen["foreignJson"]["not"])
        self.assertTrue(seen["arrayJson"]["not"])
        self.assertIn("The answer for /api/v1/docs was status 403", seen["query"]["body"]["message"])   # (the address without its query)
        for name in ("controller", "outcome", "docs", "busy", "ok"):
            self.assertFalse(seen[name]["not"], name)
            self.assertFalse(seen[name]["flag"], name)
        self.assertEqual({"schema_version": "1.0", "error": "unauthenticated", "message": "That password or code was not accepted."}, seen["controller"]["body"])
        self.assertEqual({"outcome": "FAILED", "message": "It did not run."}, seen["outcome"]["body"])
        self.assertIn("Nothing was read.", seen["read"]["body"]["message"])                  # R22-READ-REFUSALS: a refused read is replaced too, in words about reading
        self.assertTrue(seen["read"]["not"])
        self.assertTrue(seen["noInit"]["not"])

    def test_the_reader_draws_nothing_and_every_page_that_posts_loads_it_first(self) -> None:
        source = (TEMPLATES / "theme.js").read_text(encoding="utf-8")
        block = source[source.index("/* R22-API-LISTENER"):]
        for forbidden in ("innerHTML", "document.", "fetch(", "insertAdjacentHTML"):
            self.assertNotIn(forbidden, block, forbidden)
        for page in ("admin", "account", "dashboard", "docs", "environments", "review", "skills", "sign-in", "status", "agent-map"):
            html = (TEMPLATES / (page + ".html")).read_text(encoding="utf-8")
            scripts = [line.strip() for line in html.splitlines() if "<script src=" in line]
            self.assertEqual('<script src="/assets/theme.js"></script>', scripts[0], page)
        for script in ("shell.js", "sign-in.js", "admin.js", "dashboard.js", "review.js", "account.js", "sidebar.js"):
            self.assertIn("ForgeAnswer.read", (TEMPLATES / script).read_text(encoding="utf-8"), script)


class AdminStepUpTests(unittest.TestCase):
    def scenario(self, step_up: str, intent: str = "response(200,{outcome:'SUCCEEDED',result:{session:{active:true}}})") -> dict:
        body = r"""
          let started=false;
          boot({'/api/v1/admin/emergency/state':response(404,{}),
            '/api/v1/session':()=>ADMINSESSION({available:true,reason:null,needs_session:true,session:started?{active:true,idle_seconds_left:900,idle_limit_seconds:900,account:'Alex'}:null}),
            '/api/v1/admin/preview':PREVIEW('Start an admin session',['Admin session: none → active on this device'],{confirm_label:'Start the session',step_up:{purpose:'admin.session.start',target:'session'}}),
            '/api/v1/admin/overview':()=>started?OVERVIEW:response(403,{message:'Start an admin session first'}),
            '/api/v1/step-up':()=>__STEP__,
            '/api/v1/intents':()=>{const answer=__INTENT__;if(answer.status===200)started=true;return answer;}});
          await sleep(80);
          E('session-start').click();await sleep(60);
          E('admin-review').click();await sleep(120);
          field('admin-field-password').value='pw-1';E('admin-confirm').click();await sleep(200);
          const text=id=>E(id)?E(id).textContent:null;
          out.error=text('admin-sheet-error');out.message=text('admin-message');out.confirmDisabled=E('admin-confirm').disabled;
          out.posts=log.filter(c=>c.method==='POST').map(c=>c.url);out.tokenPanel=E('token-panel').hidden;out.held=stores['forgecommand.token']||null;
        """.replace("__STEP__", step_up).replace("__INTENT__", intent)
        return run_node(self, ADMIN_WITH_READER + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def check_not_asked_again(self, words: str) -> None:
        for asked in ("password or code again", "type your password", "Type your password", "was not accepted"):
            self.assertNotIn(asked, words)

    def test_an_html_403_on_the_step_up_names_the_address_and_never_asks_for_the_password_again(self) -> None:
        seen = self.scenario("HTML(403)")
        self.assertEqual(PROXY_403, seen["error"])
        self.check_not_asked_again(seen["error"])
        self.assertEqual("/api/v1/step-up", seen["posts"][-1])
        self.assertNotIn("/api/v1/intents", seen["posts"])                                    # (nothing was sent after the refusal)

    def test_an_empty_refusal_and_a_502_say_what_is_known(self) -> None:
        empty = self.scenario("EMPTY(401)")
        self.assertIn("The answer for /api/v1/step-up was status 401", empty["error"])
        self.assertIn("Nothing was changed.", empty["error"])
        self.check_not_asked_again(empty["error"])
        gateway = self.scenario("HTML(502)")
        self.assertEqual(GATEWAY_502, gateway["error"])
        self.check_not_asked_again(gateway["error"])

    def test_the_controllers_own_refusal_of_the_password_is_unchanged(self) -> None:
        seen = self.scenario("response(401,{schema_version:'1.0',error:'unauthenticated',message:'That password or code was not accepted.'})")
        self.assertEqual("That password or code was not accepted. Nothing was changed, and you are still signed in (an authenticator code works once, so wait for the next one). "
                         "Make sure your authenticator shows the code for ForgeCommand and this device's clock is right. "
                         "Select Review again, then type your password or code again.", seen["error"])
        refused = self.scenario("response(403,{schema_version:'1.0',error:'forbidden',message:'This device may not do that.'})")
        self.assertEqual("This device may not do that. Select Review again, then type your password or code again.", refused["error"])

    def test_a_proxy_401_on_the_intent_keeps_the_session_and_the_token(self) -> None:
        seen = self.scenario("response(200,{step_up:{proof:'p'.repeat(20)}})", "EMPTY(401)")
        self.assertIn("The answer for /api/v1/intents was status 401", seen["error"])
        self.check_not_asked_again(seen["error"])
        self.assertTrue(seen["tokenPanel"])                                                  # (the token form is not shown: the saved token was not refused by the controller)
        self.assertIsNotNone(seen["held"])
        self.assertFalse(seen["confirmDisabled"])


class SignInPageTests(unittest.TestCase):
    def run_page(self, answer: str) -> dict:
        body = r"""
(async()=>{const out={};
  let w=makeWindow();loadReader(w);boot(process.argv[1],w,{'/api/v1/sign-in':()=>__ANSWER__});
  E('sign-in-name').value='Alex';E('sign-in-password').value='purple harbor lantern 47';submit('password-form');await sleep(40);
  out.error=E('sign-in-error').textContent;out.hidden=E('sign-in-error').hidden;out.stored=Object.keys(session).concat(Object.keys(local));
  console.log(JSON.stringify(out));process.exit(0);})();""".replace("__ANSWER__", answer)
        return node(self, PAGE_NODE + READER + body, "sign-in.js")

    def test_an_html_403_on_sign_in_says_a_proxy_refused_it(self) -> None:
        seen = self.run_page("HTML(403)")
        self.assertEqual("A proxy or other server in front of ForgeCommand probably refused this request. The answer for /api/v1/sign-in was status 403, without the usual reply from "
                         "ForgeCommand. Nothing was changed. Ask whoever runs that server to allow this address.", seen["error"])
        self.assertFalse(seen["hidden"])
        self.assertEqual([], seen["stored"])

    def test_a_controller_refusal_and_a_proxy_429_read_as_before(self) -> None:
        refused = self.run_page("response(401,{error:'unauthenticated',message:'The name or the password is not right.'})")
        self.assertEqual("The name or the password is not right.", refused["error"])
        busy = self.run_page("HTML(429)")
        self.assertEqual("Too many sign-in attempts from here; wait a few minutes and try again. The failed attempts may not have been yours, and your password is unchanged.", busy["error"])


PROXY_401 = ("A proxy or other server in front of ForgeCommand probably refused this request. The answer for /api/v1/intents was status 401, without the usual reply from ForgeCommand. "
             "Nothing was changed. Ask whoever runs that server to allow this address.")
SIGNED_OUT_WORDS = ("no longer accepts the saved access token", "Your sign-in ended", "no longer accepts this sign-in", "Enter a new token", "Enter a new one")
PROXY_PAGE = "'<html><body><h1>401 Authorization Required</h1></body></html>'"


def with_reader(boot: str) -> str:
    if "boot(['shell.js'" not in boot:
        raise AssertionError("the sheet harness changed: theme.js is loaded just before shell.js")
    return boot.replace("boot(['shell.js'", "boot(['theme.js','shell.js'")


class ProxyRefusedIntentInASheetTests(unittest.TestCase):
    """A 401 on an intent that is not the controller's JSON is a proxy's answer: the sheet says so, and the saved token stays."""

    CONFIRM = {"bar-sheet": "bar-confirm", "action-sheet (Work)": "sheet-confirm", "direction-sheet": "direction-send", "action-sheet (Review)": "sheet-confirm",
               "map-sheet": "map-sheet-confirm"}

    def send(self, row: dict) -> dict:
        from tests.modal_world import run_scenario
        confirm = self.CONFIRM[row["name"]]
        press = ("const go=$(%s);" % json.dumps(confirm)) if confirm else "const go=select(box,'button').filter(b=>b.textContent!=='Cancel').pop();"
        body = with_reader(row["boot"]) + "\nawait sleep(400);\n" + row["open"] + r"""
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST')return [401,__PAGE__];return inner(url,method,body);};
select(box,'textarea').forEach(t=>{t.value='Look at the tests first.';fire(t,'input',{});});
__PRESS__go.disabled=false;go.click();await sleep(400);
out.text=doc.body.textContent;out.token=store['forgecommand.token']||null;
out.posted=FETCHES.filter(f=>f.method==='POST'&&f.url.startsWith('/api/v1/intents')).length;
""".replace("__PAGE__", PROXY_PAGE).replace("__PRESS__", press)
        return run_scenario(self, row["page"], row["path"], body)

    def test_every_sheet_says_a_proxy_refused_it_and_keeps_the_saved_token(self) -> None:
        from tests.test_modal_sheets import ROWS
        for row in ROWS:
            if row["name"] not in self.CONFIRM:
                continue
            with self.subTest(row["name"]):
                seen = self.send(row)
                self.assertEqual(1, seen["posted"])
                self.assertIn(PROXY_401, seen["text"])
                for words in SIGNED_OUT_WORDS:
                    self.assertNotIn(words, seen["text"])
                self.assertEqual("tok", seen["token"])                                         # (the controller never refused the token, so it is kept)

    def test_the_controllers_own_401_still_closes_the_sheet_as_before(self) -> None:
        from tests.modal_world import run_scenario
        from tests.test_modal_sheets import ROWS
        row = next(row for row in ROWS if row["name"] == "action-sheet (Review)")
        seen = run_scenario(self, row["page"], row["path"], with_reader(row["boot"]) + "\n" + row["open"] + r"""
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST')return [401,{schema_version:'1.0',error:'unauthenticated'}];return inner(url,method,body);};
$('sheet-confirm').click();await sleep(400);out.text=doc.body.textContent;out.closed=!!$('action-sheet').hidden;""")
        self.assertNotIn("A proxy or other server", seen["text"])


WORK_READER = READER + r"""
const READ={};loadReader(READ);
const openRead=async()=>{start(process.argv[1],'/work/__PROJECT__',{ForgeAnswer:READ.ForgeAnswer});await sleep(150);};
const shown=()=>['msg-error','answer-line','answer-note','status','project-status'].filter(id=>ids[id]&&!ids[id].hidden).map(id=>ids[id].textContent).join(' | ');
const panelShown=()=>!!(ids['token-panel']&&!ids['token-panel'].hidden);
"""


class ProxyRefusedOnTheWorkPageTests(unittest.TestCase):
    """The Work page's message box, its answer to a question and its file upload: a proxy's 401 is said as that, and no new token is asked for."""

    def check(self, seen: dict, path: str = "/api/v1/intents") -> None:
        self.assertIn("The answer for " + path + " was status 401", seen["words"])
        self.assertIn("Nothing was changed.", seen["words"])
        for words in SIGNED_OUT_WORDS:
            self.assertNotIn(words, seen["words"])
        self.assertFalse(seen["panel"], "the token form is not shown for a proxy's refusal")

    def test_a_queued_message_refused_by_a_proxy(self) -> None:
        from tests.test_message_attachments_page import BOOT, UPLOADS
        seen = run_work(self, BOOT + UPLOADS + WORK_READER + r"""
(async()=>{
 await openRead();world.intentStatus=401;world.intentBody=__PAGE__;
 type('Please look at the tests.');fire(ids['composer'],'submit',{});await sleep(200);
 console.log(JSON.stringify({words:shown(),panel:panelShown(),box:ids['msg-text'].value}));process.exit(0);})();
""".replace("__PAGE__", PROXY_PAGE))
        self.check(seen)
        self.assertEqual("Please look at the tests.", seen["box"])

    def test_an_upload_refused_by_a_proxy(self) -> None:
        from tests.test_message_attachments_page import BOOT, UPLOADS
        seen = run_work(self, BOOT + UPLOADS + WORK_READER + r"""
(async()=>{
 await openRead();
 pick('msg-file-input',[file('notes.md',10)]);await sleep(5);
 FakeXHR.sent[0].respond(401,__PAGE__);await sleep(30);
 console.log(JSON.stringify({words:chipText().join(' | '),panel:panelShown()}));process.exit(0);})();
""".replace("__PAGE__", PROXY_PAGE))
        self.check(seen, "/api/v1/documents")

    def test_an_answer_to_a_question_refused_by_a_proxy(self) -> None:
        from tests.test_answer_from_chat import CHAT, EXTRA, ROLES
        seen = run_work(self, EXTRA + ROLES + CHAT + WORK_READER + r"""
(async()=>{
 open([ask(5)]);as('collaborator');await openRead();await sleep(60);
 world.intentStatus=401;world.intentBody=__PAGE__;
 await send('My answer');
 console.log(JSON.stringify({words:shown(),panel:panelShown(),box:ids['msg-text'].value}));process.exit(0);})();
""".replace("__PAGE__", PROXY_PAGE))
        self.check(seen)
        self.assertEqual("My answer", seen["box"])


def run_work(case: unittest.TestCase, scenario: str) -> dict:
    from tests.work_page_world import run_scenario
    return run_scenario(case, scenario)


class TaskRefusalLinkTests(unittest.TestCase):
    """R24-TASK-LINKS (ECO-D-244): an administrator's refusal carries ``task_refusal``; every page that shows a refusal draws the fix line and a link to the task details under it.

    The answer of anyone else has no ``task_refusal``, and the page shows exactly what it showed before."""

    PAGES = ("action-sheet (Work)", "direction-sheet", "action-sheet (Review)", "map-sheet")
    FIX = "Check this task's current state, then send the request again if you still want it."

    def refused(self, name: str, refusal: str) -> dict:
        from tests.modal_world import run_scenario
        from tests.test_modal_sheets import ROWS
        row = next(row for row in ROWS if row["name"] == name)
        confirm = {"action-sheet (Work)": "sheet-confirm", "direction-sheet": "direction-send", "action-sheet (Review)": "sheet-confirm", "map-sheet": "map-sheet-confirm"}[name]
        body = row["boot"] + "\nawait sleep(400);\n" + row["open"] + r"""
const inner=ROUTES;ROUTES=async(url,method,body)=>{if(url.startsWith('/api/v1/intents')&&method==='POST')return [409,{message:'The task changed state.'__REFUSAL__}];return inner(url,method,body);};
select(box,'textarea').forEach(t=>{t.value='Look at the tests first.';fire(t,'input',{});});
const go=$(__CONFIRM__);go.disabled=false;go.click();await sleep(400);
const links=select(doc.body,'a').filter(a=>String(a.getAttribute('href')||'').startsWith('/status#task='));
out.links=links.map(a=>({href:a.getAttribute('href'),text:a.textContent,aria:a.getAttribute('aria-label'),holder:a.parentNode.parentNode.textContent}));
out.text=doc.body.textContent;
""".replace("__REFUSAL__", refusal).replace("__CONFIRM__", json.dumps(confirm))
        return run_scenario(self, row["page"], row["path"], body)

    def test_an_administrators_refusal_shows_the_fix_line_and_a_link_to_the_task(self) -> None:
        refusal = ",task_refusal:{task_id:'T-a:b.1',what_to_do:%s}" % json.dumps(self.FIX)
        for name in self.PAGES:
            with self.subTest(name):
                seen = self.refused(name, refusal)
                self.assertEqual(1, len(seen["links"]))
                link = seen["links"][0]
                self.assertEqual("/status#task=T-a%3Ab.1", link["href"])
                self.assertEqual("Open this task's details", link["text"])
                self.assertIn("T-a:b.1", link["aria"])
                self.assertIn("The task changed state.", link["holder"])
                self.assertIn(self.FIX, link["holder"])

    def test_a_reader_without_task_refusal_sees_what_they_saw_before(self) -> None:
        for name in self.PAGES:
            with self.subTest(name):
                seen = self.refused(name, "")
                self.assertEqual([], seen["links"])
                self.assertIn("The task changed state.", seen["text"])
                self.assertNotIn("Open this task's details", seen["text"])

    def test_an_id_the_status_page_would_not_open_or_a_field_that_is_not_text_draws_nothing(self) -> None:
        for bad in ("{task_id:'../x',what_to_do:'Do it.'}", "{task_id:'T-1',what_to_do:''}", "{task_id:7,what_to_do:'Do it.'}", "'T-1'"):
            seen = self.refused("action-sheet (Work)", ",task_refusal:" + bad)
            self.assertEqual([], seen["links"], bad)
            self.assertNotIn("Do it.", seen["text"], bad)


class TaskSentenceLinkTests(unittest.TestCase):
    """R24-TASK-LINKS (ECO-D-247): ``ForgeShell.drawTaskSentence`` links the "(id)" in a timeline sentence for a reader who may use Admin, and draws plain text for everyone else."""

    SENTENCE = "Stopped work on the task (T-a:b.1) at the request of Ada."

    def drawn(self, boot: str, sentence: str, task_id: str) -> dict:
        admin = "admin.js" in boot
        from tests.modal_world import run_scenario
        body = boot + "\nconst holder=doc.createElement('p');doc.body.appendChild(holder);" \
            "win.ForgeShell.drawTaskSentence(holder,%s,%s);" % (json.dumps(sentence), json.dumps(task_id)) + r"""
const links=select(holder,'a');
out.text=holder.textContent;
out.links=links.map(a=>({href:a.getAttribute('href'),text:a.textContent,aria:a.getAttribute('aria-label'),cls:a.getAttribute('class')}));
out.spans=select(holder,'span').map(s=>({text:s.textContent,cls:s.getAttribute('class')}));
"""
        return run_scenario(self, "admin.html" if admin else "dashboard.html", "/admin" if admin else "/work", body)

    def test_an_administrator_gets_a_link_with_the_encoded_href_and_the_sentence_is_unchanged(self) -> None:
        from tests.test_modal_sheets import ADMIN
        seen = self.drawn(ADMIN, self.SENTENCE, "T-a:b.1")
        self.assertEqual(self.SENTENCE, seen["text"])
        self.assertEqual(1, len(seen["links"]))
        self.assertEqual("/status#task=T-a%3Ab.1", seen["links"][0]["href"])
        self.assertEqual("T-a:b.1", seen["links"][0]["text"])
        self.assertIn("T-a:b.1", seen["links"][0]["aria"])

    def test_the_linked_id_carries_the_class_that_keeps_it_on_one_line(self) -> None:
        from tests.test_modal_sheets import ADMIN
        seen = self.drawn(ADMIN, self.SENTENCE, "T-a:b.1")
        self.assertIn("task-id", seen["links"][0]["cls"].split())

    def test_the_rule_for_that_class_is_in_the_shared_css(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("a.work-link.task-id,span.task-id{white-space:nowrap}", css)
        self.assertIn("@media (max-width:39.99rem){a.work-link.task-id,span.task-id{white-space:normal;word-break:break-all}}", css)      # (a phone is too narrow for a whole long id: there it may break anywhere instead of scrolling sideways)

    def test_a_reader_who_may_not_use_admin_gets_plain_text(self) -> None:
        from tests.test_modal_sheets import BAR
        seen = self.drawn(BAR, self.SENTENCE, "T-a:b.1")
        self.assertEqual(self.SENTENCE, seen["text"])
        self.assertEqual([], seen["links"])
        self.assertEqual([{"text": "T-a:b.1", "cls": "task-id"}], seen["spans"])

    def test_an_id_that_fails_the_pattern_gets_plain_text_even_for_an_administrator(self) -> None:
        from tests.test_modal_sheets import ADMIN
        for bad in ("../x", "", "a b"):
            sentence = "Stopped work on the task (%s) at the request of Ada." % bad
            seen = self.drawn(ADMIN, sentence, bad)
            self.assertEqual(sentence, seen["text"], bad)
            self.assertEqual([], seen["links"], bad)
        seen = self.drawn(ADMIN, self.SENTENCE, "T-other")
        self.assertEqual([], seen["links"])


if __name__ == "__main__":
    unittest.main()
