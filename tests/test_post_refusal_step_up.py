"""R22-API-LISTENER: a step-up, a sign-out or a docs upload refused by a proxy in front of ForgeCommand.

A proxy that refuses a post answers with its own page, not with the controller's JSON.  These scenarios run the pages with the shared reader from theme.js and check what the
person sees: the address and the status, no request to type the password or the code again, no "sign in again", and the saved token kept.  For each page one case sends the
controller's own JSON refusal instead and checks that it still reads as before.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

from tests import fast_fixtures, modal_world
from tests.modal_world import TEMPLATES, run_scenario
from tests.test_post_refusal_scenarios import READER
from tests.test_request_pages import FAKE_DOM
from tests import test_px1g_review_page as review_world
from tests import test_skills_page as skills_world


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PROXY_PAGE = "<html><body><h1>401 Authorization Required</h1></body></html>"
ASKED_AGAIN = ("was not accepted", "type your password", "Type your password", "password or code again", "Sign in again", "sign in again", "Your sign-in ended")


def proxy_words(path: str, status: int) -> str:
    return ("A proxy or other server in front of ForgeCommand probably refused this request. The answer for " + path + " was status " + str(status)
            + ", without the usual reply from ForgeCommand. Nothing was changed. Ask whoever runs that server to allow this address.")


def patched(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise AssertionError("the harness changed; this text is no longer found once: " + old)
    return source.replace(old, new)


# ---------------------------------------------------------------------------------------------------------------- the served pages (modal_world), theme.js loaded first
# The fake fetch turns [status, body] into an answer whose text is JSON.stringify(body).  A string body therefore reads as a JSON string, which is not the controller's
# JSON, so the shared reader treats it as a proxy page.  A docs upload sends Markdown, not JSON, so its request body is kept as text here.
LENIENT_DOM = patched(modal_world.DOM, "options&&options.body?JSON.parse(options.body):null",
                      "options&&options.body?(()=>{try{return JSON.parse(options.body);}catch(error){return options.body;}})():null")

COMMON = r"""
const D='d'.repeat(64);const PROXY=%s;
const assigned=[];win.location.assign=u=>{assigned.push(u);};
const pageText=()=>doc.body.textContent;
const ACCOUNT_FACTORS={password:{set:true},authenticator:'none'};
const SIGNED_IN=()=>Object.assign(SESSION([]),{sign_in:{kind:'password'}});      // (a sign-out button is shown only to a person signed in with a password or an identity provider)
""" % json.dumps(PROXY_PAGE)


def run_page(case: unittest.TestCase, page: str, path: str, scenario: str) -> dict:
    with mock.patch.object(modal_world, "DOM", LENIENT_DOM):
        return run_scenario(case, page, path, COMMON + scenario)


class SignOutTests(unittest.TestCase):
    ACCOUNT = r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/sign-out'))return __ANSWER__;
  if(url.startsWith('/api/v1/session'))return [200,SIGNED_IN()];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada',role:'operator',state:'active',username:'ada'},sign_in:{kind:'password'},sessions:[{this_one:true,device:'This',method:'password'}]}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','account.js']);await sleep(400);
$('sign-out').click();await sleep(200);
out.text=pageText();out.token=store['forgecommand.token']||null;out.assigned=assigned;
"""
    SIDEBAR = r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/sign-out'))return __ANSWER__;
  if(url.startsWith('/api/v1/session'))return [200,SIGNED_IN()];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js']);await sleep(300);
$('nav-sign-out').click();await sleep(200);
out.text=pageText();out.token=store['forgecommand.token']||null;out.assigned=assigned;
"""

    def account(self, answer: str) -> dict:
        return run_page(self, "account.html", "/account", self.ACCOUNT.replace("__ANSWER__", answer))

    def sidebar(self, answer: str) -> dict:
        return run_page(self, "dashboard.html", "/work", self.SIDEBAR.replace("__ANSWER__", answer))

    def test_a_proxy_401_on_the_account_pages_sign_out_keeps_the_token_and_says_a_proxy_refused_it(self) -> None:
        seen = self.account("[401,PROXY]")
        self.assertIn(proxy_words("/api/v1/sign-out", 401), seen["text"])
        self.assertEqual("tok", seen["token"])
        self.assertEqual([], seen["assigned"])

    def test_the_controllers_own_401_on_the_account_pages_sign_out_still_signs_out(self) -> None:
        seen = self.account("[401,{schema_version:'1.0',error:'unauthenticated',message:'Not signed in.'}]")
        self.assertIsNone(seen["token"])
        self.assertNotIn("A proxy or other server", seen["text"])

    def test_a_proxy_401_on_the_sidebar_sign_out_keeps_the_token_and_stays_on_the_page(self) -> None:
        seen = self.sidebar("[401,PROXY]")
        self.assertIn(proxy_words("/api/v1/sign-out", 401), seen["text"])
        self.assertEqual("tok", seen["token"])
        self.assertEqual([], seen["assigned"])

    def test_the_controllers_own_401_on_the_sidebar_sign_out_still_goes_to_the_sign_in_page(self) -> None:
        seen = self.sidebar("[401,{schema_version:'1.0',error:'unauthenticated',message:'Not signed in.'}]")
        self.assertEqual(["/sign-in"], seen["assigned"])
        self.assertIsNone(seen["token"])


class DashboardFinalizeStepUpTests(unittest.TestCase):
    SCENARIO = r"""
const ITEM={kind:'FINALIZE',title:'Change the docs',subject:'task-aaaa',facts:[],evidence:[],
  choices:[{intent:'task.finalize_candidate',target:'task-aaaa',label:'Finalize this result',effect:'The changed files are recorded as one commit.',precondition_digest:D,params:{}}]};
const posts=[];
ROUTES=(url,method,body)=>{
  if(method==='POST')posts.push(url);
  if(url.startsWith('/api/v1/step-up'))return __ANSWER__;
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{precondition_digest:D,facts:{eligible:true,needs_step_up:true,risk_class:'HIGH',changed_file_count:1,changed_files:['notes.txt'],will_happen:[]}}];
  if(url.startsWith('/api/v1/intents')&&method==='POST')return [200,{outcome:'SUCCEEDED',result:{}}];
  if(url.startsWith('/api/v1/account'))return [200,ACCOUNT_FACTORS];
  if(url.startsWith('/api/v1/requests'))return [200,{requests:[]}];
  if(url.startsWith('/api/v1/attention'))return [200,{items:[ITEM]}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['task.finalize_candidate'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  if(url.startsWith('/api/v1/repositories'))return [200,{data:[]}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','dashboard.js']);await sleep(500);
['card-requests-body','card-needs-body'].forEach(id=>{const n=$(id);if(n)n.hidden=false;});
const finalize=select(doc.body,'button').find(b=>b.textContent==='Finalize this result');
out.found=!!finalize;
if(finalize){finalize.click();await sleep(250);
  out.stepUpShown=!$('sheet-stepup-wrap').hidden;out.words=$('sheet-stepup-intro').textContent;
  $('sheet-password').value='purple harbor lantern 47';$('sheet-confirm').click();await sleep(250);
  out.error=$('sheet-error').textContent;out.sheetOpen=!$('action-sheet').hidden;out.confirmDisabled=$('sheet-confirm').disabled;}
out.posts=posts;out.token=store['forgecommand.token']||null;
"""

    def run_case(self, answer: str) -> dict:
        seen = run_page(self, "dashboard.html", "/work", self.SCENARIO.replace("__ANSWER__", answer))
        self.assertTrue(seen["found"], "the Finalize this result button was not found")
        self.assertTrue(seen["stepUpShown"])
        return seen

    def test_a_proxy_401_on_the_step_up_names_the_address_and_never_asks_for_the_password_again(self) -> None:
        seen = self.run_case("[401,PROXY]")
        self.assertEqual(proxy_words("/api/v1/step-up", 401), seen["error"])
        for asked in ASKED_AGAIN:
            self.assertNotIn(asked, seen["error"])
        self.assertEqual(["/api/v1/step-up"], seen["posts"])                                 # (nothing was sent after the refusal)
        self.assertEqual("tok", seen["token"])
        self.assertTrue(seen["sheetOpen"])

    def test_the_step_up_sentence_names_only_the_factors_the_account_has(self) -> None:
        tail = " It is sent once, to the controller only, and is not kept on this page."
        start = "This is high-risk work, so confirm it is you: enter "
        for account, words in (("{password:{set:true},authenticator:'none'}", "your password."),
                               ("{password:{set:false},authenticator:'active'}", "a code from your authenticator app."),
                               ("{password:{set:true},authenticator:'active'}", "your password or a code from your authenticator app.")):
            with self.subTest(account):
                seen = run_page(self, "dashboard.html", "/work", self.SCENARIO.replace("__ANSWER__", "[401,PROXY]").replace("ACCOUNT_FACTORS", account))
                self.assertEqual(start + words + tail, seen["words"])

    def test_a_proxy_403_on_the_step_up_reads_the_same_way(self) -> None:
        seen = self.run_case("[403,null]")
        self.assertEqual(proxy_words("/api/v1/step-up", 403), seen["error"])

    def test_the_controllers_own_401_names_only_the_factor_the_account_has(self) -> None:
        own = "[401,{schema_version:'1.0',error:'unauthenticated',message:'x'}]"
        # (the default account of this scenario has only a password, so its refusal now says "password" alone)
        self.assertTrue(self.run_case(own)["error"].startswith("That password was not accepted. Nothing was finalized, and you are still signed in. Check it and try again."))
        for account, start in (("{password:{set:false},authenticator:'active'}", "That code was not accepted. Nothing was finalized, and you are still signed in. Check it and try again ("),
                               ("{password:{set:true},authenticator:'active'}", "That password or code was not accepted. Nothing was finalized, and you are still signed in. Check them and try again (")):
            with self.subTest(account):
                seen = run_page(self, "dashboard.html", "/work", self.SCENARIO.replace("__ANSWER__", own).replace("ACCOUNT_FACTORS", account))
                self.assertTrue(seen["error"].startswith(start), seen["error"])


class EnvironmentConfirmStepUpTests(unittest.TestCase):
    SCENARIO = r"""
const posts=[];
ROUTES=(url,method,body)=>{
  if(method==='POST')posts.push(url);
  if(url.startsWith('/api/v1/step-up'))return __ANSWER__;
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{precondition_digest:D,facts:{}}];
  if(url.startsWith('/api/v1/intents')&&method==='POST'){
    if(body&&body.intent_type==='environment.draft')return [200,{outcome:'SUCCEEDED',result:{preview_digest:D},once:{preview:{repositories:[],nodes:[],edges:[]},preview_digest:D}}];
    return [200,{outcome:'SUCCEEDED',result:{saga_id:'saga-1'}}];}
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[{repository_id:'example/repository',default_branch:'main',available:true}],note:''}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[]}];
  if(url.startsWith('/api/v1/account'))return [200,ACCOUNT_FACTORS];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['environment.draft','environment.confirm'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
const pick=$('repo-pick-0');out.picked=!!pick;out.reads=FETCHES.map(f=>f.method+' '+f.url);out.list=$('repo-list')?$('repo-list').textContent:null;
if(pick){pick.checked=true;fire(pick,'change',{});fire($('draft-form'),'submit',{});await sleep(250);
  $('confirm-reason').value='Checked the plan';$('stepup-password').value='purple harbor lantern 47';$('confirm-go').click();await sleep(250);
  out.error=$('confirm-error').textContent;out.errorShown=!$('confirm-error').hidden;}
out.posts=posts;out.token=store['forgecommand.token']||null;
"""

    def run_case(self, answer: str) -> dict:
        seen = run_page(self, "environments.html", "/environments", self.SCENARIO.replace("__ANSWER__", answer))
        self.assertTrue(seen["picked"], "the repository pick was not drawn: " + json.dumps(seen)[:2000])
        return seen

    def test_a_proxy_401_on_the_step_up_names_the_address_and_never_asks_for_the_password_again(self) -> None:
        seen = self.run_case("[401,PROXY]")
        self.assertTrue(seen["errorShown"], json.dumps({key: seen.get(key) for key in ("posts", "reads", "list", "error")})[:3000])
        self.assertEqual(proxy_words("/api/v1/step-up", 401), seen["error"])
        for asked in ASKED_AGAIN:
            self.assertNotIn(asked, seen["error"])
        self.assertEqual(["/api/v1/intents", "/api/v1/step-up"], seen["posts"])             # (the draft, then the step-up; no confirmation was sent)
        self.assertEqual("tok", seen["token"])

    def test_the_controllers_own_401_names_only_the_factor_the_account_has(self) -> None:
        own = "[401,{schema_version:'1.0',error:'unauthenticated',message:'x'}]"
        # (the default account of this scenario has only a password, so its refusal now says "password" alone)
        self.assertTrue(self.run_case(own)["error"].startswith("That password was not accepted. Nothing was confirmed and you are still signed in. Check it and try again."))
        for account, start in (("{password:{set:false},authenticator:'active'}", "That code was not accepted. Nothing was confirmed and you are still signed in. Check it and try again ("),
                               ("{password:{set:true},authenticator:'active'}", "That password or code was not accepted. Nothing was confirmed and you are still signed in. Check them and try again (")):
            with self.subTest(account):
                seen = run_page(self, "environments.html", "/environments", self.SCENARIO.replace("__ANSWER__", own).replace("ACCOUNT_FACTORS", account))
                self.assertTrue(seen["error"].startswith(start), seen["error"])


class DocsUploadTests(unittest.TestCase):
    SCENARIO = r"""
const posts=[];
ROUTES=(url,method,body)=>{
  if(method==='POST')posts.push(url);
  if(url.startsWith('/api/v1/docs')&&method==='POST')return __ANSWER__;
  if(url.startsWith('/api/v1/docs-sync/last'))return [200,{}];
  if(url.startsWith('/api/v1/docs'))return [200,{docs:[]}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['docs.add'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','docs.js']);await sleep(500);
const open=$('docs-upload');out.offered=!!open;
if(open){open.click();await sleep(60);
  $('docs-upload-file').files=[{name:'notes.md',size:9,text:async()=>'# Notes\n'}];$('docs-upload-path').value='notes.md';
  $('docs-upload-go').click();await sleep(250);
  out.note=$('docs-sync-note').textContent;out.error=$('docs-upload-error')?$('docs-upload-error').textContent:null;}      // (the sheet is closed after an answer, so its error line may be gone)
out.posts=posts;out.text=pageText();out.token=store['forgecommand.token']||null;
"""

    def run_case(self, answer: str) -> dict:
        seen = run_page(self, "docs.html", "/docs", self.SCENARIO.replace("__ANSWER__", answer))
        self.assertTrue(seen["offered"], "the Upload button was not offered")
        self.assertEqual(["/api/v1/docs"], seen["posts"])
        return seen

    def test_a_proxy_403_on_an_upload_names_the_address_and_does_not_blame_the_sign_in(self) -> None:
        seen = self.run_case("[403,PROXY]")
        self.assertIn(proxy_words("/api/v1/docs", 403), seen["text"])
        self.assertNotIn("not allowed for this sign-in", seen["text"])
        self.assertEqual("tok", seen["token"])

    def test_a_proxy_401_on_an_upload_reads_the_same_way(self) -> None:
        seen = self.run_case("[401,null]")
        self.assertIn(proxy_words("/api/v1/docs", 401), seen["text"])
        self.assertNotIn("Sign in again", seen["text"])

    def test_the_controllers_own_403_still_says_the_sign_in_may_not_upload(self) -> None:
        seen = self.run_case("[403,{schema_version:'1.0',error:'forbidden',message:'no'}]")
        self.assertIn("Uploading was not allowed for this sign-in, so nothing was added.", seen["text"])


# ---------------------------------------------------------------------------------------------------------------- the Review page's publication step-up (its own harness)
REVIEW_SCENARIO = patched(patched(patched(review_world.SCENARIO, FAKE_DOM, FAKE_DOM + READER),
    "url==='/api/v1/step-up'){const b=JSON.parse(options.body);stepups.push(b);return ",
    "url==='/api/v1/step-up'){const b=JSON.parse(options.body);stepups.push(b);if(input.stepUp)return raw(input.stepUp[0],input.stepUp[1]);return "),
    "  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);",
    "  loadReader(w);\n  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);")


class ReviewPublicationStepUpTests(unittest.TestCase):
    def play(self, step_up: list, account: dict | None = None) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        entry = {"task_id": "T-1", "title": "Change", "state": "HUMAN_APPROVAL_REQUIRED", "state_label": "Waiting for you", "approved": False, "repository_id": "example/project",
                 "can_cancel": False, "waiting": None, "summary": None, "choices": [], "publication": None, "stopped": None, "folder": None,
                 "prepare_publication": {"default_branch": "main", "remote": "origin"}}
        request = {"request_id": "rq-0123456789abcdef", "text": "Change", "state": "APPROVED", "state_label": "Approved", "state_attention": False, "risk": "LOW",
                   "repository_id": "example/project", "new_project": None}
        case_input = {"page": {"request": request, "result": None, "tasks": [entry], "next_steps": []}, "actions": review_world.FULL, "drive": True, "stepUp": step_up,
                      **review_world.GOOD}
        if account is not None:
            case_input["account"] = account
        done = subprocess.run([node, "-e", REVIEW_SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "CASE": json.dumps(case_input)})
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_a_proxy_401_on_the_step_up_names_the_address_and_never_asks_for_the_password_again(self) -> None:
        seen = self.play([401, PROXY_PAGE])
        self.assertEqual(proxy_words("/api/v1/step-up", 401), seen["error2"])
        for asked in ASKED_AGAIN:
            self.assertNotIn(asked, seen["error2"])
        self.assertEqual(1, len(seen["stepups"]))
        self.assertEqual([], seen["sent"])                                                    # (no approval was sent)

    def test_the_controllers_own_401_names_only_the_factor_the_account_has(self) -> None:
        own = [401, json.dumps({"schema_version": "1.0", "error": "unauthenticated", "message": "x"})]
        # (the default account of this harness has only a password, so its refusal now says "password" alone)
        self.assertTrue(self.play(own)["error2"].startswith("That password was not accepted. Nothing was approved, and you are still signed in. Check it and try again."))
        for account, start in (({"password": {"set": False}, "authenticator": "active"}, "That code was not accepted. Nothing was approved, and you are still signed in. Check it and try again ("),
                               ({"password": {"set": True}, "authenticator": "active"}, "That password or code was not accepted. Nothing was approved, and you are still signed in. Check them and try again (")):
            with self.subTest(account):
                self.assertTrue(self.play(own, account)["error2"].startswith(start))


# ---------------------------------------------------------------------------------------------------------------- the Skills page's command approval step-up (its own harness)
SKILLS_SCENARIO = patched(patched(patched(skills_world.SCENARIO, FAKE_DOM, FAKE_DOM + READER),
    "if(url==='/api/v1/step-up'){return ",
    "if(url==='/api/v1/step-up'){if(o.proxy)return raw(o.proxy[0],o.proxy[1]);return "),
    "  new Function('document','window','fetch','setTimeout','clearTimeout','console',fs.readFileSync(process.argv[2],'utf8'))",
    "  loadReader(theWindow);\n  new Function('document','window','fetch','setTimeout','clearTimeout','console',fs.readFileSync(process.argv[2],'utf8'))")

SKILLS_WRONG = SKILLS_SCENARIO + r"""
(async()=>{
  launch(JSON.parse(process.env.CASE));await sleep(80);
  await fillApprove();
  fill('stepup-password','purple harbor lantern 47');fill('stepup-code','123456');ids['confirm-go'].click();await sleep(120);
  console.log(report({order:posts.map(p=>p.url),error:doc.getElementById('confirm-error').textContent,sheetOpen:!doc.getElementById('confirm-sheet').hidden,
    tokenShown:!doc.getElementById('token-panel').hidden,tokenStill:!!store['forgecommand.token']}));process.exit(0);
})();
"""


class SkillsApprovalStepUpTests(unittest.TestCase):
    def play(self, options: dict) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", SKILLS_WRONG, str(TEMPLATES / "skills.js"), str(TEMPLATES / "shell.js")], capture_output=True, text=True, timeout=90,
                              env={**os.environ, "CASE": json.dumps(options)})
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_a_proxy_401_on_the_step_up_names_the_address_and_keeps_the_sign_in(self) -> None:
        seen = self.play({"proxy": [401, PROXY_PAGE]})
        self.assertEqual(proxy_words("/api/v1/step-up", 401), seen["error"])
        for asked in ASKED_AGAIN:
            self.assertNotIn(asked, seen["error"])
        self.assertNotIn("/api/v1/intents", seen["order"])
        self.assertTrue(seen["tokenStill"])
        self.assertFalse(seen["tokenShown"])
        self.assertTrue(seen["sheetOpen"])

    def test_the_controllers_own_401_names_only_the_factor_the_account_has(self) -> None:
        # (the default account of this harness has only a password, so its refusal now says "password" alone)
        self.assertTrue(self.play({"stepUp": 401})["error"].startswith("That password was not accepted. Nothing was approved, and you are still signed in. Check it and try again."))
        for account, start in (({"password": {"set": False}, "authenticator": "active"}, "That code was not accepted. Nothing was approved, and you are still signed in. Check it and try again ("),
                               ({"password": {"set": True}, "authenticator": "active"}, "That password or code was not accepted. Nothing was approved, and you are still signed in. Check them and try again (")):
            with self.subTest(account):
                self.assertTrue(self.play({"stepUp": 401, "account": account})["error"].startswith(start))


if __name__ == "__main__":
    unittest.main()
