"""The Environments confirm sheet shows only the step-up fields the account has.

A code-only account sees the code field and no password field, no password label and no show/hide button. A password-only account sees the
password field and its button and no code field. An account with both sees both. The step-up request carries only the account's factors.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.modal_world import run_scenario

PASSWORD = "purple harbor lantern 47"
CODE = "123456"
NEW_START = "Choose the registered repositories, draft a plan, check and edit it, then confirm it with "
NEW_END = ". Nothing starts until you queue it and ask for the parts to start."
UNREAD = r"""
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/account'))return [500,{}];
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[]}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
out.newIntro=$('new-intro').textContent;
"""
INTRO_START = "Confirming records this plan as the controller's authority for these repositories. It starts no work. "


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCENARIO = r"""
const D='d'.repeat(64);
const ACCOUNT=__ACCOUNT__;
const stepBodies=[];
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/step-up')){stepBodies.push(body);return [200,{step_up:{proof:'proofproofproofproof99',method:'password'}}];}
  if(url.startsWith('/api/v1/intents/precondition'))return [200,{precondition_digest:D,facts:{}}];
  if(url.startsWith('/api/v1/intents')&&method==='POST'){
    if(body&&body.intent_type==='environment.draft')return [200,{outcome:'SUCCEEDED',result:{preview_digest:D},once:{preview:{repositories:[],nodes:[],edges:[]},preview_digest:D}}];
    return [200,{outcome:'SUCCEEDED',result:{saga_id:'saga-1'}}];}
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[{repository_id:'example/repository',default_branch:'main',available:true}],note:''}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[]}];
  if(url.startsWith('/api/v1/account'))return [200,ACCOUNT];
  if(url.startsWith('/api/v1/session'))return [200,SESSION(['environment.draft','environment.confirm'])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
const pick=$('repo-pick-0');out.picked=!!pick;
if(pick){pick.checked=true;fire(pick,'change',{});fire($('draft-form'),'submit',{});await sleep(250);
  const wrap=$('stepup-password').parentNode;
  out.shown={passwordLabel:!$('stepup-password-label').hidden,password:!$('stepup-password').hidden,wrapper:!wrap.hidden,wrapperClass:wrap.className,codeLabel:!$('stepup-code-label').hidden,code:!$('stepup-code').hidden};
  out.draftShown=!$('draft-view').hidden;
  out.words={intro:$('confirm-intro').textContent,button:$('confirm-go').textContent};
  out.newIntro=$('new-intro').textContent;
  $('confirm-reason').value='Checked the plan';$('stepup-password').value='__PASSWORD__';$('stepup-code').value='__CODE__';$('confirm-go').click();await sleep(250);
  out.stepBodies=stepBodies;}
"""


class StepUpFieldsFollowTheAccount(unittest.TestCase):
    def play(self, account: str) -> dict:
        scenario = SCENARIO.replace("__ACCOUNT__", account).replace("__PASSWORD__", PASSWORD).replace("__CODE__", CODE)
        seen = run_scenario(self, "environments.html", "/environments", scenario)
        self.assertTrue(seen["picked"], "the repository pick was not drawn")
        self.assertTrue(seen["draftShown"], "the draft was not shown")
        self.assertEqual("pw", seen["shown"]["wrapperClass"], "the password field is no longer inside its show/hide wrapper")
        return seen

    def test_a_code_only_account_sees_the_code_field_and_no_password_field_or_button(self) -> None:
        seen = self.play("{password:{set:false},authenticator:'active'}")
        self.assertEqual({"passwordLabel": False, "password": False, "wrapper": False, "wrapperClass": "pw", "codeLabel": True, "code": True}, seen["shown"])
        self.assertEqual(1, len(seen["stepBodies"]))
        self.assertEqual({"purpose": "environment.confirm", "target": "d" * 64, "code": CODE}, seen["stepBodies"][0])
        self.assertEqual({"intro": INTRO_START + "It asks for your authenticator code, which is sent once and never stored.", "button": "Confirm with your code"}, seen["words"])
        self.assertEqual(NEW_START + "your authenticator code" + NEW_END, seen["newIntro"])

    def test_a_password_only_account_sees_the_password_field_and_its_button_and_no_code_field(self) -> None:
        seen = self.play("{password:{set:true},authenticator:'none'}")
        self.assertEqual({"passwordLabel": True, "password": True, "wrapper": True, "wrapperClass": "pw", "codeLabel": False, "code": False}, seen["shown"])
        self.assertEqual({"purpose": "environment.confirm", "target": "d" * 64, "password": PASSWORD}, seen["stepBodies"][0])
        self.assertEqual({"intro": INTRO_START + "It asks for your password, which is sent once and never stored.", "button": "Confirm with your password"}, seen["words"])
        self.assertEqual(NEW_START + "your password" + NEW_END, seen["newIntro"])

    def test_an_account_with_both_sees_both_and_sends_both(self) -> None:
        seen = self.play("{password:{set:true},authenticator:'active'}")
        self.assertEqual({"passwordLabel": True, "password": True, "wrapper": True, "wrapperClass": "pw", "codeLabel": True, "code": True}, seen["shown"])
        self.assertEqual({"purpose": "environment.confirm", "target": "d" * 64, "password": PASSWORD, "code": CODE}, seen["stepBodies"][0])
        self.assertEqual(NEW_START + "your password or authenticator code" + NEW_END, seen["newIntro"])
        self.assertEqual({"intro": INTRO_START + "It asks for your password or authenticator code, which is sent once and never stored.", "button": "Confirm with your password or code"}, seen["words"])

    def test_an_account_with_no_factor_keeps_the_words_for_both(self) -> None:
        seen = self.play("{password:{set:false},authenticator:'none'}")
        self.assertEqual({"intro": INTRO_START + "It asks for your password or authenticator code, which is sent once and never stored.", "button": "Confirm with your password or code"}, seen["words"])
        self.assertEqual(NEW_START + "your password or authenticator code" + NEW_END, seen["newIntro"])

    def test_an_unread_account_keeps_the_words_for_both_in_the_new_environment_text(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", UNREAD)
        self.assertEqual(NEW_START + "your password or authenticator code" + NEW_END, seen["newIntro"])


if __name__ == "__main__":
    unittest.main()
