"""PX-1g-2: the Review page's "Prepare for publishing" block: sheet -> plan read -> summary -> step-up -> approval, with the page's rules.

* shown only for a task the feed marks ``prepare_publication`` and a viewer whose session lists ``publication.approve_local``;
* the plan read carries the branch and the expected commit; the summary names remote, branch, commits, checks, expiry and the digest's first 12;
* the step-up asks for the plan digest with the publication purpose; no password or proof is ever in an address; the approval carries confirm = digest, the plan read's precondition digest, the proof;
* one idempotency key from the proof, reused for a resend; a refusal drops proof and key; a plan too large for the web shows the workstation command and asks for no step-up.
The feed flag is tested against a real controller.  Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest

from forgecommand.request_flow import RequestFlow
from tests import fast_fixtures
from tests.test_px1g_publication_stepup import PublicationWorld
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FeedFlagTests(PublicationWorld):
    def test_the_flag_is_offered_only_while_the_task_waits_with_no_publication_recorded(self) -> None:
        task = {"task_id": self.task_id, "state": "HUMAN_APPROVAL_REQUIRED"}
        offer = RequestFlow._prepare_publication(self.controller, task)      # noqa: SLF001
        self.assertEqual({"default_branch", "remote"}, set(offer))
        self.assertEqual("origin", offer["remote"])
        self.assertIsNone(RequestFlow._prepare_publication(self.controller, {**task, "state": "READY_FOR_MANUAL_PUBLICATION"}))      # noqa: SLF001
        self.assertIsNone(RequestFlow._prepare_publication(self.controller, {"task_id": "T-none", "state": "HUMAN_APPROVAL_REQUIRED"}))      # noqa: SLF001
        plan = self.controller.environment_publication_plan(self.execution_id, self.node_id, remote="origin", ref="refs/heads/my-change", expected_ref_sha="ABSENT", actor="operator")
        self.controller.approve_environment_publication_local(plan, confirm=plan["plan_digest"], actor="operator", reason="approved")
        self.assertIsNone(RequestFlow._prepare_publication(self.controller, task))      # noqa: SLF001


SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef',DIGEST='ab'.repeat(32),PRE='c'.repeat(64);
(async()=>{
  const input=JSON.parse(process.env.CASE);
  const w=win('/review/'+RID);
  const sent=[],urls=[],stepups=[];
  const plan=Object.assign({remote:'origin',target_ref:'refs/heads/my-change',expected_ref_sha:'ABSENT',candidate_sha:'1'.repeat(40),integration_sha:'2'.repeat(40),required_checks:['a','b'],integration_checks:['c'],
    expires_at:'2026-11-19T12:00:00+00:00',plan_digest:DIGEST},input.plan||{});
  let intentAnswers=input.intentAnswers||[{status:200,body:{outcome:'SUCCEEDED',result:{}}}];
  const fetchImpl=async(url,options)=>{
    urls.push(url);
    if(options&&options.method==='POST'&&url==='/api/v1/step-up'){const b=JSON.parse(options.body);stepups.push(b);return response(200,{step_up:{proof:'proof-'+stepups.length,purpose:b.purpose,target:b.target}});}
    if(options&&options.method==='POST'){const e=JSON.parse(options.body);sent.push(e);const a=intentAnswers[Math.min(sent.length-1,intentAnswers.length-1)];if(a.throw)throw new Error('network');return a.status===200?response(200,a.body):{status:a.status,ok:false,headers:{get:()=>null},json:async()=>a.body};}
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'p',scopes:['read'],actions:input.actions});
    if(url.indexOf('/publication-plan')>0)return response(200,{plan,precondition_digest:PRE,plan_bytes:900,fits_web_approval:input.fits!==false});
    if(url==='/api/v1/account')return response(200,input.account||{password:{set:true},authenticator:'none'});
    if(url.indexOf('/review')>0)return response(200,input.page);
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);
  const section=all(ids.tasks,n=>n.className==='panel review-task')[0];
  const out={buttons:buttons(section).map(b=>b.textContent),text:section.textContent};
  if(input.drive){
    labelled(section,'Prepare for publishing').click();await sleep(30);
    out.hint=ids['ps-branch-hint'].textContent;out.branchEmpty=ids['ps-branch'].value==='';
    ids['ps-branch'].value=input.branch;ids['ps-expected'].value=input.expected;ids['ps-reason'].value=input.reason;
    ids['ps-next'].click();await sleep(80);
    out.error1=ids['ps-error'].textContent;out.summary=ids['ps-summary'].textContent;out.confirmHidden=ids['ps-confirm'].hidden;out.stepupHidden=ids['ps-stepup'].hidden;out.confirmWords=ids['ps-confirm'].textContent;
    out.planUrl=urls.find(u=>u.indexOf('/publication-plan')>0)||null;
    if(input.confirm){
      ids['ps-password'].value='correct horse';
      ids['ps-confirm'].click();await sleep(30);out.disabledInFlight=ids['ps-confirm'].disabled;await sleep(120);
      out.passwordAfter=ids['ps-password'].value;out.error2=ids['ps-error'].textContent;
      out.confirmWordsAfterRefusal=ids['ps-confirm'].textContent;
      if(input.again){ids['ps-confirm'].click();await sleep(150);}
    }
    out.stepups=stepups;out.sent=sent.map(e=>({type:e.intent_type,target:e.target,params:e.params,pre:e.precondition_digest,key:e.idempotency_key}));out.status=doc.getElementById('action-status').textContent;
    out.urls=urls.filter(u=>u.indexOf('password')>=0||u.indexOf('proof')>=0||u.indexOf('correct')>=0);out.sheetHidden=ids['publish-sheet'].hidden;
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def play(case: unittest.TestCase, *, actions: list[str], prepare: object = True, drive: bool = False, **extra: object) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    entry = {"task_id": "T-1", "title": "Change", "state": "HUMAN_APPROVAL_REQUIRED", "state_label": "Waiting for you", "approved": False, "repository_id": "example/project", "can_cancel": False,
             "waiting": None, "summary": None, "choices": [], "publication": None, "stopped": None, "folder": None,
             "prepare_publication": {"default_branch": "main", "remote": "origin"} if prepare else None}
    request = {"request_id": "rq-0123456789abcdef", "text": "Change", "state": "APPROVED", "state_label": "Approved", "state_attention": False, "risk": "LOW", "repository_id": "example/project", "new_project": None}
    page = {"request": request, "result": None, "tasks": [entry], "next_steps": []}
    case_input = {"page": page, "actions": actions, "drive": drive, **extra}
    done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps(case_input)})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


FULL = ["publication.approve_local", "publication.attest", "publication.verify"]
GOOD = {"branch": "refs/heads/my-change", "expected": "ABSENT", "reason": "Checked the change", "confirm": True}


class PageTests(unittest.TestCase):
    def test_the_button_shows_only_with_the_flag_and_the_action(self) -> None:
        self.assertIn("Prepare for publishing", play(self, actions=FULL)["buttons"])
        self.assertNotIn("Prepare for publishing", play(self, actions=["publication.attest"])["buttons"])
        self.assertNotIn("Prepare for publishing", play(self, actions=FULL, prepare=None)["buttons"])

    def test_the_sheet_starts_with_an_empty_branch_and_names_the_default_branch_refusal(self) -> None:
        seen = play(self, actions=FULL, drive=True, branch="", expected="ABSENT", reason="r")
        self.assertTrue(seen["branchEmpty"])
        self.assertIn("A new branch name, not refs/heads/main", seen["hint"])
        self.assertIn("full name", seen["error1"])
        self.assertEqual([], seen["stepups"])

    def test_a_bad_expected_commit_is_refused_by_the_page_before_any_read(self) -> None:
        seen = play(self, actions=FULL, drive=True, branch="refs/heads/x", expected="abc", reason="r")
        self.assertIn("40 or 64 hexadecimal", seen["error1"])
        self.assertIsNone(seen["planUrl"])

    def test_the_summary_then_the_step_up_then_the_approval_with_one_key(self) -> None:
        seen = play(self, actions=FULL, drive=True, **GOOD)
        self.assertIn("/api/v1/tasks/T-1/publication-plan?ref=refs%2Fheads%2Fmy-change&expected_ref_sha=ABSENT", seen["planUrl"])
        for part in ("origin", "refs/heads/my-change", "ABSENT", "111111111111", "222222222222", "3", "abababababab"):
            self.assertIn(part, seen["summary"])
        self.assertNotIn("ab" * 32, seen["summary"])
        self.assertEqual([{"purpose": "publication.approve_local", "target": "ab" * 32, "password": "correct horse"}], seen["stepups"])
        self.assertEqual("", seen["passwordAfter"])
        self.assertTrue(seen["disabledInFlight"])
        (sent,) = seen["sent"]
        self.assertEqual(("publication.approve_local", "ab" * 32, "c" * 64), (sent["type"], sent["target"], sent["pre"]))
        self.assertEqual(("ab" * 32, "proof-1", "Checked the change"), (sent["params"]["confirm"], sent["params"]["step_up"], sent["params"]["reason"]))
        self.assertEqual("ab" * 32, sent["params"]["plan"]["plan_digest"])
        self.assertTrue(sent["key"])
        self.assertTrue(seen["sheetHidden"])
        self.assertIn("Approved for publishing", seen["status"])
        self.assertEqual([], seen["urls"])

    def test_the_confirm_button_names_only_the_factors_the_account_has(self) -> None:
        refused = [{"status": 403, "body": {"error": {"message": "The confirmation was used and nothing was approved."}}}]
        password_only = play(self, actions=FULL, drive=True, intentAnswers=refused, **GOOD)
        self.assertEqual(("Confirm with your password", "Confirm with your password"), (password_only["confirmWords"], password_only["confirmWordsAfterRefusal"]))
        code_only = play(self, actions=FULL, drive=True, intentAnswers=refused, account={"password": {"set": False}, "authenticator": "active"}, **GOOD)
        self.assertEqual(("Confirm with your code", "Confirm with your code"), (code_only["confirmWords"], code_only["confirmWordsAfterRefusal"]))
        both = play(self, actions=FULL, drive=True, intentAnswers=refused, account={"password": {"set": True}, "authenticator": "active"}, **GOOD)
        self.assertEqual(("Confirm with your password or code", "Confirm with your password or code"), (both["confirmWords"], both["confirmWordsAfterRefusal"]))

    def test_a_refusal_drops_the_proof_and_the_key_so_the_next_try_asks_again(self) -> None:
        refused = [{"status": 403, "body": {"error": {"message": "The confirmation was used and nothing was approved."}}}, {"status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}}]
        seen = play(self, actions=FULL, drive=True, intentAnswers=refused, again=True, **GOOD)
        self.assertIn("nothing was approved", seen["error2"])
        self.assertEqual(2, len(seen["stepups"]))
        self.assertEqual(["proof-1", "proof-2"], [s["params"]["step_up"] for s in seen["sent"]])

    def test_an_unknown_outcome_is_resent_with_the_same_key_and_proof_and_no_second_step_up(self) -> None:
        unknown = [{"status": 200, "throw": True, "body": {}}, {"status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}}]
        seen = play(self, actions=FULL, drive=True, intentAnswers=unknown, again=True, **GOOD)
        self.assertEqual(1, len(seen["stepups"]))
        self.assertEqual(2, len(seen["sent"]))
        self.assertEqual(seen["sent"][0]["key"], seen["sent"][1]["key"])
        self.assertEqual(seen["sent"][0]["params"]["step_up"], seen["sent"][1]["params"]["step_up"])

    def test_a_plan_too_large_for_the_web_shows_the_workstation_command_and_no_step_up(self) -> None:
        seen = play(self, actions=FULL, drive=True, fits=False, **{**GOOD, "confirm": False})
        self.assertIn("forgecommand environment approve-local", seen["summary"])
        self.assertTrue(seen["stepupHidden"])
        self.assertTrue(seen["confirmHidden"])
        self.assertEqual([], seen["stepups"])


if __name__ == "__main__":
    unittest.main()
