"""P8-04 b2a: the Admin page's Checks card (names only, the program typed again, preview then step-up then confirm) and the overview's ``checks`` rows."""
from __future__ import annotations

import json
import unittest

from unittest import mock

from forgecommand import check_program_rules
from tests import check_program_fake, fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY
from tests.test_policy_admin_page import SECTIONS
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_policy_set_check_step_up import CheckWorld

_PATCH = check_program_fake.patch_inspection(check_program_fake.normal())


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    _PATCH.start()


def tearDownModule() -> None:
    _PATCH.stop()


class OverviewTests(CheckWorld):
    def test_the_overview_lists_check_names_with_their_binding_and_never_a_program(self) -> None:
        self.full_success(["/usr/bin/example-tool", "--token=zz-hunter2-zz"], f"{REPOSITORY}/lint")
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"]["checks"].__setitem__("old/short", {"argv": ["/usr/bin/legacy-tool", "--secret=zz-legacy-zz"]}))
        view = self.service.admin.policies.overview()["policies"]
        # old/short names a program the fake host does not have, so it is the row that will not run
        self.assertEqual([{"name": f"{REPOSITORY}/lint", "bound": True, "repository": REPOSITORY, "runs": True, "suggested_id": None},
                          {"name": "old/short", "bound": False, "repository": None, "runs": False, "suggested_id": None}], view["checks"])
        self.assertEqual(sorted(view["check_names"]), [row["name"] for row in view["checks"]])
        text = json.dumps(view)
        for secret in ("zz-hunter2-zz", "zz-legacy-zz", "example-tool", "legacy-tool"):
            self.assertNotIn(secret, text)


    def test_a_refused_program_marks_the_row_and_a_unique_short_owner_gets_a_suggested_id(self) -> None:
        owner = REPOSITORY.rsplit("/", 1)[-1]
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"]["checks"].update({
            f"{owner}/lint": {"argv": ["/opt/not-usr", "--secret=zz-opt-zz"]}, "nobody/lint": {"argv": ["/usr/bin/example-tool"]}}))
        real = check_program_rules.resolve_and_inspect
        with mock.patch("forgecommand.policy_admin.check_program_rules.resolve_and_inspect", lambda path, *, fs=None: check_program_rules.Refused("outside /usr") if path == "/opt/not-usr" else real(path, fs=check_program_fake.normal())):
            rows = {row["name"]: row for row in self.service.admin.policies.overview()["policies"]["checks"]}
            text = json.dumps(rows)
        self.assertFalse(rows[f"{owner}/lint"]["runs"])
        self.assertEqual(f"{REPOSITORY}/lint", rows[f"{owner}/lint"]["suggested_id"])
        self.assertTrue(rows["nobody/lint"]["runs"])
        self.assertIsNone(rows["nobody/lint"]["suggested_id"], "no registered repository has that owner")
        for secret in ("zz-opt-zz", "/opt/not-usr", "outside /usr"):
            self.assertNotIn(secret, text)


CARD = r"""
const withChecks=()=>{const view=WITH(true);view.policies.policies.checks=[{name:'example/one/lint',bound:true,repository:'example/one'},{name:'old/short',bound:false,repository:null}];
  view.policies.policies.check_names=['example/one/lint','old/short'];return view;};
const STEP=(url,method,b)=>response(200,{step_up:{proof:'p'.repeat(22)}});
const ROUTE=(extra)=>ROUTES(withChecks(),Object.assign({'/api/v1/admin/preview':()=>PREVIEW('Change the check',['It will change.'],{confirm_label:'Do it',binding:'b'.repeat(64)}),
  '/api/v1/intents':()=>response(200,{outcome:'SUCCEEDED',result:{}}),'/api/v1/step-up':STEP},extra||{}));
const checkCard=()=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Checks');
const click=async(label)=>{buttons(checkCard()).find(b=>b.textContent===label).click();await sleep(40);};
const proofs=()=>log.filter(c=>c.url.indexOf('/step-up')>=0).map(c=>c.body);
const posted=()=>log.filter(c=>c.url.indexOf('/admin/preview')>=0&&c.method==='POST').map(c=>c.body);
const intents=()=>log.filter(c=>c.url.indexOf('/api/v1/intents')>=0&&c.method==='POST').map(c=>c.body);
"""


class CardTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + SECTIONS + CARD + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_card_lists_names_marks_unbound_entries_with_the_two_steps_and_holds_no_program(self) -> None:
        seen = self.scenario("""
          boot(ROUTE());await sleep(120);
          out.text=checkCard().textContent;out.buttons=buttons(checkCard()).map(b=>b.textContent);out.summary=ids['policies'].textContent;
        """)
        self.assertIn("example/one/lint (for example/one)", seen["text"])
        self.assertIn("old/short - needs its repository name", seen["text"])
        self.assertIn("Step 1:", seen["text"])
        self.assertIn("Step 2: Remove this old entry", seen["text"])
        self.assertEqual(["Change", "Remove", "Remove", "Add a check"], seen["buttons"], "an unbound entry cannot be changed, only removed")
        self.assertNotIn("change the commands the controller runs as checks", seen["summary"])
        self.assertIn("Checks card", seen["summary"])

    def test_a_row_that_will_not_run_says_so_with_the_fix_and_an_unbound_row_names_its_suggested_id(self) -> None:
        seen = self.scenario("""
          const view=withChecks();view.policies.policies.checks=[{name:'example/one/lint',bound:true,repository:'example/one',runs:false,suggested_id:null},
            {name:'service/lint',bound:false,repository:null,runs:true,suggested_id:'org-a/service/lint'},{name:'old/short',bound:false,repository:null,runs:true,suggested_id:null}];
          boot(ROUTES(view,{}));await sleep(120);out.text=checkCard().textContent;
        """)
        self.assertIn("will not run because its program is not owned by root under /usr. Choose Change and type such a program, or choose Remove.", seen["text"])
        self.assertIn("add it again as org-a/service/lint (", seen["text"])
        self.assertIn("add it again as <repository>/<name>", seen["text"])
        self.assertEqual(1, seen["text"].count("will not run because"))

    def test_add_change_and_remove_each_preview_then_earn_a_proof_then_confirm_with_it(self) -> None:
        seen = self.scenario("""
          boot(ROUTE());await sleep(120);
          const go=async(pw)=>{E('admin-review').click();await sleep(120);field('admin-field-password').value=pw||'pw-1';E('admin-confirm').click();await sleep(200);};
          await click('Add a check');out.repos=optionsOf('admin-field-repository');
          field('admin-field-repository').value='example/two';field('admin-field-name').value='unit';field('admin-field-program').value='/usr/bin/example-tool';field('admin-field-args').value='--strict\\n-q';await go();
          await click('Change');field('admin-field-program').value='/usr/bin/other';await go();
          const rows=buttons(checkCard()).filter(b=>b.textContent==='Remove');rows[0].click();await sleep(40);await go();
          out.previews=posted();out.proofs=proofs();out.intents=intents();out.message=said_('admin-message');out.pw=E('admin-field-password')?E('admin-field-password').value:'';
        """)
        self.assertEqual(["example/one", "example/two"], seen["repos"])
        add, change, remove = seen["previews"]
        self.assertEqual(("admin.policy.set_check", "example/two/unit", {"based_on": 3, "argv": ["/usr/bin/example-tool", "--strict", "-q"]}), (add["intent_type"], add["target"], add["params"]))
        self.assertEqual(("example/one/lint", {"based_on": 3, "argv": ["/usr/bin/other"]}), (change["target"], change["params"]))
        self.assertEqual(("example/one/lint", {"based_on": 3, "remove": True}), (remove["target"], remove["params"]))
        self.assertEqual([{"purpose": "policy.set_check", "check_id": target, "binding": "b" * 64, "password": "pw-1"} for target in ("example/two/unit", "example/one/lint", "example/one/lint")], seen["proofs"])
        self.assertEqual(3, len(seen["intents"]))
        for body in seen["intents"]:
            self.assertEqual(("admin.policy.set_check", "p" * 22), (body["intent_type"], body["params"]["step_up"]))
        self.assertEqual(["/usr/bin/example-tool", "--strict", "-q"], seen["intents"][0]["params"]["argv"])
        self.assertIn("The check was removed", seen["message"])

    def test_a_refused_preview_is_shown_in_its_own_words_and_a_wrong_password_asks_again(self) -> None:
        seen = self.scenario("""
          boot(ROUTE({'/api/v1/admin/preview':()=>PREVIEW('Change the check',[],{blocked:'An emergency administrator cannot confirm this; run forgecommand policy set check at the workstation.'})}));await sleep(120);
          await click('Remove');E('admin-review').click();await sleep(120);
          out.blocked=said_('admin-sheet-body');out.disabled=E('admin-confirm').disabled;
        """)
        self.assertIn("An emergency administrator cannot confirm this", seen["blocked"])
        self.assertTrue(seen["disabled"])
        seen = self.scenario("""
          boot(ROUTE({'/api/v1/step-up':()=>response(401,{error:{message:'bad'}})}));await sleep(120);
          await click('Remove');E('admin-review').click();await sleep(120);field('admin-field-password').value='nope';E('admin-confirm').click();await sleep(200);
          out.error=said_('admin-sheet-error');out.intents=intents().length;out.pw=field('admin-field-password').value;
        """)
        self.assertIn("That password or code was not accepted", seen["error"])
        self.assertEqual((0, ""), (seen["intents"], seen["pw"]))


if __name__ == "__main__":
    unittest.main()


class GateCardTests(unittest.TestCase):
    """PX-6a: the Policies card's gate line and the Change the gate sheet (the password and code are asked for only when the preview weakens)."""
    GATE = r"""
const gateCard=()=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Policy profile example-strict');
const gateRoute=(weakens)=>ROUTES(withChecks(),{'/api/v1/admin/preview':()=>PREVIEW('Change the assessment gate',['Profile example-strict: assessment gate on, blocks at high -> off, blocks at high'],
  {confirm_label:'Change the gate',plan_digest:'a'.repeat(64),weakens:weakens,warnings:weakens?['Weaker: the gate is off.']:[]}),'/api/v1/intents':()=>response(200,{outcome:'SUCCEEDED',result:{}}),'/api/v1/step-up':STEP});
const wrapOf=id=>E('admin-fields').children.find(w=>all(w,n=>n.id===id).length>0);
const gateClick=async()=>{buttons(gateCard()).find(b=>b.textContent==='Change the gate').click();await sleep(40);};
"""

    def gate_scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + SECTIONS + CARD + self.GATE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_card_says_the_gate_and_a_tightening_asks_for_no_proof(self) -> None:
        seen = self.gate_scenario("""
          boot(gateRoute(false));await sleep(120);out.text=gateCard().textContent;out.buttons=buttons(gateCard()).map(b=>b.textContent);
          await gateClick();field('admin-field-reason').value='  a stricter gate  ';out.levels=optionsOf('admin-field-block_at');out.hiddenBefore=wrapOf('admin-field-password').hidden;
          E('admin-review').click();await sleep(120);out.shown=said_('admin-sheet-body');out.pwHidden=wrapOf('admin-field-password').hidden;
          E('admin-confirm').click();await sleep(200);out.proofs=proofs();out.intents=intents();
        """)
        self.assertIn("Assessment gate: on, blocks at high.", seen["text"])
        self.assertIn("Change the gate", seen["buttons"])
        self.assertEqual(["low", "medium", "high", "critical"], seen["levels"])
        self.assertTrue(seen["hiddenBefore"])
        self.assertTrue(seen["pwHidden"])
        self.assertEqual([], seen["proofs"])
        self.assertEqual(1, len(seen["intents"]))
        body = seen["intents"][0]
        self.assertEqual(("admin.policy.set_gate", "example-strict"), (body["intent_type"], body["target"]))
        self.assertEqual("a" * 64, body["params"]["plan_digest"])
        self.assertNotIn("step_up", body["params"])
        self.assertEqual("a stricter gate", body["params"]["reason"])      # (S4: the reason is trimmed and sent)

    def test_a_weakening_asks_for_the_password_and_sends_the_proof_for_the_plan_digest(self) -> None:
        seen = self.gate_scenario("""
          boot(gateRoute(true));await sleep(120);await gateClick();field('admin-field-enabled').value='false';field('admin-field-reason').value='the scanner is down';
          E('admin-review').click();await sleep(120);out.pwHidden=wrapOf('admin-field-password').hidden;out.shown=said_('admin-sheet-body');
          field('admin-field-password').value='pw-1';E('admin-confirm').click();await sleep(200);out.proofs=proofs();out.intents=intents();
        """)
        self.assertFalse(seen["pwHidden"])
        self.assertIn("Weaker: the gate is off.", seen["shown"])
        self.assertEqual([{"purpose": "policy.set_gate", "target": "a" * 64, "password": "pw-1"}], seen["proofs"])
        body = seen["intents"][0]
        self.assertEqual(("p" * 22, False, "the scanner is down"), (body["params"]["step_up"], body["params"]["enabled"], body["params"]["reason"]))

    def test_a_blank_reason_is_refused_on_the_page_before_anything_is_previewed(self) -> None:
        seen = self.gate_scenario("""
          boot(gateRoute(true));await sleep(120);await gateClick();field('admin-field-enabled').value='false';field('admin-field-reason').value='   ';
          E('admin-review').click();await sleep(120);out.error=said_('admin-sheet-error');out.previews=posted().length;out.proofs=proofs();
        """)
        self.assertIn("Say why you are changing the gate", seen["error"])
        self.assertEqual((0, []), (seen["previews"], seen["proofs"]))

    REPOS = r"""
const repoCard=()=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Which policy profile each repository uses');
"""

    def test_an_assignment_that_weakens_asks_for_the_password_and_sends_the_proof_for_its_plan_digest(self) -> None:
        seen = self.gate_scenario(self.REPOS + """
          boot(gateRoute(true));await sleep(120);buttons(repoCard())[0].click();await sleep(40);field('admin-field-profile').value='example-open';field('admin-field-reason').value='scratch copy';
          out.pwHiddenBefore=wrapOf('admin-field-password').hidden;E('admin-review').click();await sleep(120);out.pwHidden=wrapOf('admin-field-password').hidden;
          field('admin-field-password').value='pw-1';E('admin-confirm').click();await sleep(200);out.proofs=proofs();out.intents=intents();
        """)
        self.assertTrue(seen["pwHiddenBefore"])
        self.assertFalse(seen["pwHidden"])
        self.assertEqual([{"purpose": "policy.set_profile", "target": "a" * 64, "password": "pw-1"}], seen["proofs"])
        body = seen["intents"][0]
        self.assertEqual(("admin.repos.set_profile", "example/one", "p" * 22, "a" * 64, "example-open", "scratch copy"),
                         (body["intent_type"], body["target"], body["params"]["step_up"], body["params"]["plan_digest"], body["params"]["profile"], body["params"]["reason"]))

    def test_a_gate_neutral_assignment_asks_for_no_proof_and_sends_no_reason_when_none_was_typed(self) -> None:
        seen = self.gate_scenario(self.REPOS + """
          boot(gateRoute(false));await sleep(120);buttons(repoCard())[0].click();await sleep(40);field('admin-field-profile').value='example-open';
          E('admin-review').click();await sleep(120);out.pwHidden=wrapOf('admin-field-password').hidden;E('admin-confirm').click();await sleep(200);out.proofs=proofs();out.intents=intents();
        """)
        self.assertTrue(seen["pwHidden"])
        self.assertEqual([], seen["proofs"])
        self.assertNotIn("reason", seen["intents"][0]["params"])
        self.assertNotIn("step_up", seen["intents"][0]["params"])


class SetCheckFlowUnchangedTests(unittest.TestCase):
    """S8: the shared openAction step-up path still sends the static ``policy.set_check`` spec's fields (check_id and binding) and keeps its retry behaviour after PX-6a generalised it."""

    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + SECTIONS + CARD + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_preview_payload_failed_proof_retry_and_confirm(self) -> None:
        seen = self.scenario("""
          let tries=0;
          boot(ROUTE({'/api/v1/step-up':()=>{tries+=1;return tries===1?response(401,{error:{message:'bad'}}):STEP();}}));await sleep(120);
          await click('Change');field('admin-field-program').value='/usr/bin/other';
          E('admin-review').click();await sleep(120);out.pwHidden=field('admin-field-password')&&E('admin-fields').children.some(w=>w.hidden);
          field('admin-field-password').value='wrong';E('admin-confirm').click();await sleep(200);
          out.error=said_('admin-sheet-error');out.afterFail={intents:intents().length,pw:field('admin-field-password').value,reviewed:E('admin-confirm').disabled};
          E('admin-review').click();await sleep(120);field('admin-field-password').value='pw-2';E('admin-confirm').click();await sleep(200);
          out.previews=posted();out.proofs=proofs();out.intents=intents();out.message=said_('admin-message');
        """)
        self.assertIn("That password or code was not accepted", seen["error"])
        self.assertEqual({"intents": 0, "pw": "", "reviewed": True}, seen["afterFail"])
        self.assertEqual(2, len(seen["previews"]))
        self.assertEqual([("example/one/lint", {"based_on": 3, "argv": ["/usr/bin/other"]})] * 2, [(item["target"], item["params"]) for item in seen["previews"]])
        self.assertEqual([{"purpose": "policy.set_check", "check_id": "example/one/lint", "binding": "b" * 64, "password": password} for password in ("wrong", "pw-2")], seen["proofs"])
        self.assertEqual(1, len(seen["intents"]))
        self.assertEqual(("admin.policy.set_check", "p" * 22, ["/usr/bin/other"]), (seen["intents"][0]["intent_type"], seen["intents"][0]["params"]["step_up"], seen["intents"][0]["params"]["argv"]))
