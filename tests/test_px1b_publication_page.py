"""PX-1b: the review page publishes a PENDING publication the way ``forgecommand publication publish`` does (commands, "I have run them", attest, then verify), and offers
"Verify now" for a recorded one.

* The feed: ``posix`` only while nothing is recorded; a command bundle that is expired or invalidated is said plainly (never raised); the chain length is carried for the verify key.
* The page: the commands, the confirm step, attest before verify with the command line's keys, RECORDED offers verify only, rights hide the buttons.
* The session of a signed-in person holds the publication scope the two intents need; a device token issued with the dashboard-actions preset does not.
Real controller, database and Git for the feed; Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import attention, intents
from forgecommand.errors import ConductorError
from forgecommand.request_flow import RequestFlow
from forgecommand.settings_store import LOCK, SettingsStore
from tests import fast_fixtures
from tests.environment_advance_fixture import ReceiptFixture
from tests.password_world import PasswordWorld
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FeedTests(ReceiptFixture):
    def setUp(self) -> None:
        super().setUp()
        self.bare = self._registered_local_bare_authority()
        _execution, self.intent = self._approved(remote_url=str(self.bare))
        row = self.controller.db.query("SELECT task_id,repository_id,integration_sha FROM environment_publication_intents WHERE intent_id=?", (self.intent,))[0]
        self.task, self.sha = {"task_id": row["task_id"], "state": "ACCEPTED", "approved": True}, row["integration_sha"]
        self.summary = {"repository_id": row["repository_id"], "branch": "b", "candidate_sha": "c" * 40, "base_sha": "b" * 40}

    def facts(self) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return RequestFlow._publication_facts(connection, self.controller, self.task, self.summary)  # noqa: SLF001 - the test reads the facts the Review page is built from

    def test_a_pending_publication_carries_its_commands_and_the_chain_length(self) -> None:
        facts = self.facts()
        self.assertEqual(("PENDING", self.intent, self.sha[:12], 1), (facts["state"], facts["intent_id"], facts["commit"], facts["chain_length"]))
        self.assertTrue(any("push --porcelain" in line for line in facts["posix"]), facts["posix"])
        self.assertEqual([f"forgecommand publication publish {self.intent}"], facts["commands"], "the existing field is unchanged")
        self.assertNotIn("commands_unavailable", facts)

    def test_expired_or_invalidated_commands_are_said_plainly_not_raised(self) -> None:
        with mock.patch.object(type(self.controller), "environment_publication_commands", side_effect=ConductorError("publication commands are expired or locally invalidated")):
            facts = self.facts()
        self.assertEqual([], facts["posix"])
        self.assertIn("expired", facts["commands_unavailable"])
        self.assertIn("Nothing was recorded", facts["commands_unavailable"])
        self.assertNotIn("Traceback", facts["commands_unavailable"])
        self.assertEqual([f"forgecommand publication publish {self.intent}"], facts["commands"])

    def test_a_recorded_publication_has_no_commands_and_a_longer_chain(self) -> None:
        from forgecommand.intents import IntentService
        from forgecommand import cli
        from pathlib import Path
        service = IntentService(self.controller.db, root=self.controller.settings.root, controller_provider=lambda: self.controller)
        state_dir = Path(self.controller.settings.database).parent
        decider = attention.Decider(service, lambda t, target, params, *, key=None, precondition=None: cli._submit_local(service, state_dir, t, target, params, key=key, precondition=precondition))  # noqa: SLF001 - the CLI submit path the attention screen uses
        keys = attention.publication_keys(self.intent, self.sha, 1)
        params = {"attestation": "Operator confirmed in the app.", "reason": "Published manually; confirmed in the app", "idempotency_key": keys["attest"]}
        decider.submit("publication.attest", self.intent, params, key=f"attest:{keys['attest']}"[:128], precondition=decider.digest("publication.attest", self.intent))
        facts = self.facts()
        self.assertEqual(("RECORDED", 2), (facts["state"], facts["chain_length"]))
        self.assertNotIn("posix", facts)
        self.assertEqual([f"forgecommand publication publish {self.intent}"], facts["commands"])

    def test_the_session_holds_the_scope_and_the_dashboard_preset_does_not(self) -> None:
        self.assertIn("publication:approve", intents.SESSION_EXTRA_SCOPES)
        self.assertNotIn("publication:approve", intents.TOKEN_PRESETS["dashboard-actions"])
        self.assertLessEqual({"publication.attest", "publication.verify"}, intents.DASHBOARD_ACTIONS)


class SessionRefusalTests(PasswordWorld):
    """A signed-in session holds publication:approve to attest and verify, and (PX-1g) to approve a publication locally only with a fresh step-up proof bound to the plan digest."""

    def test_a_session_without_a_proof_cannot_approve_a_publication_locally_and_the_refusal_is_audited(self) -> None:
        answer = self.sign_up()
        digest = "a1" * 32
        params = {"plan": {"plan_digest": digest, "task_id": "T1"}, "confirm": digest, "reason": "r"}
        reading = self.service.precondition_digest("publication.approve_local", digest, params)
        envelope = self.service.new_envelope("publication.approve_local", digest, params, idempotency_key="px1b-approve-local", precondition_digest=reading)
        status, _h, body = self.post(envelope, answer["session"])
        self.assertEqual(403, status, body)
        self.assertIn("password or authenticator code on the Review page", body["message"])
        self.assertIn("Nothing was approved", body["message"])
        rows = self.db.query("SELECT actor, reason FROM audit_events WHERE event_type='INTENT_REFUSED' AND details_json LIKE '%publication.approve_local%'")
        self.assertEqual([self.principal_of(answer)], [row[0] for row in rows])
        self.assertIn("confirmation", rows[0][1])
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents WHERE intent_type='publication.approve_local'"))

    def test_the_same_session_is_not_refused_by_that_rule_for_attest(self) -> None:
        answer = self.sign_up()
        envelope = self.service.new_envelope("publication.attest", "no-such-intent", {"attestation": "a", "reason": "r", "idempotency_key": "k"}, idempotency_key="px1b-attest")
        status, _h, body = self.post(envelope, answer["session"])
        self.assertNotIn("cannot approve a publication locally", json.dumps(body))
        self.assertNotIn("does not include the", json.dumps(body))
        self.assertNotEqual(403, status, body)

    def test_a_full_session_lists_approve_local_and_a_restricted_one_does_not(self) -> None:      # (PX-1g-2: approve_local joins DASHBOARD_ACTIONS with the page)
        self.assertIn("publication.approve_local", intents.DASHBOARD_ACTIONS)
        answer = self.sign_up()
        status, _h, body = self.get("/api/v1/session", answer["session"])
        self.assertEqual(200, status)
        self.assertLessEqual({"publication.attest", "publication.verify", "publication.approve_local"}, set(body["actions"]))
        self.assertIn("publication:approve", body["scopes"])
        self.accounts.create("Reader", "operator", actor="test")
        reader = self.sign_up("Reader")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (self.principal_of(reader), "2026-01-01T00:00:00+00:00", "test"))
        status, _h, body = self.get("/api/v1/session", reader["session"])
        self.assertEqual(200, status)
        self.assertNotIn("publication.approve_local", body["actions"])
        self.assertNotIn("publication:approve", body["scopes"])


class VerifyLockTests(ReceiptFixture):
    """PX-1g-3 (L-a): verifying makes the controller run ``git ls-remote``.  Under the air-gapped lock, or when the settings cannot be read, only the workstation may do that."""

    def setUp(self) -> None:
        super().setUp()
        bare = self._registered_local_bare_authority()
        _execution, self.intent = self._approved(remote_url=str(bare))
        self.db = self.controller.db
        state_dir = os.path.dirname(str(self.controller.settings.database))
        self.service = intents.IntentService(self.db, root=self.controller_root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        self.local = intents.local_principal(state_dir)
        self.session = intents.Principal("pr-session", "human", frozenset({"read", "publication:approve"}), "token", token_id="ps-1", via="session")
        self.token = intents.Principal("pr-token", "human", frozenset({"read", "publication:approve"}), "token", token_id="tk-1")

    def ledger(self) -> int:
        return len(self.db.query("SELECT 1 FROM environment_publication_observations")) + len(self.db.query("SELECT 1 FROM manual_publication_records"))

    def verify(self, principal, key: str) -> dict:
        params = {"reason": "Published manually", "idempotency_key": key}
        digest = self.service.precondition_digest("publication.verify", self.intent, params, principal)
        return self.service.submit(principal, self.service.new_envelope("publication.verify", self.intent, params, idempotency_key=key, precondition_digest=digest))

    def locked(self, how: str):
        real = SettingsStore.current

        def current(store, connection=None):
            record = real(store, connection)
            return dataclasses.replace(record, readable=False, problem="unreadable") if how == "unreadable" else dataclasses.replace(record, values={**record.values, LOCK: True})
        return mock.patch.object(SettingsStore, "current", current)

    def test_session_and_token_verify_is_refused_before_any_remote_contact_under_the_lock_and_with_unreadable_settings(self) -> None:
        for how in ("lock", "unreadable"):
            for who in (self.session, self.token):
                before = self.ledger()
                with self.locked(how), mock.patch.object(type(self.controller), "verify_environment_publication", side_effect=AssertionError("contacted the remote")) as verify, \
                        mock.patch("forgecommand.environment_publication.subprocess.run", side_effect=AssertionError("ls-remote ran")):
                    answer = self.verify(who, f"k-{how}-{who.principal_id}")
                self.assertEqual("FAILED", answer["outcome"], answer)
                message = answer["error"]["message"]
                self.assertIn("contact the remote", message)
                self.assertIn("Nothing was contacted", message)
                self.assertIn(f"forgecommand publication publish {self.intent}", message)
                verify.assert_not_called()
                self.assertEqual(before, self.ledger(), "nothing is appended")

    def test_verify_is_unchanged_with_the_lock_off_and_at_the_workstation_with_the_lock_on(self) -> None:
        with mock.patch.object(type(self.controller), "verify_environment_publication", return_value={"receipt_state": "VERIFIED"}) as verify:
            answer = self.verify(self.session, "k-off")
            self.assertEqual("SUCCEEDED", answer["outcome"], answer)
            with self.locked("lock"):
                answer = self.verify(self.local, "k-workstation")
            self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertEqual(2, verify.call_count)

    def test_the_feed_carries_the_lock_state_for_a_recorded_publication_and_not_for_the_workstation(self) -> None:
        row = self.db.query("SELECT task_id FROM environment_publication_intents WHERE intent_id=?", (self.intent,))[0]
        viewers = {"session": mock.Mock(is_local=False), "workstation": mock.Mock(is_local=True)}
        for name, viewer in viewers.items():
            for how in (None, "lock", "unreadable"):
                facts = {"published": False, "intent_id": self.intent, "state": "RECORDED"}
                if how is None:
                    RequestFlow._verify_lock_facts(self.controller, facts, viewer)  # noqa: SLF001 - the feed's helper
                else:
                    with self.locked(how):
                        RequestFlow._verify_lock_facts(self.controller, facts, viewer)  # noqa: SLF001
                expected = how is not None and name == "session"
                self.assertEqual(expected, facts.get("verify_locked", False), (name, how, row["task_id"]))
                if expected:
                    self.assertEqual(f"forgecommand publication publish {self.intent}", facts["verify_command"])
        none_published = {"published": True, "intent_id": self.intent}
        with self.locked("lock"):
            RequestFlow._verify_lock_facts(self.controller, none_published, viewers["session"])  # noqa: SLF001
        self.assertNotIn("verify_locked", none_published)


class SchemaScopeTests(unittest.TestCase):
    def test_the_schema_scope_enum_equals_the_intent_scopes(self) -> None:
        schema = json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/controller-intent-v1.schema.json").read_text())
        self.assertEqual(sorted(intents.SCOPES), sorted(schema["$defs"]["scopes"]["enum"]))


SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
(async()=>{
  const input=JSON.parse(process.env.CASE);
  const w=win('/review/'+RID);
  const sent=[],reads=[];
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){const e=JSON.parse(options.body);sent.push(e);
      return response(200,{outcome:'SUCCEEDED',result:e.intent_type==='publication.verify'?{receipt_state:input.receipt}:{}});}
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:input.actions});
    if(url.indexOf('/api/v1/intents/precondition')===0){reads.push(sent.map(e=>e.intent_type).join(',')+'|'+url);return response(200,{precondition_digest:'a'.repeat(64),facts:{}});}
    if(url.indexOf('/review')>0)return response(200,input.page);
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);
  const section=all(ids.tasks,n=>n.className==='panel review-task')[0];
  const out={text:section.textContent,buttons:buttons(section).map(b=>b.textContent)};
  if(input.click){
    labelled(section,input.click).click();await sleep(80);
    out.sheetTitle=ids['sheet-title'].textContent;out.sheetBody=ids['sheet-body'].textContent;out.sentBeforeConfirm=sent.length;out.confirmDisabled=ids['sheet-confirm'].disabled;
    if(input.confirm){ids['sheet-confirm'].click();await sleep(200);}
    out.sent=sent.map(e=>[e.intent_type,e.target,e.params,e.precondition_digest,e.idempotency_key]);out.reads=reads;out.status=doc.getElementById('action-status').textContent;
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

COMMANDS = ["git -C /example/checkout fetch --no-tags /example/wt abc", "git -C /example/checkout push --porcelain origin abc:refs/heads/manual-release"]


def publication(state: str, **over: object) -> dict:
    base = {"published": False, "remote_branch": "refs/heads/manual-release", "remote_link": None, "commands": ["forgecommand publication publish pi-1"], "state": state, "remote": "origin",
            "commit": "0123456789abcdef"[:12], "intent_id": "pi-1", "chain_length": 1}
    if state == "PENDING":
        base["posix"] = COMMANDS
    base.update(over)
    return base


def play(case: unittest.TestCase, state: str, *, actions: list[str], click: str = "", confirm: bool = False, receipt: str = "VERIFIED", **over: object) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    entry = {"task_id": "T-1", "title": "Change", "state": "ACCEPTED", "state_label": "Done", "approved": True, "repository_id": "example/project", "can_cancel": False, "waiting": None,
             "summary": None, "choices": [], "publication": publication(state, **over), "stopped": None, "folder": None}
    request = {"request_id": "rq-0123456789abcdef", "text": "Change", "state": "APPROVED", "state_label": "Approved", "state_attention": False, "risk": "LOW", "repository_id": "example/project", "new_project": None}
    page = {"request": request, "result": None, "tasks": [entry], "next_steps": []}
    case_input = {"page": page, "actions": actions, "click": click, "confirm": confirm, "receipt": receipt}
    done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps(case_input)})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


BOTH = ["publication.attest", "publication.verify"]


class PageTests(unittest.TestCase):
    def test_pending_shows_the_commands_and_the_button_and_nothing_is_sent_before_confirm(self) -> None:
        seen = play(self, "PENDING", actions=BOTH, click="I have run them")
        for line in COMMANDS:
            self.assertIn(line, seen["text"])
        self.assertEqual(["I have run them"], seen["buttons"])
        self.assertEqual(("Record that you ran the commands", 0, False), (seen["sheetTitle"], seen["sentBeforeConfirm"], seen["confirmDisabled"]))
        self.assertIn("manual-release", seen["sheetBody"])
        self.assertEqual(["|/api/v1/intents/precondition?type=publication.attest&target=pi-1"], seen["reads"], "the attest digest is read before the sheet is shown")

    def test_confirming_attests_then_verifies_with_the_command_lines_keys(self) -> None:
        seen = play(self, "PENDING", actions=BOTH, click="I have run them", confirm=True)
        self.assertEqual(["publication.attest", "publication.verify"], [row[0] for row in seen["sent"]])
        keys = attention.publication_keys("pi-1", "0123456789ab", 1)
        verify_keys = attention.publication_keys("pi-1", "0123456789ab", 2)
        attest, verify = seen["sent"]
        self.assertEqual(f"attest:{keys['attest']}"[:128], attest[4])
        self.assertEqual(keys["attest"], attest[2]["idempotency_key"])
        self.assertIn("pi-1", attest[2]["attestation"])
        self.assertIn("0123456789ab", attest[2]["attestation"])
        self.assertEqual(f"verify:{verify_keys['verify']}"[:128], verify[4])
        self.assertEqual(verify_keys["verify"], verify[2]["idempotency_key"])
        self.assertEqual("a" * 64, verify[3])
        self.assertEqual(["publication.attest", "publication.verify"], [r.split("|")[1].split("type=")[1].split("&")[0] for r in seen["reads"]], "each digest is read in order, the verify one after the attest")
        self.assertTrue(seen["reads"][1].startswith("publication.attest|"), "the verify digest is read after the attest was sent")
        self.assertIn("Verified: the controller observed", seen["status"])

    def test_a_remote_that_cannot_be_checked_is_said_in_the_command_lines_words(self) -> None:
        seen = play(self, "PENDING", actions=BOTH, click="I have run them", confirm=True, receipt="UNKNOWN")
        self.assertIn(attention._VERIFICATION_WORDS["UNKNOWN"], seen["status"])  # noqa: SLF001 - the page must show the module's own verification words

    def test_recorded_offers_verify_now_only_and_sends_only_verify(self) -> None:
        seen = play(self, "RECORDED", actions=BOTH, click="Verify now", chain_length=2)
        self.assertEqual(["Verify now"], seen["buttons"])
        self.assertIn(attention._VERIFICATION_WORDS["RECORDED"], seen["text"])  # noqa: SLF001 - the page must show the module's own verification words
        self.assertNotIn("I have run them", seen["buttons"])
        self.assertEqual(0, seen["sentBeforeConfirm"], "the confirm step comes first")
        done = play(self, "RECORDED", actions=BOTH, click="Verify now", confirm=True, chain_length=2)
        self.assertIn(attention._VERIFICATION_WORDS["VERIFIED"], done["status"])  # noqa: SLF001 - the page must show the module's own verification words
        keys = attention.publication_keys("pi-1", "0123456789ab", 2)
        self.assertEqual([["publication.verify", "pi-1", {"reason": "Published manually; confirmed in the app", "idempotency_key": keys["verify"]}, "a" * 64, f"verify:{keys['verify']}"[:128]]], done["sent"])

    def test_the_buttons_are_hidden_when_the_viewer_cannot_send_them(self) -> None:
        for actions in ([], ["publication.verify"], ["publication.attest"]):
            self.assertEqual([], play(self, "PENDING", actions=actions)["buttons"], actions)
        self.assertEqual([], play(self, "RECORDED", actions=["publication.attest"])["buttons"])
        self.assertEqual(["Verify now"], play(self, "RECORDED", actions=["publication.verify"])["buttons"])

    def test_expired_commands_show_the_sentence_and_no_button(self) -> None:
        seen = play(self, "PENDING", actions=BOTH, posix=[], commands_unavailable="The commands for this publication have expired. Nothing was recorded.")
        self.assertIn("have expired", seen["text"])
        self.assertEqual([], seen["buttons"])

    def test_locked_shows_the_workstation_command_instead_of_the_button_and_unlocked_says_the_remote_is_contacted(self) -> None:
        command = "forgecommand publication publish pi-1"
        seen = play(self, "RECORDED", actions=BOTH, verify_locked=True, verify_command=command, chain_length=2)
        self.assertEqual([], seen["buttons"])
        self.assertIn(command, seen["text"])
        self.assertIn("locked off the network", seen["text"])
        open_seen = play(self, "RECORDED", actions=BOTH, chain_length=2)
        self.assertEqual(["Verify now"], open_seen["buttons"])
        self.assertIn("contact the remote repository now", open_seen["text"])
        self.assertNotIn("locked off the network", open_seen["text"])

    def test_a_verified_publication_has_no_button(self) -> None:
        self.assertEqual([], play(self, "VERIFIED", actions=BOTH, published=True)["buttons"])


if __name__ == "__main__":
    unittest.main()
