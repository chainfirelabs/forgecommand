"""FC-PX-9 W2: an administrator confirms, queues and asks the controller to start an environment from the app.

Real controller, database and Git; the intent pipeline is driven in process (the real signed-in requests over HTTP are recorded in the package's result file).  No port, no network, no model.
* confirm: admin level with a live admin session, a single-use step-up proof bound to the preview digest, spent before any checkout is read;
* execute: queued-only evidence, an unknown saga refused plainly, a repeat follows the ledger's idempotent retry;
* advance: only a mark is written; the controller's tick performs at most one request per pass, and every switch, expiry, requester and finished-execution rule holds;
* N1: with a switch on, no reviewer (model call) runs from a performed or requested advance;
* every audit row and stored result holds ids and digests only (no path, no preview body, no exception text).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from forgecommand import accounts as acc
from forgecommand import admin as admin_module
from forgecommand import cli, environment_app,environment_requests, step_up as step_up_module
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.intents import LARGE_BODY_INTENTS, STEP_UP_INTENTS, IntentForbidden, IntentInvalid, Principal
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.password_world import GOOD
from tests import test_p6_02_environment_checks as p6_02
from tests.test_px9_environment_draft import ID, SCOPES, SECOND, DraftWorld

CONFIRM, EXECUTE, ADVANCE = "environment.confirm", "environment.execute", "environment.advance"
NEW_EVENTS = ("ENVIRONMENT_CONFIRM_REQUESTED", "ENVIRONMENT_EXECUTE_REQUESTED", "ENVIRONMENT_ADVANCE_REQUESTED", "ENVIRONMENT_ADVANCE_TAKEN", "ENVIRONMENT_ADVANCE_PERFORMED", "ENVIRONMENT_ADVANCE_DROPPED")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ConfirmWorld(DraftWorld):
    # ---- helpers
    def account_id(self, principal: Principal) -> str:
        return str(acc.account_of_principal(self.controller.db, principal.principal_id)["account_id"])

    def proof(self, principal: Principal | None = None, target: str = "", purpose: str = step_up_module.ENVIRONMENT_CONFIRM) -> str:
        principal = principal or self.admin
        proof, _record = self.service.step_ups.issue(session=str(principal.token_id), account_id=self.account_id(principal), purpose=purpose, target=target, method="password")
        return proof

    def confirm(self, envelope: dict, *, principal: Principal | None = None, proof: str | None = "", digest: str | None = None, **extra: object) -> dict:
        digest = digest or envelope["payload_sha256"]
        params: dict = {"preview": envelope, "confirm": digest, "reason": "confirm this environment", **extra}
        if proof == "":
            proof = self.proof(principal, digest)
        return self.send_with_proof(principal or self.admin, digest, params, proof)

    def send_with_proof(self, principal: Principal, digest: str, params: dict, proof: str | None, *, key: str | None = None) -> dict:
        """A proof is never part of the precondition (it must not be in a web address); it is added to the body only."""
        precondition = self.service.precondition(CONFIRM, digest, params)["precondition_digest"]
        body = dict(params) if proof is None else {**params, "step_up": proof}
        envelope = self.service.new_envelope(CONFIRM, digest, body, idempotency_key=key or "c-" + digest[:16] + "-" + str(len(self.marks())) + str(proof)[:6], precondition_digest=precondition)
        return self.service.submit(principal, envelope)

    def confirmed(self, ids: list[str] | None = None) -> str:
        answer = self.confirm(self.drafted(ids))
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        return str(answer["result"]["saga_id"])

    def execute(self, saga_id: str, *, principal: Principal | None = None) -> dict:
        return self.send(principal or self.admin, EXECUTE, saga_id, {"saga_id": saga_id, "reason": "queue this environment"})

    def queued(self, ids: list[str] | None = None) -> str:
        answer = self.execute(self.confirmed(ids))
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        return str(answer["result"]["execution_id"])

    def advance(self, execution_id: str, *, principal: Principal | None = None, **extra: object) -> dict:
        return self.send(principal or self.admin, ADVANCE, execution_id, {"execution_id": execution_id, "reason": "start the ready parts", **extra})

    def switch(self, key: str, on: bool) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,'2026-01-01T00:00:00Z') ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, "true" if on else "false"))

    def marks(self) -> list:
        return self.controller.db.query("SELECT key,value FROM controller_metadata WHERE key>=? AND key<?", (environment_requests.MARK_PREFIX, environment_requests.MARK_END))

    def audit(self, event: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))]

    def new_audit_text(self) -> str:
        rows = self.controller.db.query(f"SELECT * FROM audit_events WHERE event_type IN ({','.join('?' for _ in NEW_EVENTS)})", NEW_EVENTS)
        return json.dumps([dict(row) for row in rows], default=str)

    def words(self, answer: dict) -> str:
        self.assertEqual("FAILED", answer["outcome"], answer)
        return json.dumps(answer)

    def refused_text(self, call) -> str:
        """The plain words of a refusal, whether the pipeline raised it or answered FAILED."""
        try:
            answer = call()
        except Exception as exc:  # noqa: BLE001 - the test reads the words of whichever refusal the pipeline chose
            return str(exc)
        self.assertEqual("FAILED", answer["outcome"], answer)
        return json.dumps(answer)

    def mark_age(self, execution_id: str, age: timedelta) -> None:
        key = environment_requests.MARK_PREFIX + execution_id
        row = self.controller.db.query("SELECT value FROM controller_metadata WHERE key=?", (key,))[0]
        body = json.loads(row["value"])
        body["requested_at"] = (datetime.now(UTC) - age).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE controller_metadata SET value=? WHERE key=?", (json.dumps(body, sort_keys=True, separators=(",", ":")), key))

    def perform(self, report: list | None = None) -> tuple[list[str], mock.Mock]:
        with mock.patch.object(self.controller, "environment_advance", return_value=[{"execution_id": "x", "node_id": "n", "blocked": ["DEPENDENCIES_PENDING"]}] if report is None else report) as advance:
            return self.controller.perform_environment_advance_requests(), advance


class ConfirmTests(ConfirmWorld):
    def test_confirm_with_a_step_up_binds_the_saga_and_stores_ids_and_digests_only(self) -> None:
        envelope = self.drafted()
        before = self.state_rows()
        answer = self.confirm(envelope)
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        result = answer["result"]
        self.assertEqual((envelope["payload_sha256"], 1), (result["preview_digest"], result["member_count"]))
        self.assertTrue(result["saga_id"].startswith("saga-"))
        self.assertNotIn("preview", result)
        after = self.state_rows()
        self.assertEqual((before[0] + 1, before[2]), (after[0], after[2]), "one saga, no execution")
        self.assertEqual(1, len(self.audit("ENVIRONMENT_CONFIRM_REQUESTED")))
        text = self.new_audit_text() + json.dumps([dict(row) for row in self.controller.db.query("SELECT result_json FROM controller_intents WHERE intent_type=?", (CONFIRM,))])
        self.assert_no_path(text)
        self.assertNotIn("environment_spec", text)
        self.assertNotIn(answer.get("step_up", "none-given"), text)

    def test_confirm_is_in_the_large_body_and_step_up_sets_and_the_purpose_exists(self) -> None:
        self.assertIn(CONFIRM, LARGE_BODY_INTENTS)
        self.assertIn(CONFIRM, STEP_UP_INTENTS)
        self.assertIn(step_up_module.ENVIRONMENT_CONFIRM, step_up_module.PURPOSES)

    def test_confirm_without_a_step_up_is_refused_and_writes_nothing(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        text = self.refused_text(lambda: self.confirm(envelope, proof=None))
        self.assertIn("proof is missing", text)
        self.assertEqual(before, self.state_rows())

    def test_confirm_with_no_check_catalog_is_refused_and_writes_nothing(self) -> None:
        """R49 item 1: with no check catalog the controller's authority export refuses before the ledger is reached, so no saga without a catalog digest is recorded."""
        envelope, before = self.drafted(), self.state_rows()
        body = {key: value for key, value in self.controller.policy_body.items() if key != "check_catalog"}
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            text = self.refused_text(lambda: self.confirm(envelope))
        self.assertIn("the controller has no check catalog", text)
        self.assertIn("Nothing was recorded", text)
        self.assertIn("forgecommand policy set check", text)      # R49 item 2d: the real fix, the same two steps as the ledger's refusal
        self.assertIn("Policies > Checks > Add a check", text)
        self.assertNotIn("Draft it again and confirm that preview", text)      # that preview can never be confirmed while there is no catalog
        self.assertEqual(before, self.state_rows())
        self.assertEqual([], self.controller.db.query("SELECT * FROM audit_events WHERE event_type='ENVIRONMENT_SAGA_PREPARED'"))

    def test_a_reused_proof_is_refused(self) -> None:
        envelope = self.drafted()
        proof = self.proof(target=envelope["payload_sha256"])
        self.assertEqual("SUCCEEDED", self.confirm(envelope, proof=proof)["outcome"])
        before = self.state_rows()
        self.assertIn("already used", self.refused_text(lambda: self.send_with_proof(self.admin, envelope["payload_sha256"], {"preview": envelope, "confirm": envelope["payload_sha256"], "reason": "again"}, proof, key="again")))
        self.assertEqual(before, self.state_rows())

    def test_a_proof_for_another_target_or_purpose_is_refused_and_spent(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        for proof in (self.proof(target="b" * 64), self.proof(target=envelope["payload_sha256"], purpose=step_up_module.PUBLICATION)):
            with self.subTest():
                self.assertIn("different action", self.refused_text(lambda: self.confirm(envelope, proof=proof)))
        self.assertEqual(before, self.state_rows())

    def test_a_proof_earned_by_another_session_is_refused(self) -> None:
        envelope = self.drafted()
        stolen = self.proof(self.operator, envelope["payload_sha256"])
        self.assertIn("different action", self.refused_text(lambda: self.confirm(envelope, proof=stolen)))

    def test_the_proof_is_spent_before_any_checkout_is_read(self) -> None:
        envelope = self.drafted()
        with mock.patch.object(self.controller, "environment_authority_export", side_effect=AssertionError("a Git read happened")) as read, \
                mock.patch.object(environment_requests, "reinspect_registered", side_effect=AssertionError("a Git read happened")):
            self.assertIn("proof is missing", self.refused_text(lambda: self.confirm(envelope, proof=None)))
            self.assertIn("not accepted", self.refused_text(lambda: self.confirm(envelope, proof="not-a-proof")))
        read.assert_not_called()

    def test_a_wrong_digest_is_refused(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        wrong = "c" * 64
        self.assertIn("not this preview's digest", self.refused_text(lambda: self.confirm(envelope, digest=wrong, proof=self.proof(target=wrong))))
        self.assertEqual(before, self.state_rows())

    def test_a_tampered_preview_with_its_digest_kept_is_refused_at_confirm(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        tampered = json.loads(json.dumps(envelope))
        tampered["payload"]["environment_spec"]["payload"]["risk"] = "LOW" if tampered["payload"]["environment_spec"]["payload"].get("risk") != "LOW" else "HIGH"
        text = self.refused_text(lambda: self.confirm(tampered, digest=envelope["payload_sha256"]))
        self.assertIn("Draft the environment again", text)
        self.assertEqual(before, self.state_rows())

    def test_a_moved_checkout_is_refused_with_the_draft_it_again_words_and_nothing_is_written(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        (self.repo / "src" / "fixture.py").write_text("value = 'changed after the preview'\n")
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qam", "moves head"], check=True)
        text = self.refused_text(lambda: self.confirm(envelope))
        self.assertIn(environment_app.CHANGED_WORDS.split(":")[0][:40], text)
        self.assertEqual(before, self.state_rows())
        self.assert_no_path(text)

    def test_an_unrelated_repository_off_its_branch_is_named_and_nothing_is_written(self) -> None:
        envelope, before = self.drafted(), self.state_rows()
        subprocess.run(["git", "-C", str(self.successor), "checkout", "-q", "-b", "feature"], check=True)
        text = self.refused_text(lambda: self.confirm(envelope))
        self.assertIn(SECOND, text)
        self.assertEqual(before, self.state_rows())
        self.assert_no_path(text)

    def test_a_600_kib_body_is_refused_before_parsing(self) -> None:
        envelope = self.drafted()
        params = {"preview": envelope, "confirm": envelope["payload_sha256"], "reason": "x" * 400, "padding": "a" * (600 * 1024)}
        with mock.patch.object(environment_requests, "validate_confirm") as parsed, self.assertRaisesRegex(IntentInvalid, "larger than"):
            self.service.submit(self.admin, self.service.new_envelope(CONFIRM, envelope["payload_sha256"], params))
        parsed.assert_not_called()

    def test_confirm_twice_follows_the_ledgers_idempotent_retry(self) -> None:
        envelope = self.drafted()
        first = self.confirm(envelope)
        second = self.confirm(envelope)
        self.assertEqual(first["result"]["saga_id"], second["result"]["saga_id"])
        self.assertEqual(1, self.state_rows()[0])

    def test_the_same_plan_drafted_with_another_description_is_refused_plainly(self) -> None:
        """R49 item 2c: a description is not part of the plan's identity, so a second draft that differs only there is a new preview of an
        environment already confirmed.  The ledger allows one confirmation per plan; the refusal says so plainly, not as a database error."""
        first = self.draft(prompt="Tidy the first module.")["once"]["preview"]
        saga_id = self.confirm(first)["result"]["saga_id"]
        second = self.draft(prompt="Tidy the second module.")["once"]["preview"]
        self.assertNotEqual(first["object_id"], second["object_id"])
        self.assertEqual(first["payload"]["environment_spec"]["object_id"], second["payload"]["environment_spec"]["object_id"])
        before = self.state_rows()
        text = self.refused_text(lambda: self.confirm(second))
        self.assertIn(f"This plan is already confirmed as environment {saga_id}, from another draft, so nothing was changed.", text)
        self.assertIn("A new description alone does not make a new environment", text)
        self.assertIn("It is in the Environments list as confirmed. Use Queue it there.", text)
        self.assertNotIn("UNIQUE", text)
        self.assertNotIn("IntegrityError", text)
        self.assertEqual(before, self.state_rows(), "nothing was written")

    def test_the_step_up_endpoint_issues_a_proof_for_this_purpose_and_the_confirm_spends_it(self) -> None:
        self.service.credentials._n = 16  # noqa: SLF001 - the test sets the store's work factor low so the hashing stays fast
        code = self.service.credentials.issue_setup_code("Alex", actor="test")["once"]["setup_code"]
        self.service.credentials.sign_in_with_setup_code(code, GOOD, None, remember=False, address="127.0.0.1")
        envelope = self.drafted()
        digest = envelope["payload_sha256"]
        granted = self.service.step_up(self.admin, {"purpose": step_up_module.ENVIRONMENT_CONFIRM, "target": digest, "password": GOOD}, address="127.0.0.1")
        self.assertEqual((step_up_module.ENVIRONMENT_CONFIRM, digest), (granted["step_up"]["purpose"], granted["step_up"]["target"]))
        self.assertEqual("SUCCEEDED", self.confirm(envelope, proof=granted["step_up"]["proof"])["outcome"])
        with self.assertRaises(IntentInvalid):
            self.service.step_up(self.admin, {"purpose": step_up_module.ENVIRONMENT_CONFIRM, "target": "short", "password": GOOD}, address="127.0.0.1")
        with self.assertRaises(IntentForbidden):
            self.service.step_up(self.operator, {"purpose": step_up_module.ENVIRONMENT_CONFIRM, "target": digest, "password": GOOD}, address="127.0.0.1")


class NoFactorWordsTests(ConfirmWorld):
    """A refusal about a draft made on the web must not send the person to a command that cannot take that draft."""

    LIMIT = "forgecommand environment confirm cannot take a draft made on the web"

    def test_the_command_needs_a_preview_file_and_the_controller_keeps_no_copy_of_a_web_draft(self) -> None:
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["environment", "confirm"])
        for option in ("--preview", "--registry", "--policy", "--confirm"):
            self.assertIn(option, stream.getvalue())
        self.assertIn("environment_spec", json.dumps(self.drafted()))
        stored = json.dumps([dict(row) for row in self.controller.db.query("SELECT * FROM controller_intents")], default=str)
        self.assertNotIn("environment_spec", stored)

    def test_an_account_with_no_factor_is_not_sent_to_the_command_with_a_web_draft(self) -> None:
        digest = self.drafted()["payload_sha256"]
        with self.assertRaises(IntentForbidden) as caught:
            self.service.step_up(self.admin, {"purpose": step_up_module.ENVIRONMENT_CONFIRM, "target": digest, "password": GOOD}, address="127.0.0.1")
        said = str(caught.exception)
        self.assertIn(self.LIMIT, said)
        self.assertNotIn("Confirm it at the workstation command line", said)
        self.assertNotIn("turn on an authenticator on the Account page", said)      # an identity-provider account has no way to do that
        self.assertIn("one-time setup code", said)
        self.assertIn("ask an administrator whose account has one", said)
        self.assertIn("Nothing was confirmed", said)

    def test_the_other_step_up_refusals_say_what_the_command_confirms(self) -> None:
        asked = {"purpose": step_up_module.ENVIRONMENT_CONFIRM, "target": "a" * 64, "password": GOOD}
        with self.assertRaises(IntentForbidden) as operator:
            self.service.step_up(self.operator, asked, address="127.0.0.1")
        self.assertIn(self.LIMIT, str(operator.exception))
        self.assertNotIn("or confirm at the workstation command line", str(operator.exception))
        with self.assertRaises(IntentForbidden) as robot:
            self.service.step_up(self.robot, asked, address="127.0.0.1")
        self.assertIn("needs none for a preview made there (forgecommand environment confirm)", str(robot.exception))


class ExecuteTests(ConfirmWorld):
    def test_execute_queues_a_confirmed_saga_and_records_ids_only(self) -> None:
        saga_id = self.confirmed()
        answer = self.execute(saga_id)
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        result = answer["result"]
        self.assertTrue(result["execution_id"].startswith("execution-"))
        self.assertGreaterEqual(result["queued_nodes"], 1)
        self.assertEqual(1, self.state_rows()[2])
        self.assertEqual(1, len(self.audit("ENVIRONMENT_EXECUTE_REQUESTED")))
        self.assert_no_path(self.new_audit_text())

    def test_an_unknown_saga_is_refused_plainly(self) -> None:
        before = self.state_rows()
        self.assertIn("not confirmed here", self.words(self.execute("saga-" + "0" * 48)))
        self.assertEqual(before, self.state_rows())

    def test_executing_twice_follows_the_ledgers_idempotent_retry(self) -> None:
        saga_id = self.confirmed()
        first, second = self.execute(saga_id), self.execute(saga_id)
        self.assertEqual("SUCCEEDED", second["outcome"], second)
        self.assertEqual(first["result"]["execution_id"], second["result"]["execution_id"])
        self.assertEqual(1, self.state_rows()[2])

    def test_a_saga_stored_without_a_check_catalog_is_not_said_to_have_changed(self) -> None:
        """R49 item 2a: a saga recorded before confirm refused a missing catalog has no catalog digest and can never be queued; the words say that."""
        saga_id = self.confirmed()
        row = self.controller.db.query("SELECT payload_json FROM environment_sagas WHERE saga_id=?", (saga_id,))[0]
        body = {key: value for key, value in json.loads(row["payload_json"]).items() if key not in ("check_catalog_digest", "authority_digest")}      # the shape a command-line confirm stored with no catalog
        with self.controller.db.transaction() as connection:      # stored rows are append-only; the test rewrites one to stand for a saga recorded with no catalog
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='environment_sagas_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER environment_sagas_immutable_update")
            connection.execute("UPDATE environment_sagas SET payload_json=?,payload_sha256=? WHERE saga_id=?",
                               (canonical_json_bytes(body).decode("utf-8"), hashlib.sha256(canonical_json_bytes(body)).hexdigest(), saga_id))
            connection.execute(trigger)
        before = self.state_rows()
        text = self.words(self.execute(saga_id))
        self.assertIn("This environment was confirmed without a check catalog, so it can never be queued, and nothing was queued.", text)
        self.assertNotIn("changed since", text)
        self.assertIn("The new draft gets a new environment id", text)
        self.assertEqual(before, self.state_rows())

    def test_a_check_changed_since_the_confirmation_is_said_to_have_changed(self) -> None:
        saga_id = self.confirmed()
        body = json.loads(json.dumps(self.controller.policy_body))
        body["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"] = ["/bin/true", "changed"]
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            text = self.words(self.execute(saga_id))
        self.assertIn("The checks the controller offers changed since this environment was confirmed, so nothing was queued.", text)


class WhoMayTests2(ConfirmWorld):
    PARAMS = {CONFIRM: ("a" * 64, {"preview": {"object_id": "p"}, "confirm": "a" * 64, "reason": "r"}),
              EXECUTE: ("saga-x", {"saga_id": "saga-x", "reason": "r"}),
              ADVANCE: ("execution-" + "a" * 48, {"execution_id": "execution-" + "a" * 48, "reason": "r"})}

    def refused(self, principal: Principal, intent: str) -> str:
        target, params = self.PARAMS[intent]
        digest = self.service.precondition(intent, target, params)["precondition_digest"]
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="w-" + intent, precondition_digest=digest)
        with self.assertRaises(IntentForbidden) as caught:
            self.service.submit(principal, envelope)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM controller_intents WHERE intent_type=? AND outcome='SUCCEEDED'", (intent,)))
        return str(caught.exception)

    def test_read_only_operator_automation_and_a_missing_session_are_refused_on_every_intent(self) -> None:
        for intent in self.PARAMS:
            with self.subTest(intent=intent):
                self.assertIn("read-only", self.refused(self.reader, intent))
                self.assertIn("administrator", self.refused(self.operator, intent))
                self.assertIn("human principal", self.refused(self.robot, intent))
        self.service.admin_sessions.end(self.admin.token_id, "test")
        for intent in self.PARAMS:
            self.assertIn("Start an admin session", self.refused(self.admin, intent))

    def test_the_emergency_administrator_and_the_workstation_are_refused_on_every_intent(self) -> None:
        emergency = Principal(admin_module.EMERGENCY_ACTOR, "human", frozenset({"read"}), "emergency", "emergency-key")
        with mock.patch.object(self.service.emergency, "touch_key", return_value=True):
            for intent in self.PARAMS:
                self.assertIn("so the emergency administrator, an automation token", self.refused(emergency, intent))
        for intent in self.PARAMS:
            for method in ("local", "socket"):
                self.refused(Principal("local:uid:1000", "human", frozenset(SCOPES), method, None), intent)
        self.assertEqual([], self.marks())

    def test_a_path_directory_registry_or_policy_key_is_refused_on_every_intent(self) -> None:
        for intent, (target, params) in self.PARAMS.items():
            for key in ("directory", "path", "registry", "policy"):
                with self.subTest(intent=intent, key=key), self.assertRaisesRegex(IntentInvalid, "never accepted"):
                    self.send(self.admin, intent, target, {**params, key: str(self.repo)})

    def test_advance_never_accepts_a_node_list(self) -> None:
        execution_id = self.queued()
        for field in ("nodes", "node_ids", "node_id", "node"):
            with self.subTest(field=field), self.assertRaisesRegex(IntentInvalid, "never names them"):
                self.advance(execution_id, **{field: ["root"] if field != "node_id" and field != "node" else "root"})
        self.assertEqual([], self.marks())

    def test_a_malformed_execution_id_is_refused_before_any_lookup(self) -> None:
        with mock.patch.object(self.controller.contract_ledger, "environment_execution_status", side_effect=AssertionError("looked up")), self.assertRaisesRegex(IntentInvalid, "execution-"):
            self.send(self.admin, ADVANCE, "execution-XYZ", {"execution_id": "execution-XYZ", "reason": "r"})


class AdvanceRequestTests(ConfirmWorld):
    def test_a_request_writes_one_mark_and_one_audit_row_and_nothing_else_runs(self) -> None:
        execution_id = self.queued()
        with mock.patch.object(self.controller, "environment_advance", side_effect=AssertionError("the request must not advance")), \
                mock.patch.object(self.controller, "_review_environment_candidate", side_effect=AssertionError("no reviewer in a request")), \
                mock.patch.object(self.controller, "environment_authority_export", side_effect=AssertionError("no Git read in a request")), \
                mock.patch.object(self.controller, "_prepare_environment_root", side_effect=AssertionError("no worktree in a request")):
            answer = self.advance(execution_id)
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        self.assertEqual("REQUESTED", answer["result"]["status"])
        self.assertIn("starts the eligible parts on its next pass", answer["result"]["words"])
        marks = self.marks()
        self.assertEqual(1, len(marks))
        body = json.loads(marks[0]["value"])
        self.assertEqual({"account_id", "actor", "intent_id", "reason_digest", "requested_at"}, set(body))
        self.assertEqual(self.account_id(self.admin), body["account_id"])
        self.assertEqual(1, len(self.audit("ENVIRONMENT_ADVANCE_REQUESTED")))
        self.assert_no_path(self.new_audit_text())

    def test_a_second_request_while_one_is_pending_says_already_requested_and_writes_nothing_new(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        before = self.marks()
        answer = self.send(self.admin, ADVANCE, execution_id, {"execution_id": execution_id, "reason": "ask again"}, key="second")
        self.assertEqual("ALREADY_REQUESTED", answer["result"]["status"])
        self.assertEqual([dict(row) for row in before], [dict(row) for row in self.marks()])

    def test_every_controller_switch_refuses_the_request_with_the_cause_and_no_next_pass_promise(self) -> None:
        execution_id = self.queued()
        for key in ("paused", "workers_drain", "emergency_stop"):
            with self.subTest(switch=key):
                self.switch(key, True)
                text = self.refused_text(lambda: self.advance(execution_id))
                self.assertIn("Nothing was requested. Ask again after the switch is turned off.", text)
                self.assertNotIn("starts on the next pass", text)
                self.assertEqual([], self.marks())
                self.switch(key, False)
        self.assertEqual("SUCCEEDED", self.advance(execution_id)["outcome"])

    def test_an_unknown_or_finished_or_cancelled_execution_is_refused(self) -> None:
        self.assertIn("not queued here", self.words(self.advance("execution-" + "0" * 48)))
        execution_id = self.queued()
        with mock.patch.object(self.controller.contract_ledger, "environment_execution_status", return_value={"state": "CANCELED", "nodes": []}):
            self.assertIn("finished or was canceled", self.words(self.advance(execution_id)))
        self.assertEqual([], self.marks())


class PerformTests(ConfirmWorld):
    def test_a_mark_is_taken_and_performed_with_the_requesters_actor_in_job_mode_with_launch_allowed(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        actor = json.loads(self.marks()[0]["value"])["actor"]
        done, advance = self.perform()
        self.assertEqual([execution_id], done)
        advance.assert_called_once()
        self.assertEqual(((execution_id,), {"actor": actor, "reason": mock.ANY, "_allow_launch": True, "checks": "job"}), (advance.call_args.args, advance.call_args.kwargs))
        self.assertEqual([], self.marks())
        taken, performed = self.audit("ENVIRONMENT_ADVANCE_TAKEN"), self.audit("ENVIRONMENT_ADVANCE_PERFORMED")
        self.assertEqual((1, 1), (len(taken), len(performed)))
        self.assertEqual({"execution_id": execution_id, "requested_by": actor}, {key: taken[0][key] for key in ("execution_id", "requested_by")})
        self.assertEqual({"execution_id": execution_id, "result": "PERFORMED", "blocked": {"DEPENDENCIES_PENDING": 1}}, {key: performed[0][key] for key in ("execution_id", "result", "blocked")})
        self.assertEqual(["controller", "controller"], [row["actor"] for row in self.controller.db.query("SELECT actor FROM audit_events WHERE event_type IN ('ENVIRONMENT_ADVANCE_TAKEN','ENVIRONMENT_ADVANCE_PERFORMED')")])
        self.assert_no_path(self.new_audit_text())
        done, advance = self.perform()
        self.assertEqual(([], 0), (done, advance.call_count), "the mark was taken once: a second pass does nothing")

    def test_two_marks_one_tick_exactly_one_advance(self) -> None:
        first, second = self.queued([ID]), self.queued([SECOND])
        self.advance(first)
        self.advance(second)
        self.assertEqual(2, len(self.marks()))
        done, advance = self.perform()
        self.assertEqual(1, advance.call_count)
        self.assertEqual(1, len(done))
        self.assertEqual(1, len(self.marks()))
        done, advance = self.perform()
        self.assertEqual(1, advance.call_count)
        self.assertEqual([], self.marks())

    def test_the_phase_is_in_the_tick_and_has_words(self) -> None:
        from forgecommand import service
        self.assertIn("perform_environment_advance_requests", service.PHASE_WORDS)

    def test_no_mark_is_performed_while_any_switch_is_on_and_it_is_left_in_place(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        for key in ("paused", "workers_drain", "emergency_stop"):
            with self.subTest(switch=key):
                self.switch(key, True)
                done, advance = self.perform()
                self.assertEqual(([], 0), (done, advance.call_count))
                self.assertEqual(1, len(self.marks()))
                self.switch(key, False)

    def test_a_switch_set_between_the_scan_and_the_take_leaves_the_mark(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        calls = {"n": 0}

        def late(connection):
            calls["n"] += 1
            return None if calls["n"] == 1 else "emergency_stop"      # (the first read is the pass's own; the take's re-check sees the switch)
        with mock.patch.object(environment_requests, "controller_switch_on", side_effect=late):
            done, advance = self.perform()
        self.assertEqual(([], 0, 1), (done, advance.call_count, len(self.marks())))

    def test_an_expired_mark_is_dropped_with_one_plain_audit_row_and_nothing_is_started(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        self.mark_age(execution_id, timedelta(hours=25))
        done, advance = self.perform()
        self.assertEqual(([], 0, 0), (done, advance.call_count, len(self.marks())))
        dropped = self.audit("ENVIRONMENT_ADVANCE_DROPPED")
        self.assertEqual(["EXPIRED"], [row["code"] for row in dropped])
        self.assertIn("Request it again", dropped[0]["words"])

    def test_a_mark_just_inside_the_limit_is_performed(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        self.mark_age(execution_id, timedelta(hours=23))
        self.assertEqual([execution_id], self.perform()[0])

    def test_a_mark_whose_account_was_disabled_or_is_no_longer_an_administrator_is_dropped(self) -> None:
        for state, role in (("disabled", "admin"), ("active", "operator")):
            with self.subTest(state=state, role=role):
                execution_id = self.queued()
                self.advance(execution_id)
                with self.controller.db.transaction() as connection:
                    connection.execute("UPDATE accounts SET state=?,role=? WHERE account_id=?", (state, role, self.account_id(self.admin)))
                done, advance = self.perform()
                self.assertEqual(([], 0, 0), (done, advance.call_count, len(self.marks())))
                self.assertEqual("REQUESTER_NOT_ADMIN", self.audit("ENVIRONMENT_ADVANCE_DROPPED")[-1]["code"])
                with self.controller.db.transaction() as connection:
                    connection.execute("UPDATE accounts SET state='active',role='admin' WHERE account_id=?", (self.account_id(self.admin),))

    def test_a_mark_for_a_finished_or_unknown_execution_is_dropped(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        with mock.patch.object(self.controller.contract_ledger, "environment_execution_status", return_value={"state": "COMPLETED_NO_CHANGE", "nodes": []}):
            done, advance = self.perform()
        self.assertEqual(([], 0, 0), (done, advance.call_count, len(self.marks())))
        self.assertEqual(["FINISHED"], [row["code"] for row in self.audit("ENVIRONMENT_ADVANCE_DROPPED")])

    def test_a_malformed_mark_is_dropped_with_a_fault_row_and_nothing_is_performed(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,'2026-01-01T00:00:00Z')", (environment_requests.MARK_PREFIX + "execution-" + "a" * 48, "not json"))
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,'2026-01-02T00:00:00Z')", (environment_requests.MARK_PREFIX + "bad id", "{}"))
        done, advance = self.perform()
        self.assertEqual(([], 0, 0), (done, advance.call_count, len(self.marks())))
        self.assertEqual(2, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'")))

    def test_the_mark_scan_is_a_key_range_not_a_like(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('environmentXadvance_requested:execution-" + "b" * 48 + "','{}','2026-01-01T00:00:00Z')")
        self.assertEqual([], self.marks())
        done, advance = self.perform()
        self.assertEqual(([], 0), (done, advance.call_count))
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM controller_metadata WHERE key LIKE 'environmentXadvance%'")[0][0], "an unrelated key is never touched")

    def test_a_failed_advance_is_a_fault_row_by_execution_id_with_no_exception_text_or_path(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        secret = str(self.repo / "src" / "secret-path")
        with mock.patch.object(self.controller, "environment_advance", side_effect=RuntimeError(secret)):
            done = self.controller.perform_environment_advance_requests()
        self.assertEqual([execution_id], done)
        self.assertEqual([], self.marks())
        faults = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'")
        self.assertEqual(1, len(faults))
        self.assertEqual(execution_id, json.loads(faults[0]["details_json"])["subject"])
        everything = self.new_audit_text() + json.dumps([dict(row) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'")])
        self.assertNotIn("secret-path", everything)
        self.assert_no_path(everything)
        self.assertEqual("FAILED", self.audit("ENVIRONMENT_ADVANCE_PERFORMED")[0]["result"])

    def test_the_detail_words_follow_the_mark_the_taken_row_and_the_last_outcome(self) -> None:
        execution_id = self.queued()
        self.assertIsNone(environment_requests.request_note(self.controller, execution_id))
        self.advance(execution_id)
        note = environment_requests.request_note(self.controller, execution_id)
        self.assertEqual("REQUESTED", note["state"])
        self.assertIn("Start requested at", note["words"])
        with mock.patch.object(self.controller, "environment_advance", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.controller.perform_environment_advance_requests()      # (the controller died after taking the mark)
        note = environment_requests.request_note(self.controller, execution_id)
        self.assertEqual("TAKEN", note["state"])
        self.assertIn("recorded no outcome. Request it again", note["words"])
        self.advance(execution_id)
        self.perform()
        note = environment_requests.request_note(self.controller, execution_id)
        self.assertEqual("PERFORMED", note["state"])
        self.assertIn("Last start at", note["words"])
        self.assertIsNone(environment_requests.request_note(self.controller, "not-an-id"))


class SwitchGateTests(EnvironmentAdvanceFixture):
    """N1/R2-L5/R2-L6: with a switch on, a requested or performing advance runs no reviewer (a model call) and leaves the node waiting."""
    _changed_result = p6_02.EnvironmentCheckJobTests._changed_result  # noqa: SLF001 - reuses the P6-02 fixture helper rather than copying it
    state = p6_02.EnvironmentCheckJobTests.state
    events = p6_02.EnvironmentCheckJobTests.events
    start_job_by_recover = p6_02.EnvironmentCheckJobTests.start_job_by_recover

    def reach_ready(self) -> str:
        execution_id, _ = self.start_job_by_recover()
        with mock.patch("forgecommand.check_runs.run_checks", side_effect=p6_02.passing), \
                mock.patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "paused"):
            self.held.run()
            self.controller.advance_environment_checks()
        self.assertEqual("READY_FOR_INTEGRATION", self.state())
        return execution_id

    def test_a_performing_advance_under_each_switch_runs_no_reviewer(self) -> None:
        execution_id = self.reach_ready()
        before = self.events()
        for key in ("paused", "workers_drain", "emergency_stop"):
            for checks in ("job", "inline"):
                with self.subTest(switch=key, checks=checks):
                    runner = mock.Mock(side_effect=AssertionError("a model call happened"))
                    self.controller.environment_review_runner = runner
                    with mock.patch.object(self.controller, "_metadata_flag", side_effect=lambda name, key=key: name == key), \
                            mock.patch.object(self.controller, "_review_environment_candidate", side_effect=AssertionError("a reviewer ran")) as review:
                        nodes = self.controller.environment_advance(execution_id, checks=checks, _allow_launch=True)
                    review.assert_not_called()
                    runner.assert_not_called()
                    self.assertEqual("READY_FOR_INTEGRATION", nodes[0]["pending_gate"])
                    self.assertEqual("READY_FOR_INTEGRATION", self.state())
                    self.assertEqual(before, self.events())

    def test_emergency_stop_holds_in_both_modes_even_without_launch_authority_and_paused_stays_job_only(self) -> None:
        execution_id = self.reach_ready()
        for checks in ("job", "inline"):
            with self.subTest(checks=checks), mock.patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "emergency_stop"), \
                    mock.patch.object(self.controller, "_review_environment_candidate", side_effect=AssertionError("a reviewer ran")):
                nodes = self.controller.environment_advance(execution_id, checks=checks, _allow_launch=False)
                self.assertEqual("READY_FOR_INTEGRATION", nodes[0]["pending_gate"])
        with mock.patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "workers_drain"), \
                mock.patch.object(self.controller, "_review_environment_candidate", return_value={"outcome": "STOP"}) as review:
            self.controller.environment_advance(execution_id, checks="job", _allow_launch=False)
        review.assert_called_once()      # the collect tick and restart recovery keep their behaviour under drain

    def test_the_performing_tick_under_each_switch_makes_no_reviewer_call(self) -> None:
        execution_id = self.reach_ready()
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?)", (environment_requests.MARK_PREFIX + execution_id,
                json.dumps({"actor": "x", "account_id": "a", "reason_digest": "r", "intent_id": None, "requested_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}), "2026-01-01T00:00:00Z"))
        for key in ("paused", "workers_drain", "emergency_stop"):
            with self.subTest(switch=key), mock.patch.object(self.controller, "_metadata_flag", side_effect=lambda name, key=key: name == key), \
                    mock.patch.object(self.controller, "_review_environment_candidate", side_effect=AssertionError("a reviewer ran")), \
                    mock.patch.object(environment_requests, "controller_switch_on", return_value=key):
                self.assertEqual([], self.controller.perform_environment_advance_requests())
        self.assertEqual("READY_FOR_INTEGRATION", self.state())

    def test_a_moved_checkout_is_refused_before_a_root_is_prepared(self) -> None:
        execution_id = self.controller_execution()
        elsewhere = Path(self.temp.name) / "elsewhere"
        shutil.copytree(self.repo, elsewhere)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE repositories SET local_checkout=?", (str(elsewhere),))
        with mock.patch.object(self.controller, "_prepare_environment_root", side_effect=AssertionError("a root was prepared in a moved checkout")):
            report = self.controller.environment_advance(execution_id, checks="job")
        self.assertEqual([["CHECKOUT_MOVED"]], [item["blocked"] for item in report])
        self.assertIn("Put the checkout back", report[0]["words"])
        self.assertNotIn(str(elsewhere), json.dumps(report))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM environment_attempt_bindings"))

    def test_an_unmoved_checkout_passes_the_check(self) -> None:
        execution_id = self.controller_execution()
        self.assertIsNone(self.controller._environment_checkout_moved(execution_id, self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]))      # noqa: SLF001 - the check itself

    def controller_execution(self) -> str:
        return self._queued_execution()


class AlreadyRecordedTests(ConfirmWorld):
    """R23-ENV-POLISH item 3 (issues row 136): the same plan confirmed again names the recorded environment and what to do, on the page and on the command line."""

    SAME = "This exact plan is already recorded as environment "
    CHANGE = "To record another environment, change the plan, for example its parts or their order, then draft it again and confirm the new draft."

    def assert_plain(self, text: str) -> None:
        self.assertNotIn("immutable", text)
        self.assertNotIn("collision", text)
        self.assertNotIn("saga collision", text)
        self.assert_no_path(text)

    def test_the_page_names_a_confirmed_plan_and_says_queue_it(self) -> None:
        envelope = self.drafted()
        saga_id = self.confirm(envelope)["result"]["saga_id"]
        again = self.drafted()      # drafting the same plan again never reaches the ledger; it builds the same preview
        self.assertEqual(envelope["object_id"], again["object_id"])
        before = self.state_rows()
        text = self.refused_text(lambda: self.confirm(again, reason="confirm the same plan with another reason"))
        self.assertIn(self.SAME + saga_id + ".", text)
        self.assertIn("It is in the Environments list as confirmed. Use Queue it there.", text)
        self.assertIn(self.CHANGE, text)
        self.assert_plain(text)
        self.assertEqual(before, self.state_rows(), "nothing was written")

    def test_the_page_names_a_queued_plan_and_says_open_it(self) -> None:
        envelope = self.drafted()
        saga_id = self.confirm(envelope)["result"]["saga_id"]
        execution_id = self.execute(saga_id)["result"]["execution_id"]
        text = self.refused_text(lambda: self.confirm(self.drafted(), reason="confirm the same plan with another reason"))
        self.assertIn(self.SAME + execution_id + ".", text)
        self.assertIn("Open it in the Environments list.", text)
        self.assertIn(self.CHANGE, text)
        self.assert_plain(text)

    def test_a_damaged_record_of_the_same_plan_is_named_and_not_called_the_same(self) -> None:
        envelope = self.drafted()
        saga_id = self.confirm(envelope)["result"]["saga_id"]
        again = self.drafted()
        with mock.patch.object(type(self.controller.contract_ledger), "_same_environment_binding", return_value=False):      # stored rows are append-only, so a stored binding that no longer agrees is simulated
            text = self.refused_text(lambda: self.confirm(again))
        self.assertIn(self.SAME + saga_id + ", but its stored record does not match this plan, so nothing was changed.", text)
        self.assertIn("Ask an administrator to check the stored record of that environment.", text)
        self.assertIn(self.CHANGE, text)
        self.assert_plain(text)

    def cli_confirm(self, envelope: dict, export: Path) -> str:
        preview = Path(self.temp.name) / "again-preview.json"
        preview.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        argv = ["--root", str(self.controller_root), "environment", "confirm", "--preview", str(preview), "--registry", str(export), "--policy", str(export),
                "--confirm", envelope["payload_sha256"], "--actor", "sample-operator", "--reason", "confirm the same plan from the command line"]
        with mock.patch.object(cli.Controller, "from_root", return_value=self.controller), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(argv)
        self.assertNotEqual(0, status, out.getvalue())
        return out.getvalue() + err.getvalue()

    def test_the_command_names_the_plan_with_the_command_for_each_state(self) -> None:
        envelope = self.drafted()
        saga_id = self.confirm(envelope)["result"]["saga_id"]
        export = Path(self.temp.name) / "authority.json"
        export.write_text(json.dumps(self.controller.environment_authority_export(), sort_keys=True), encoding="utf-8")
        text = self.cli_confirm(envelope, export)
        self.assertIn(self.SAME + saga_id + ".", text)
        self.assertIn(f"Queue it with: forgecommand environment execute {saga_id} and add --actor with your name and --reason with why you are queuing it.", text)
        self.assertNotIn("<", text, "a recommended command carries no bare placeholder")
        self.assertIn(self.CHANGE, text)
        self.assert_plain(text)
        execution_id = self.execute(saga_id)["result"]["execution_id"]
        text = self.cli_confirm(envelope, export)
        self.assertIn(self.SAME + execution_id + ".", text)
        self.assertIn(f"Open it with: forgecommand environment execution-status {execution_id}", text)
        self.assert_plain(text)


if __name__ == "__main__":
    unittest.main()
