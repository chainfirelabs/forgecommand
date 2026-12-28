"""Stage 12A: the intent pipeline, principals, and tokens."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

from forgecommand.database import CURRENT_INTENT_ID
from forgecommand.errors import ConductorError
from forgecommand.intents import (
    AUTH_FAILURE_INTERVAL_SECONDS, REFUSAL_BURST, REFUSAL_REFILL_SECONDS, IntentAuthenticationError, IntentConflict, IntentExpired, IntentForbidden, IntentInvalid, IntentPreconditionFailed,
    AUTOMATION_ONLY_SCOPES, IntentService, SCOPES, ledger_actor, local_principal, parse_duration, peer_principal,
)
from tests.intent_world import REPOSITORY, IntentWorld
from tests import fast_fixtures

CANCEL_WHY = {"reason": "Canceled in the test"}      # FC-31.2: a person who cancels a step says why


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvelopeTests(IntentWorld):
    def test_unknown_missing_and_malformed_envelopes_are_refused_in_plain_language(self) -> None:
        good = self.envelope("controller.pause", "controller")
        cases = {
            "not an object": [],
            "extra field": {**good, "sneaky": 1},
            "missing key": {key: value for key, value in good.items() if key != "params"},
            "bad version": {**good, "schema_version": "2.0"},
            "bad key": {**good, "idempotency_key": "has space"},
            "params not object": {**good, "params": []},
            "unknown type": {**good, "intent_type": "controller.explode"},
            "bad digest": {**good, "precondition_digest": "nothex"},
            "naive time": {**good, "issued_at": "2026-10-05T12:00:00"},
        }
        for label, envelope in cases.items():
            with self.subTest(label), self.assertRaises(IntentInvalid):
                self.service.submit(self.local, envelope)
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))

    def test_lifetime_is_limited_to_ten_minutes_and_future_issue_is_refused(self) -> None:
        self.service.submit(self.local, self.envelope("controller.pause", "controller", lifetime_seconds=600))
        with self.assertRaisesRegex(IntentInvalid, "10 minutes"):
            self.service.submit(self.local, self.envelope("controller.resume", "controller", lifetime_seconds=601))
        future = self.envelope("controller.resume", "controller")
        future["issued_at"] = "2999-01-01T00:00:00Z"
        future["expires_at"] = "2999-01-01T00:05:00Z"
        with self.assertRaisesRegex(IntentInvalid, "future"):
            self.service.submit(self.local, future)
        backwards = self.envelope("controller.resume", "controller")
        backwards["expires_at"] = backwards["issued_at"]
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.local, backwards)

    def test_param_validation_rejects_unknown_and_missing_fields(self) -> None:
        for intent_type, target, params in (
            ("controller.pause", "controller", {"surprise": 1}),
            ("controller.pause", "elsewhere", {}),
            ("controller.clear_emergency_stop", "controller", {}),  # a reason is required
            ("task.approve", "T1", {}),
            ("task.cancel", "T1", {"surprise": 1}),
            ("task.cancel", "T1", {}),        # FC-31.2: a person says why they cancel (automation may leave it out)
            ("task.cancel", "T1", {"reason": "x" * 501}),
            ("task.cancel", "T1", {"reason": "the password=hunter2hunter2 was used"}),
            ("adapter.enable", "adapter-x", {"reason": "r", "confirm": "short"}),
            ("publication.approve_local", "a" * 64, {"plan": {"plan_digest": "b" * 64}, "confirm": "a" * 64, "reason": "r"}),  # target != plan digest
        ):
            with self.subTest(intent_type=intent_type, params=params), self.assertRaises(IntentInvalid):
                self.service.submit(self.local, self.envelope(intent_type, target, params))
        self.assertEqual([], self.intent_rows())

    def test_publish_is_not_an_intent_and_shadow_publication_stays_manual(self) -> None:
        self.assertNotIn("publish", self.service.specs)
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.local, self.envelope("publish", "T1"))
        with self.assertRaises(ConductorError):
            self.controller.remote_action("publish", "T1")
        # Every intent type the service knows is the documented set and none is a remote write.
        self.assertTrue(all(not name.startswith(("remote", "publish.")) for name in self.service.specs))


class PipelineTests(IntentWorld):
    def test_local_intent_records_one_row_and_correlates_every_audit_row(self) -> None:
        outcome = self.service.submit(self.local, self.envelope("controller.drain", "controller"))
        self.assertEqual(("SUCCEEDED", {"workers_drain": True}, False), (outcome["outcome"], outcome["result"], outcome["idempotent_replay"]))
        self.assertTrue(self.flag("workers_drain"))
        (row,) = self.intent_rows()
        self.assertEqual((outcome["intent_id"], self.local.principal_id, "human", "local", "controller.drain", "controller", "SUCCEEDED"),
                         (row["intent_id"], row["principal_id"], row["principal_kind"], row["auth_method"], row["intent_type"], row["target"], row["outcome"]))
        self.assertEqual({"result": {"workers_drain": True}}, json.loads(row["result_json"]))
        for event in ("INTENT_ACCEPTED", "KILL_SWITCH_CHANGED", "INTENT_COMPLETED"):
            (audit,) = self.audit(event)
            self.assertEqual(outcome["intent_id"], audit["intent_id"], event)
        self.assertEqual(self.local.principal_id, self.audit("KILL_SWITCH_CHANGED")[0]["actor"])
        # The correlation never leaks past the call.
        self.assertIsNone(CURRENT_INTENT_ID.get())
        self.controller.set_switch("workers_drain", False)
        self.assertIsNone(self.audit("KILL_SWITCH_CHANGED")[-1]["intent_id"])

    def test_same_key_and_digest_replays_the_stored_result_without_acting_twice(self) -> None:
        first = self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-1"))
        self.controller.set_switch("paused", False)  # operator changes the world; a replay must not re-apply
        again = self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-1"))  # fresh times, same request
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual((first["intent_id"], first["result"]), (again["intent_id"], again["result"]))
        self.assertFalse(self.flag("paused"))
        self.assertEqual(1, len(self.intent_rows()))
        self.assertEqual(2, len(self.audit("KILL_SWITCH_CHANGED")))  # the pause and the manual resume only

    def test_replay_after_expiry_still_returns_the_stored_result(self) -> None:
        self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-r"))
        stale = self.envelope("controller.pause", "controller", idempotency_key="key-r")
        self.clock.advance(minutes=30)
        self.assertTrue(self.service.submit(self.local, stale)["idempotent_replay"])

    def test_same_key_with_a_different_request_is_a_conflict(self) -> None:
        self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-c"))
        for envelope in (self.envelope("controller.drain", "controller", idempotency_key="key-c"),
                         self.envelope("task.cancel", "T1", CANCEL_WHY, idempotency_key="key-c")):
            with self.assertRaisesRegex(IntentConflict, "different request"):
                self.service.submit(self.local, envelope)
        self.assertEqual(1, len(self.intent_rows()))
        self.assertFalse(self.flag("workers_drain"))
        self.assertTrue(self.audit("INTENT_REFUSED"))
        self.assertEqual("DENIED", self.audit("INTENT_REFUSED")[-1]["outcome_class"])

    def test_the_same_key_is_independent_for_different_principals(self) -> None:
        _, one = self.token_principal("ops-one", "human", "control:switch")
        _, two = self.token_principal("ops-two", "human", "control:switch")
        self.service.submit(one, self.envelope("controller.pause", "controller", idempotency_key="shared"))
        self.assertFalse(self.service.submit(two, self.envelope("controller.drain", "controller", idempotency_key="shared"))["idempotent_replay"])
        self.assertEqual(2, len(self.intent_rows()))

    def test_expired_intent_is_refused_without_acting_and_the_key_stays_usable(self) -> None:
        stale = self.envelope("controller.pause", "controller", idempotency_key="key-e", lifetime_seconds=60)
        self.clock.advance(seconds=120)
        with self.assertRaisesRegex(IntentExpired, "expired"):
            self.service.submit(self.local, stale)
        self.assertFalse(self.flag("paused"))
        self.assertEqual([], self.intent_rows())
        self.assertEqual("DENIED", self.audit("INTENT_REFUSED")[-1]["outcome_class"])
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-e"))["outcome"])

    def test_precondition_mismatch_is_refused_with_a_plain_message_and_a_match_proceeds(self) -> None:
        digest = self.service.precondition_digest("task.cancel", "T1")
        self.assertEqual(digest, self.service.precondition_digest("task.cancel", "T1"))
        self.controller.cancel_task("T2")  # unrelated task does not change T1's digest
        self.assertEqual(digest, self.service.precondition_digest("task.cancel", "T1"))
        self.controller.transition("T1", "CANCEL_REQUESTED", actor="test", reason="state change after the requester looked")
        with self.assertRaisesRegex(IntentPreconditionFailed, r"T1 changed since this request was prepared.*nothing was done"):
            self.service.submit(self.local, self.envelope("task.cancel", "T1", CANCEL_WHY, precondition_digest=digest))
        self.assertEqual([], self.intent_rows())
        current = self.service.precondition_digest("task.cancel", "T1")
        self.assertNotEqual(digest, current)
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.envelope("task.cancel", "T1", CANCEL_WHY, precondition_digest=current))["outcome"])

    def test_controller_refusal_is_stored_as_failed_and_replays_the_same_failure(self) -> None:
        first = self.service.submit(self.local, self.envelope("task.cancel", "NOPE", CANCEL_WHY, idempotency_key="key-f"))
        self.assertEqual("FAILED", first["outcome"])
        self.assertIn("There is no task NOPE", first["error"]["message"])
        again = self.service.submit(self.local, self.envelope("task.cancel", "NOPE", CANCEL_WHY, idempotency_key="key-f"))
        self.assertEqual((first["intent_id"], True, first["error"]), (again["intent_id"], again["idempotent_replay"], again["error"]))
        self.assertEqual("FAILED", self.audit("INTENT_COMPLETED")[-1]["outcome_class"])

    def test_failure_messages_are_redacted_before_they_are_stored_or_returned(self) -> None:
        from forgecommand.errors import ConductorError
        leak = "password=hunter2LEAK token=ghp_" + "Z9" * 18
        with patch.object(self.controller, "set_switch", side_effect=ConductorError("refused: " + leak)):
            outcome = self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-redact"))
        self.assertEqual("FAILED", outcome["outcome"])
        stored = json.dumps([dict(row) for row in self.intent_rows()], default=str)
        for text in (json.dumps(outcome), stored):
            self.assertNotIn("hunter2LEAK", text)
            self.assertNotIn("Z9Z9Z9", text)
        self.assertIn("refused:", outcome["error"]["message"])

    def failed_message(self, text: str, key: str) -> str:
        """The message a refused ``controller.pause`` returns; the stored row must carry the same message."""
        with patch.object(self.controller, "set_switch", side_effect=ConductorError(text)):
            outcome = self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key=key))
        self.assertEqual("FAILED", outcome["outcome"])
        message = outcome["error"]["message"]
        row = next(dict(row) for row in self.intent_rows() if dict(row)["idempotency_key"] == key)
        self.assertEqual(message, json.loads(row["result_json"])["error"]["message"])
        return message

    def test_long_failure_message_is_redacted_whole_then_cut_between_words_with_its_next_part(self) -> None:
        """Issues row 151: the stored and served message ends at a whole word, keeps its Next part and stays within 1000 characters.  The whole text
        is redacted before the cut, so a secret next to the cut point is gone whichever side of the cut it falls on."""
        front_words = " ".join(["the quarry gate stayed shut because the ledger keeper said wait"] * 30)
        nxt = "Next: open the gate log and try again"
        secret = "token=quarrylanternwordvalue99"
        short = "The quarry gate stayed shut. Next: open the gate log"
        self.assertEqual(short, self.failed_message(short, "key-short"))
        for offset in range(-40, 41, 8):
            front = front_words[:1000 - len(nxt) - 2 + offset - len(secret)] + " " + secret + " " + front_words
            with self.subTest(offset=offset):
                message = self.failed_message(f"{front}. {nxt}", f"key-cut-{offset}")
                self.assertLessEqual(len(message), 1000)
                self.assertNotIn("quarrylantern", message)
                self.assertTrue(message.endswith(" ... " + nxt), message[-80:])
                kept = message[:-len(" ... " + nxt)]
                self.assertTrue(front.replace(secret, "token=[redacted]").startswith(kept))
                self.assertIn(front.replace(secret, "token=[redacted]")[len(kept)], " .")
        message = self.failed_message(front_words + " " + secret, "key-no-next")
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith(" ..."), message[-20:])

    def test_unexpected_exception_is_a_failed_outcome_without_leaking_details(self) -> None:
        with patch.object(self.controller, "set_switch", side_effect=RuntimeError("secret internal detail")), self.assertLogs("forgecommand", level="ERROR"):
            outcome = self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertNotIn("secret internal detail", json.dumps(outcome))
        self.assertIsNone(CURRENT_INTENT_ID.get())
        self.assertEqual("FAILED", self.intent_rows()[0]["outcome"])

    def test_interrupted_pending_intent_is_never_replayed_or_reexecuted(self) -> None:
        envelope = self.envelope("controller.pause", "controller", idempotency_key="key-p")
        digest = self.service.request_digest(envelope)
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,issued_at,expires_at,created_at,outcome) "
                "VALUES('intent-stuck0001',?,'human','local','controller.pause','controller',?,'key-p','t','t','t','PENDING')", (self.local.principal_id, digest))
        with self.assertRaisesRegex(IntentConflict, "already running|interrupted"):
            self.service.submit(self.local, envelope)
        self.assertFalse(self.flag("paused"))

    def test_concurrent_submissions_of_one_key_execute_once(self) -> None:
        results: list[object] = []

        def run() -> None:
            try:
                results.append(self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="key-race")))
            except IntentConflict as exc:
                results.append(exc)

        threads = [threading.Thread(target=run) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(4, len(results))
        self.assertEqual(1, len(self.audit("KILL_SWITCH_CHANGED")))
        self.assertEqual(1, len(self.intent_rows()))
        self.assertTrue(all(isinstance(item, IntentConflict) or item["outcome"] == "SUCCEEDED" for item in results))

    def test_clear_emergency_stop_requires_a_reason_and_records_it(self) -> None:
        self.service.submit(self.local, self.envelope("controller.emergency_stop", "controller"))
        self.assertTrue(self.flag("emergency_stop"))
        outcome = self.service.submit(self.local, self.bound("controller.clear_emergency_stop", "controller", {"reason": "state reconciled"}))
        self.assertEqual({"emergency_stop": False, "reason": "state reconciled"}, outcome["result"])
        self.assertEqual("state reconciled", self.audit("KILL_SWITCH_CHANGED")[-1]["reason"])

    def test_task_and_repository_intents_reach_the_existing_controller_methods(self) -> None:
        self.ready_for_review("T1")
        self.assertEqual({"approve": "T1"}, self.service.submit(self.local, self.bound("task.approve", "T1", {"reason": "looks right"}))["result"])
        approved = self.audit("TASK_APPROVED")
        self.assertEqual("looks right", approved[0]["reason"])
        self.assertTrue(approved[0]["intent_id"].startswith("intent-"))
        self.assertEqual("CANCELED", self.service.submit(self.local, self.envelope("task.cancel", "T2", CANCEL_WHY))["result"]["state"])
        self.assertEqual({"paused": REPOSITORY}, self.service.submit(self.local, self.envelope("repository.pause", REPOSITORY))["result"])
        self.assertEqual({"resumed": REPOSITORY}, self.service.submit(self.local, self.envelope("repository.resume", REPOSITORY))["result"])
        self.assertEqual("REPOSITORY_PAUSE_CHANGED", self.audit("REPOSITORY_PAUSE_CHANGED")[-1]["event_type"])
        self.assertTrue(all(row["intent_id"] for row in self.audit("REPOSITORY_PAUSE_CHANGED")))
        failed = self.service.submit(self.local, self.envelope("machine.abandon", "never-imported", {"reason": "gone"}))
        self.assertEqual("FAILED", failed["outcome"])
        self.assertIn("not known to this controller", failed["error"]["message"])
        refused_local = self.service.submit(self.local, self.envelope("machine.abandon", "local", {"reason": "gone"}))
        self.assertIn("controller host cannot be abandoned", refused_local["error"]["message"])

    def test_adapter_intents_use_the_lifecycle_and_keep_confirmation_in_the_params(self) -> None:
        lifecycle = Mock()
        lifecycle.status.return_value = {"adapters": [{"state": "REGISTERED", "digest": "d" * 64}]}
        lifecycle.enable.return_value = {"event_type": "ENABLED"}
        lifecycle.disable.return_value = {"event_type": "DISABLED"}
        service = IntentService(self.db, root=self.root, lifecycle_provider=lambda: lifecycle, clock=self.clock)
        service._adapter_metadata_provider = lambda: lifecycle      # noqa: SLF001 - the precondition reads status from the metadata view; the mock serves both
        confirm = "c" * 64
        enable_params = {"confirm": confirm, "reason": "ready", "actor": "operator-one", "benchmark_run_id": "run-1"}
        enabled = service.submit(self.local, service.new_envelope("adapter.enable", "orbit-planner-v1", enable_params, precondition_digest=service.precondition_digest("adapter.enable", "orbit-planner-v1")))
        self.assertEqual({"event_type": "ENABLED", "reauthenticated_by": "local", "step_up_id": None}, enabled["result"])      # (PX-1f: the result records how the enabling was confirmed)
        # FR-20: the recorded actor is the authenticated principal; the typed label "operator-one" is not the actor.
        lifecycle.enable.assert_called_once_with("orbit-planner-v1", confirm=confirm, actor=self.local.principal_id, reason="ready", benchmark_run_id="run-1", on_append=ANY)      # (PX-1f: the audit hook that names the person)
        service.submit(self.local, service.new_envelope("adapter.disable", "orbit-planner-v1", {"reason": "retire"}))
        lifecycle.disable.assert_called_once_with("orbit-planner-v1", actor=self.local.principal_id, reason="retire", on_append=ANY)
        before = service.precondition_digest("adapter.disable", "orbit-planner-v1")
        lifecycle.status.return_value = {"adapters": [{"state": "ENABLED", "digest": "d" * 64}]}
        with self.assertRaises(IntentPreconditionFailed):
            service.submit(self.local, service.new_envelope("adapter.disable", "orbit-planner-v1", {"reason": "again"}, precondition_digest=before))

    def test_publication_intents_pass_their_own_keys_and_the_authenticated_actor(self) -> None:
        controller = Mock()
        controller.attest_environment_publication.return_value = {"attested": True}
        controller.verify_environment_publication.return_value = {"verified": True}
        controller.approve_environment_publication_local.return_value = {"intent_id": "publication-intent-x"}
        service = IntentService(self.db, root=self.root, controller_provider=lambda: controller, clock=self.clock)
        plan = {"plan_digest": "a" * 64, "task_id": "T1"}
        approve_params = {"plan": plan, "confirm": "a" * 64, "reason": "ok", "actor": "operator"}
        service.submit(self.local, service.new_envelope("publication.approve_local", "a" * 64, approve_params, precondition_digest=service.precondition_digest("publication.approve_local", "a" * 64, approve_params)))
        # FR-20: the typed label is audit detail only; the recorded actor is the authenticated principal.
        controller.approve_environment_publication_local.assert_called_once_with(plan, confirm="a" * 64, actor=ledger_actor(self.local.principal_id), reason="ok")
        self.assertEqual("operator", json.loads(self.audit("INTENT_ACCEPTED")[0]["details_json"])["actor_label"])
        attest_params = {"attestation": "I pushed it", "reason": "done", "idempotency_key": "att-1"}
        service.submit(self.local, service.new_envelope("publication.attest", "intent-1", attest_params, idempotency_key="attest:att-1", precondition_digest=service.precondition_digest("publication.attest", "intent-1")))
        controller.attest_environment_publication.assert_called_once_with("intent-1", idempotency_key="att-1", attestation="I pushed it", actor=ledger_actor(self.local.principal_id), reason="done")
        service.submit(self.local, service.new_envelope("publication.verify", "intent-1", {"reason": "check"}, idempotency_key="verify-key-9"))
        controller.verify_environment_publication.assert_called_once_with("intent-1", idempotency_key="verify-key-9", actor=ledger_actor(self.local.principal_id), reason="check")


class AuthorizationTests(IntentWorld):
    def test_scope_is_required_and_a_read_token_cannot_write(self) -> None:
        _, reader = self.token_principal("reader", "human", "read")
        with self.assertRaisesRegex(IntentForbidden, "control:switch"):
            self.service.submit(reader, self.envelope("controller.pause", "controller"))
        _, other = self.token_principal("other", "human", "task:review")
        with self.assertRaises(IntentForbidden):
            self.service.submit(other, self.envelope("task.cancel", "T1"))
        self.assertFalse(self.flag("paused"))
        self.assertEqual([], self.intent_rows())
        refused = self.audit("INTENT_REFUSED")
        self.assertEqual(2, len(refused))
        self.assertEqual("reader", refused[0]["actor"])

    def test_automation_cannot_approve_changed_work_or_publication_even_with_the_scope(self) -> None:
        _, robot = self.token_principal("robot", "automation", "task:review", "publication:approve", "task:cancel", "control:switch")
        for envelope in (
            self.envelope("task.approve", "T1", {"reason": "auto"}),
            self.envelope("publication.approve_local", "a" * 64, {"plan": {"plan_digest": "a" * 64}, "confirm": "a" * 64, "reason": "auto"}),
            self.envelope("publication.attest", "intent-1", {"attestation": "x", "reason": "auto"}),
        ):
            with self.subTest(envelope["intent_type"]), self.assertRaisesRegex(IntentForbidden, "human"):
                self.service.submit(robot, envelope)
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.intent_rows())
        # Automation may still do the work its scopes allow.
        self.assertEqual("SUCCEEDED", self.service.submit(robot, self.envelope("task.cancel", "T1"))["outcome"])
        self.assertEqual("SUCCEEDED", self.service.submit(robot, self.envelope("controller.pause", "controller"))["outcome"])
        # ... and a human with the scope may approve.
        _, human = self.token_principal("person", "human", "task:review")
        self.ready_for_review("T2")
        self.assertEqual("SUCCEEDED", self.service.submit(human, self.bound("task.approve", "T2", {"reason": "reviewed"}))["outcome"])
        self.assertEqual("person", self.audit("TASK_APPROVED")[-1]["actor"])

    def test_a_token_principal_cannot_name_a_different_actor(self) -> None:
        _, human = self.token_principal("person", "human", "task:review")
        with self.assertRaisesRegex(IntentInvalid, "actor"):
            self.service.submit(human, self.envelope("task.reject", "T1", {"reason": "r", "actor": "someone-else"}))
        # Repeating its own principal name is harmless.
        self.ready_for_review("T3")
        self.assertEqual("SUCCEEDED", self.service.submit(human, self.bound("task.approve", "T3", {"reason": "r", "actor": "person"}))["outcome"])

    def test_a_local_operator_label_is_audit_detail_and_never_the_recorded_actor(self) -> None:
        # Adapted for FR-20: this test used to assert that the free-text --actor label became the recorded actor.
        self.ready_for_review("T1")
        self.service.submit(self.local, self.bound("task.approve", "T1", {"reason": "r", "actor": "operator-label"}))
        self.assertEqual(self.local.principal_id, self.audit("TASK_APPROVED")[-1]["actor"])
        accepted = json.loads(self.audit("INTENT_ACCEPTED")[-1]["details_json"])
        self.assertEqual("operator-label", accepted["actor_label"])
        with self.assertRaisesRegex(IntentInvalid, "short label"):
            self.service.submit(self.local, self.envelope("task.cancel", "T2", {**CANCEL_WHY, "actor": "x" * 200}))


class LocalIdentityTests(IntentWorld):
    def test_local_principal_is_the_uid_and_needs_a_state_directory_owned_by_it(self) -> None:
        principal = local_principal(self.state_dir)
        self.assertEqual((f"local:uid:{os.geteuid()}", "human", "local", frozenset(SCOPES) - AUTOMATION_ONLY_SCOPES), (principal.principal_id, principal.kind, principal.auth_method, principal.scopes))
        with patch("forgecommand.intents.os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(IntentAuthenticationError, "owned by uid"):
                local_principal(self.state_dir)
        with self.assertRaises(IntentAuthenticationError):
            local_principal(Path(self.temp.name) / "missing")

    def state_folder(self, name: str, mode: int) -> Path:
        directory = Path(self.temp.name) / name
        directory.mkdir()
        os.chmod(directory, mode)
        return directory

    def test_world_writable_state_directory_is_refused(self) -> None:
        directory = self.state_folder("open", 0o777)
        with self.assertRaisesRegex(IntentAuthenticationError, "writable only by its owner"):
            local_principal(directory)

    def test_group_writable_state_directory_is_refused(self) -> None:
        for name, mode in (("group", 0o770), ("group-setgid", 0o2775), ("group-only", 0o720)):
            with self.subTest(mode=oct(mode)):
                directory = self.state_folder(name, mode)
                with self.assertRaises(IntentAuthenticationError) as raised:
                    local_principal(directory)
                message = str(raised.exception)
                self.assertIn(str(directory), message)
                self.assertIn("writable only by its owner", message)
                self.assertIn(f"chmod go-w {directory}", message)
                with self.assertRaises(IntentAuthenticationError):
                    peer_principal(os.geteuid(), directory)

    def test_owner_only_or_group_readable_state_directory_is_accepted(self) -> None:
        for name, mode in (("private", 0o700), ("group-read", 0o750), ("everyone-read", 0o755)):
            with self.subTest(mode=oct(mode)):
                self.assertEqual("local", local_principal(self.state_folder(name, mode)).auth_method)

    def test_socket_peer_must_be_the_same_uid(self) -> None:
        self.assertEqual("socket", peer_principal(os.geteuid(), self.state_dir).auth_method)
        with self.assertRaisesRegex(IntentAuthenticationError, "only the user"):
            peer_principal(os.geteuid() + 1, self.state_dir)


class TokenTests(IntentWorld):
    def test_token_is_shown_once_and_only_its_hash_is_stored(self) -> None:
        issued = self.tokens.issue(principal_id="dash", kind="human", scopes=["read", "control:switch"], expires_in_seconds=3600, actor="admin")
        token = issued["token"]
        self.assertRegex(token, r"^fct1\.[0-9a-f]{16}\.[0-9a-f]{64}$")  # 256 bits of secret
        secret = token.rsplit(".", 1)[1]
        raw = Path(self.controller.settings.database).read_bytes()
        wal = Path(str(self.controller.settings.database) + "-wal")
        self.assertNotIn(secret.encode(), raw + (wal.read_bytes() if wal.exists() else b""))
        stored = self.db.query("SELECT token_sha256 FROM operator_tokens")[0][0]
        import hashlib
        self.assertEqual(hashlib.sha256(token.encode()).hexdigest(), stored)
        listing = json.dumps(self.tokens.list())
        self.assertNotIn(secret, listing)
        self.assertNotIn(stored, listing)
        self.assertEqual(["control:switch", "read"], self.tokens.list()[0]["scopes"])
        principal = self.tokens.authenticate("Bearer " + token)
        self.assertEqual(("dash", "human", "token", frozenset({"read", "control:switch"})), (principal.principal_id, principal.kind, principal.auth_method, principal.scopes))
        (event,) = self.db.query("SELECT event_type FROM operator_token_events")
        self.assertEqual("ISSUED", event[0])
        self.assertEqual("OPERATOR_TOKEN_ISSUED", self.audit("OPERATOR_TOKEN_ISSUED")[0]["event_type"])

    def test_bad_malformed_and_missing_tokens_are_refused_identically(self) -> None:
        issued = self.tokens.issue(principal_id="dash", kind="human", scopes=["read"], expires_in_seconds=3600, actor="admin")
        token_id = issued["token_id"]
        wrong_secret = f"fct1.{token_id}.{'0' * 64}"
        unknown_id = f"fct1.{'f' * 16}.{'0' * 64}"
        messages = set()
        for header in (None, "", "Bearer", "Bearer nonsense", "Basic abc", "Bearer " + wrong_secret, "Bearer " + unknown_id, "bearer " + issued["token"], "Bearer " + issued["token"] + "x"):
            with self.subTest(header), self.assertRaises(IntentAuthenticationError) as caught:
                self.tokens.authenticate(header)
            messages.add(str(caught.exception))
        self.assertEqual(1, len(messages))

    def test_authentication_uses_a_constant_time_comparison(self) -> None:
        issued = self.tokens.issue(principal_id="dash", kind="human", scopes=["read"], expires_in_seconds=3600, actor="admin")
        with patch("forgecommand.intents.hmac.compare_digest", wraps=__import__("hmac").compare_digest) as compare:
            self.tokens.authenticate("Bearer " + issued["token"])
            with self.assertRaises(IntentAuthenticationError):
                self.tokens.authenticate(f"Bearer fct1.{'e' * 16}.{'0' * 64}")  # unknown id still compares
        self.assertEqual(2, compare.call_count)

    def test_expired_and_revoked_tokens_stop_working(self) -> None:
        issued = self.tokens.issue(principal_id="dash", kind="human", scopes=["read"], expires_in_seconds=120, actor="admin")
        self.tokens.authenticate("Bearer " + issued["token"])
        self.clock.advance(seconds=121)
        with self.assertRaises(IntentAuthenticationError):
            self.tokens.authenticate("Bearer " + issued["token"])
        self.assertEqual("EXPIRED", self.tokens.list()[0]["status"])
        live = self.tokens.issue(principal_id="dash", kind="human", scopes=["read"], expires_in_seconds=3600, actor="admin")
        self.tokens.authenticate("Bearer " + live["token"])
        revoked = self.tokens.revoke(live["token_id"], actor="admin", reason="lost laptop")
        self.assertFalse(revoked["already_revoked"])
        with self.assertRaises(IntentAuthenticationError):
            self.tokens.authenticate("Bearer " + live["token"])
        self.assertTrue(self.tokens.revoke(live["token_id"], actor="admin", reason="again")["already_revoked"])
        events = [row[0] for row in self.db.query("SELECT event_type FROM operator_token_events WHERE token_id=? ORDER BY event_id", (live["token_id"],))]
        self.assertEqual(["ISSUED", "REVOKED"], events)
        self.assertEqual("REVOKED", [item for item in self.tokens.list() if item["token_id"] == live["token_id"]][0]["status"])
        with self.assertRaises(ConductorError):
            self.tokens.revoke("0" * 16, actor="admin", reason="nothing")

    def test_issue_validates_principal_kind_scopes_and_lifetime(self) -> None:
        good = dict(principal_id="p1", kind="human", scopes=["read"], expires_in_seconds=3600, actor="admin")
        for change in ({"principal_id": "local:uid:0"}, {"principal_id": "bad name"}, {"kind": "robot"}, {"scopes": []}, {"scopes": ["root"]},
                       {"expires_in_seconds": 5}, {"expires_in_seconds": 10**9}):
            with self.subTest(change), self.assertRaises(ConductorError):
                self.tokens.issue(**{**good, **change})
        self.tokens.issue(**good)
        with self.assertRaisesRegex(ConductorError, "kind never changes"):
            self.tokens.issue(**{**good, "kind": "automation"})
        self.assertEqual(1, len(self.db.query("SELECT * FROM operator_principals")))

    def test_token_events_are_append_only_in_the_database(self) -> None:
        issued = self.tokens.issue(principal_id="p1", kind="human", scopes=["read"], expires_in_seconds=3600, actor="admin")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            with self.db.transaction() as connection:
                connection.execute("DELETE FROM operator_token_events WHERE token_id=?", (issued["token_id"],))

    def test_parse_duration(self) -> None:
        self.assertEqual((90, 900, 43200, 2592000, 600), tuple(parse_duration(text) for text in ("90s", "15m", "12h", "30d", "600")))
        for bad in ("", "5y", "-1h", "h", "1.5h"):
            with self.subTest(bad), self.assertRaises(ConductorError):
                parse_duration(bad)


class CorrelationTests(IntentWorld):
    def test_every_audit_row_of_an_intent_is_found_by_intent_id(self) -> None:
        outcome = self.service.submit(self.local, self.envelope("task.cancel", "T1", CANCEL_WHY))
        rows = self.db.query("SELECT event_type FROM audit_events WHERE intent_id=? ORDER BY audit_id", (outcome["intent_id"],))
        kinds = [row[0] for row in rows]
        self.assertEqual("INTENT_ACCEPTED", kinds[0])
        self.assertEqual("INTENT_COMPLETED", kinds[-1])
        self.assertTrue({"TASK_STATE_CHANGED"} & set(kinds) or len(kinds) > 2, kinds)
        other = self.service.submit(self.local, self.envelope("task.cancel", "T2", CANCEL_WHY))
        self.assertNotEqual(outcome["intent_id"], other["intent_id"])
        self.assertEqual(0, len(self.db.query("SELECT 1 FROM audit_events WHERE intent_id=? AND task_id=?", (outcome["intent_id"], "T2"))))


if __name__ == "__main__":
    unittest.main()


class ExecutionLockOrderTests(IntentWorld):
    """FR-07: expiry and the precondition are judged after the execution lock is held, not before waiting for it."""

    def locked_service(self) -> tuple[IntentService, threading.Lock]:
        lock = threading.Lock()
        return IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, execution_lock=lock, clock=self.clock), lock

    def submit_while_locked(self, service: IntentService, lock: threading.Lock, envelope: dict, change_world) -> object:
        results: list[object] = []

        def run() -> None:
            try:
                results.append(service.submit(self.local, envelope))
            except Exception as exc:  # noqa: BLE001 - the test inspects it
                results.append(exc)

        lock.acquire()
        thread = threading.Thread(target=run)
        thread.start()
        try:
            thread.join(timeout=0.3)  # the submission is queued behind the lock (or about to be)
            change_world()
        finally:
            lock.release()
        thread.join(timeout=60)
        self.assertFalse(thread.is_alive())
        self.assertEqual(1, len(results))
        return results[0]

    def test_an_intent_that_expires_while_queued_behind_the_lock_is_refused_with_no_state_change(self) -> None:
        service, lock = self.locked_service()
        envelope = service.new_envelope("controller.pause", "controller", lifetime_seconds=60)
        result = self.submit_while_locked(service, lock, envelope, lambda: self.clock.advance(seconds=120))
        self.assertIsInstance(result, IntentExpired)
        self.assertEqual(410, result.status)
        self.assertFalse(self.flag("paused"))
        self.assertEqual([], self.intent_rows())
        self.assertEqual([], self.audit("KILL_SWITCH_CHANGED"))

    def test_a_precondition_that_changes_while_queued_behind_the_lock_is_refused_with_no_state_change(self) -> None:
        service, lock = self.locked_service()
        envelope = service.new_envelope("task.cancel", "T1", CANCEL_WHY, precondition_digest=service.precondition_digest("task.cancel", "T1"))
        result = self.submit_while_locked(service, lock, envelope, lambda: self.controller.transition("T1", "CANCEL_REQUESTED", actor="test", reason="changed while queued"))
        self.assertIsInstance(result, IntentPreconditionFailed)
        self.assertEqual(412, result.status)
        self.assertEqual([], self.intent_rows())
        self.assertEqual([], self.audit("TASK_CANCELED"))

    def test_the_lock_is_released_after_a_refusal_so_the_next_intent_runs(self) -> None:
        service, lock = self.locked_service()
        stale = service.new_envelope("controller.pause", "controller", lifetime_seconds=60)
        self.clock.advance(seconds=120)
        with self.assertRaises(IntentExpired):
            service.submit(self.local, stale)
        self.assertTrue(lock.acquire(timeout=1))
        lock.release()
        self.assertEqual("SUCCEEDED", service.submit(self.local, service.new_envelope("controller.pause", "controller"))["outcome"])


class HumanDecisionBindingTests(IntentWorld):
    """FR-08: human-only coverage and approvals bound to the exact candidate."""

    def add_attempt(self, task_id: str = "T1", result_commit_sha: str | None = "a" * 40, candidate: str | None = "a" * 40) -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"attempt-{task_id}", task_id, 1, f"dispatch-{task_id}", "0" * 40, "/nowhere", "{}", result_commit_sha,
                 json.dumps({"status": "VERIFIED", "candidate_sha": candidate}), "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=1 WHERE task_id=?", (task_id,))

    def test_every_human_decision_intent_is_human_only(self) -> None:
        human_only = sorted(name for name, spec in self.service.specs.items() if spec.human_only)
        admin_changes = ["admin.account.create", "admin.cloud.set_connections", "admin.cloud.set_lock", "admin.cloud.set_new_projects_default", "admin.signin.set_oidc", "admin.signin.test_oidc", "admin.signin.disable_oidc", "admin.account.disable", "admin.account.enable", "admin.account.remove", "admin.account.rename", "admin.account.set_role",
                         "admin.device.attach", "admin.device.detach", "admin.device.set_access", "admin.emergency.acknowledge", "admin.session.end", "admin.session.start",
                         "admin.signin.block", "admin.token.issue", "admin.token.reissue", "admin.token.revoke",
                         "admin.account.issue_setup_code", "admin.account.reset_password", "admin.account.end_sessions", "admin.signin_session.end",
                         "admin.models.add", "admin.models.change", "admin.models.remove", "admin.models.test", "admin.keys.add", "admin.keys.rotate", "admin.keys.remove", "admin.qualification.set_unattended_renewal", "admin.workers.set_cache_setting",
                         "admin.groups.create", "admin.groups.rename", "admin.groups.delete", "admin.groups.add_members", "admin.groups.remove_members", "admin.groups.share", "admin.groups.unshare", "admin.groups.cloud",
                         "admin.policy.set_flag", "admin.policy.set_check", "admin.policy.set_gate", "admin.policy.set_allowlist", "admin.policy.set_limit", "admin.policy.set_retry", "admin.policy.create_profile", "admin.policy.delete_profile",
                         "admin.repos.add", "admin.runners.clean", "admin.work_projects.backfill_group_links", "admin.project_adds.acknowledge_notice", "admin.repos.set_profile", "admin.limits.set_pool", "admin.limits.remove_pool", "admin.policy.set_profile_option", "admin.policy.set_operating_option", "admin.policy.create_review_policy", "admin.policy.delete_review_policy", "admin.policy.set_review_rule",
                         "admin.machines.clear_skills_flag", "admin.machines.remove_folder_copy", "admin.machines.write_off_folder_copy", "admin.machines.clear_folders_flag", "admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", "admin.machines.release_retained_folder", "admin.machines.forget_projects", "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin", "admin.certificates.renew", "admin.certificates.replace", "admin.endpoints.telemetry", "admin.endpoints.add_roles", "admin.fleet.qualify_version", "admin.endpoints.pictures", "admin.settings.set", "admin.network.set", "admin.agent_setup.select", "admin.agent_setup.rollback", "admin.agent_setup.register", "admin.agent_setup.switch"]   # Stage 17a.2, 17a.3, 17a.4, 17b.1, 17b.2, 17b.3a and 18a: no admin change, and no change to cloud access, is automation's
        registry_changes = [f"{group}.{verb}" for group in ("skills", "mcp") for verb in ("add", "change", "remove", "assign", "unassign")] + ["skills.validate", "mcp.probe", "skills.approve_command", "skills.revoke_command", "skills.adopt_variant", "skills.revoke_variant", "skills.adopt_candidate", "skills.add_starter", "assessments.add", "assessments.change", "assessments.remove", "assessments.probe"]   # FC-25: promoting an agent-drafted candidate; FC-27.1: the security-assessment connections (a person's, an administrator's); FC-24: adopting and revoking a derived skill variant; FC-20.2 and FC-20.3: the registry and its assignments (not admin changes, but a person's); FC-23.1: approving a skill's script, and revoking the approval
        own_account = ["account.password.change", "account.authenticator.begin", "account.authenticator.confirm", "account.authenticator.disable", "account.session.end", "account.sessions.end_others"]   # Stage 17a.4: a person's own account
        self.assertEqual(sorted(["adapter.enable", "adapter.restart", "assessments.retry","assessments.waive", "assessments.stop", "changeset.approve", "changeset.reject", "changeset.stop", "controller.clear_emergency_stop", "environment.advance", "environment.confirm", "environment.draft", "environment.edit", "environment.execute", "environment.withdraw", "fleet.activate_requalified", "fleet.change_time_limits", "fleet.prepare_change", "fleet.release_hold", "fleet.requalify", "fleet.requalify_cancel", "fleet.retry_activation", "publication.approve_local",
                                 "publication.attest", "settings.import", "project.add", "request.allow_cloud", "request.plan_again", "request.revoke_cloud", "request.answer_agent", "request.cancel", "request.clear", "request.clear_finished", "request.direction", "request.restore", "request.switch_kind", "cloud.grant", "cloud.revoke", "share.grant", "share.revoke", "task.approve", "task.release_hold",
                                 "task.retry_with_directions", "task.finalize_candidate", "folder.write", "folder.restore", "work.confirm", "work.discard", "work.submit", "objective.run", "objective.submit", "jobs.assign", "jobs.qualify", "runtime.declare_ended", "machine.approve", "machine.refuse", "machine.service.restart", "docs.sync", "docs.add", "docs.remove", "plan.release_high_risk", "plan_template.set", "work_project.rename", "work_project.member_set", "work_project.member_remove", "work_project.repository_link", "work_project.repository_unlink", "work_project.pause", "work_project.resume", "work_project.directory_request", "work_project.directory_revoke", "work_project.directory_copy_write_off", "work_project.end", "work_project.continue", "work_project.archive", "work_project.unarchive", "work_project.delete", "work_project.recover", "project.instruction.queue", "project.instruction.withdraw", "decision.answer", *admin_changes, *registry_changes, *own_account]), human_only)      # FC-30: who may see and act in a work project is a person's decision

    def test_automation_cannot_clear_the_emergency_stop_or_enable_an_adapter(self) -> None:
        self.service.submit(self.local, self.envelope("controller.emergency_stop", "controller"))
        _, robot = self.token_principal("robot", "automation", "control:switch", "adapter:lifecycle")
        for envelope in (
            self.bound("controller.clear_emergency_stop", "controller", {"reason": "automation restoring itself"}),
            self.envelope("adapter.enable", "orbit-planner-v1", {"confirm": "c" * 64, "reason": "auto"}),
        ):
            with self.subTest(envelope["intent_type"]), self.assertRaisesRegex(IntentForbidden, "human"):
                self.service.submit(robot, envelope)
        self.assertTrue(self.flag("emergency_stop"))
        refused = self.audit("INTENT_REFUSED")
        self.assertEqual(2, len(refused))
        self.assertEqual({"robot"}, {row["actor"] for row in refused})

    def test_a_human_only_intent_without_a_precondition_is_a_400_and_is_audited(self) -> None:
        self.ready_for_review("T1")
        with self.assertRaisesRegex(IntentInvalid, "precondition_digest") as caught:
            self.service.submit(self.local, self.envelope("task.approve", "T1", {"reason": "no digest"}))
        self.assertEqual(400, caught.exception.status)
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.intent_rows())
        self.assertEqual("precondition_required", json.loads(self.audit("INTENT_REFUSED")[-1]["details_json"])["refusal"])

    def test_approving_a_task_that_is_not_waiting_for_a_decision_fails_without_an_approval_record(self) -> None:
        outcome = self.service.submit(self.local, self.bound("task.approve", "T1", {"reason": "premature"}))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("is not available while task T1 is QUEUED", outcome["error"]["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0]["state"])
        # The controller method itself enforces it too, for every caller.
        with self.assertRaises(ConductorError):
            self.controller.review_task("T1", "approve", "direct")
        self.assertEqual([], self.audit("TASK_APPROVED"))

    def test_an_approval_is_refused_after_the_recorded_or_verified_candidate_changes(self) -> None:
        self.add_attempt("T1")
        self.ready_for_review("T1")
        prepared = self.bound("task.approve", "T1", {"reason": "reviewed the first candidate"})
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_commit_sha=? WHERE task_id='T1'", ("b" * 40,))
        with self.assertRaisesRegex(IntentPreconditionFailed, "changed since") as caught:
            self.service.submit(self.local, prepared)
        self.assertEqual(412, caught.exception.status)
        # The verified candidate is part of the binding as well.
        digest = self.service.precondition_digest("task.approve", "T1")
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='T1'", (json.dumps({"status": "VERIFIED", "candidate_sha": "c" * 40}),))
        self.assertNotEqual(digest, self.service.precondition_digest("task.approve", "T1"))
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.service.new_envelope("task.approve", "T1", {"reason": "stale"}, precondition_digest=digest))
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.intent_rows())
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.bound("task.approve", "T1", {"reason": "reviewed the current candidate"}))["outcome"])

    def test_the_precondition_read_reports_requirement_digest_and_facts_without_writing(self) -> None:
        self.add_attempt("T1")
        before = self.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        reading = self.service.precondition("task.approve", "T1")
        self.assertTrue(reading["required"])
        self.assertEqual(self.service.precondition_digest("task.approve", "T1"), reading["precondition_digest"])
        self.assertEqual(("a" * 40, "a" * 40), (reading["facts"]["result_commit_sha"], reading["facts"]["verified_candidate_sha"]))
        self.assertFalse(self.service.precondition("task.cancel", "T1")["required"])
        self.assertEqual(before, self.db.query("SELECT COUNT(*) FROM audit_events")[0][0])


class LocalHumanDecisionTransportTests(IntentWorld):
    """FR-11: a same-uid identity is not a person while the unsandboxed herdr-tui transport is configured."""

    def service_for(self, transport: str | None) -> IntentService:
        return IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: transport)

    def test_local_and_socket_human_only_intents_are_refused_under_herdr_tui(self) -> None:
        service = self.service_for("herdr-tui")
        self.ready_for_review("T1")
        for principal in (self.local, peer_principal(os.geteuid(), self.state_dir)):
            envelope = service.new_envelope("task.approve", "T1", {"reason": "r"}, precondition_digest=service.precondition_digest("task.approve", "T1"))
            with self.subTest(principal.auth_method), self.assertRaisesRegex(IntentForbidden, "herdr-tui") as caught:
                service.submit(principal, envelope)
            self.assertIn("acp", str(caught.exception))
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.intent_rows())
        self.assertEqual(2, len(self.audit("INTENT_REFUSED")))

    def test_a_human_token_and_non_human_only_local_intents_still_work_under_herdr_tui(self) -> None:
        service = self.service_for("herdr-tui")
        self.ready_for_review("T1")
        _, human = self.token_principal("person", "human", "task:review")
        self.assertEqual("SUCCEEDED", service.submit(human, service.new_envelope("task.approve", "T1", {"reason": "r"}, precondition_digest=service.precondition_digest("task.approve", "T1")))["outcome"])
        self.assertEqual("SUCCEEDED", service.submit(self.local, service.new_envelope("controller.pause", "controller"))["outcome"])

    def test_local_human_only_intents_work_with_the_acp_transport_and_fail_closed_when_unknown(self) -> None:
        self.ready_for_review("T1", "T2")
        acp = self.service_for("acp")
        self.assertEqual("SUCCEEDED", acp.submit(self.local, acp.new_envelope("task.approve", "T1", {"reason": "r"}, precondition_digest=acp.precondition_digest("task.approve", "T1")))["outcome"])
        unknown = self.service_for(None)
        with self.assertRaisesRegex(IntentForbidden, "could not be determined"):
            unknown.submit(self.local, unknown.new_envelope("task.approve", "T2", {"reason": "r"}, precondition_digest=unknown.precondition_digest("task.approve", "T2")))

    def test_the_configured_transport_is_read_from_the_controller_configuration(self) -> None:
        configuration = self.root / "config" / "controller.json"
        body = json.loads(configuration.read_text())
        self.assertEqual("acp", IntentService(self.db, root=self.root)._configured_transport())
        body["omp_execution"]["transport"] = "herdr-tui"
        configuration.write_text(json.dumps(body))
        self.assertEqual("herdr-tui", IntentService(self.db, root=self.root)._configured_transport())
        configuration.write_text("{broken")
        self.assertIsNone(IntentService(self.db, root=self.root)._configured_transport())


class AuditBoundsTests(IntentWorld):
    """FR-20: refusals and failed authentications are audited at a bounded rate."""

    def test_refused_intents_are_audited_at_a_bounded_rate_per_principal(self) -> None:
        now = [1000.0]
        service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, monotonic=lambda: now[0])
        _, reader = self.token_principal("reader", "human", "read")
        for _ in range(REFUSAL_BURST + 15):
            with self.assertRaises(IntentForbidden):
                service.submit(reader, service.new_envelope("controller.pause", "controller"))
        self.assertEqual(REFUSAL_BURST, len(self.audit("INTENT_REFUSED")))
        self.assertEqual(1, len(self.audit("INTENT_REFUSALS_RATE_LIMITED")))
        now[0] += REFUSAL_REFILL_SECONDS * 3
        with self.assertRaises(IntentForbidden):
            service.submit(reader, service.new_envelope("controller.pause", "controller"))
        self.assertEqual(REFUSAL_BURST + 1, len(self.audit("INTENT_REFUSED")))
        # Another principal has its own budget.
        _, other = self.token_principal("other", "human", "read")
        with self.assertRaises(IntentForbidden):
            service.submit(other, service.new_envelope("controller.pause", "controller"))
        self.assertEqual("other", self.audit("INTENT_REFUSED")[-1]["actor"])

    def test_failed_authentications_leave_one_bounded_record_per_client_per_minute(self) -> None:
        now = [10.0]
        service = IntentService(self.db, root=self.root, clock=self.clock, monotonic=lambda: now[0])
        self.assertTrue(service.record_auth_failure("203.0.113.9", "bad token"))
        self.assertFalse(service.record_auth_failure("203.0.113.9", "bad token"))
        self.assertTrue(service.record_auth_failure("203.0.113.10", "bad token"))
        now[0] += AUTH_FAILURE_INTERVAL_SECONDS + 1
        self.assertTrue(service.record_auth_failure("203.0.113.9", "bad token"))
        rows = self.audit("AUTHENTICATION_FAILED")
        self.assertEqual(3, len(rows))
        self.assertEqual({"unauthenticated:203.0.113.9", "unauthenticated:203.0.113.10"}, {row["actor"] for row in rows})
        self.assertNotIn("fct1", json.dumps([dict(row) for row in rows]))
