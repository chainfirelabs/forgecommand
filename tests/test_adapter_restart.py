"""R23-ADAPTER-RESTART item 1: restart a turned-on adapter (Turn off, then Turn on, in one action).

* One confirmation and one step-up (the proof of ``adapter.enable``, bound to the restart plan digest), two enablement events, two audit rows naming the restart.
* Both halves run in one write transaction.  A plan that would be refused changes nothing.  A Turn on half refused inside the transaction leaves the adapter off, and says so.
* ``GET /api/v1/adapters/{id}/restart-plan`` and the Restart button on the Admin page.
* R24-RESTART-BENCHMARK-ID: the restart plan carries the benchmark run id on the turned-on record (a given id wins) and says where it came from, and the page and the command line say it.

Real database, accounts, sessions, allowlist and lifecycle (the mock adapters of ``tests.adapter_world``); one loopback listener on an ephemeral port; no model.
"""
from __future__ import annotations

import http.client
import json
import shlex
import sqlite3
from unittest import mock

from forgecommand import adapter_web, step_up as step_up_module
from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.intents import ADAPTER_TOKEN_REAUTH, IntentConflict, IntentForbidden
from forgecommand.service import BackgroundServer, build_api_server
from tests import fast_fixtures
from tests.adapter_world import ADAPTERS
from tests.test_adapter_plan_commands import ORBIT, PrintedWorld, shown_in
from tests.test_adapter_session_lifecycle import PURPOSE, SessionAdapterWorld
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_intent_transports import call

QUILL = ADAPTERS["quill"][0]
RESTART = "adapter.restart"
FIRST_RUN, SECOND_RUN = "bench-run-one", "bench-run-two"
CARRIED_ON_THE_PAGE = f"The restart records benchmark run {FIRST_RUN}, carried over from the record of the last time this adapter was turned on."
NONE_ON_THE_PAGE = "The record of the last time this adapter was turned on has no benchmark run id, so the restart records none."
CARRIED_AT_THE_COMMAND_LINE = f"Benchmark run the restart will record: {FIRST_RUN}, carried over from the record of the last time this adapter was turned on."
GIVEN_AT_THE_COMMAND_LINE = f"Benchmark run the restart will record: {SECOND_RUN}, as you gave it with --benchmark-run-id."
NONE_AT_THE_COMMAND_LINE = "The record of the last time this adapter was turned on has no benchmark run id and you gave none, so the restart records none."


CARD_WITH_RUN = f"Benchmark run on its current turned-on record: {FIRST_RUN}."
CARD_WITHOUT_RUN = "No benchmark run is recorded on its current turned-on record."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def planned(plan: dict) -> tuple[str | None, str]:
    return plan["payload"]["benchmark_run_id"], plan["payload"]["benchmark_run_id_source"]


def recorded(database) -> list[tuple[str, str | None]]:
    return [(row["event_type"], row["benchmark_run_id"]) for row in database.query("SELECT event_type,benchmark_run_id FROM adapter_enablement_events ORDER BY sequence_id")]


class RestartWorld(SessionAdapterWorld):
    """The reviewer ``quill`` is turned on by Alex, an administrator."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("quill")
        self.alex_answer, self.alex = self.sign_in("Alex")
        self.enable_as_admin(self.alex, QUILL)

    def restart_plan(self, principal=None) -> dict:
        return self.service.adapter_restart_plan(principal or self.alex, QUILL, {})

    def restart_envelope(self, principal, confirm: str, proof: str | None, *, key: str | None = None, adapter: str = QUILL) -> dict:
        params = {"confirm": confirm, "reason": "Use the newer check", **({} if proof is None else {"step_up": proof})}
        return self.service.new_envelope(RESTART, adapter, params, idempotency_key=key or f"ui-{len(self.db.query('SELECT 1 FROM controller_intents'))}-restart",
                                         precondition_digest=self.service.precondition_digest(RESTART, adapter, {}, principal))

    def restart(self, principal, confirm: str, proof: str | None, **kwargs) -> dict:
        return self.service.submit(principal, self.restart_envelope(principal, confirm, proof, **kwargs))

    def confirmed(self) -> tuple[str, str]:
        digest = self.restart_plan()["plan_digest"]
        return digest, self.proof(self.alex, digest)["proof"]

    def state(self) -> str:
        return self.lifecycle.status(QUILL)["adapters"][0]["state"]

    def selected(self) -> str | None:
        chosen = self.lifecycle.select("reviewer")
        return None if chosen is None else chosen.adapter_id

    def counts(self) -> tuple[int, int]:
        return len(self.audit("ADAPTER_DISABLED")), len(self.audit("ADAPTER_ENABLED"))

    def turn_on_with(self, run_id: str | None) -> None:
        """Turn ``quill`` off, then on again by the ordinary Turn on, recording ``run_id``."""
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        plan = self.lifecycle.enable_plan(QUILL, benchmark_run_id=run_id)
        self.lifecycle.enable(QUILL, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture", benchmark_run_id=run_id)


class RestartTests(RestartWorld):
    def test_restart_puts_a_newer_passing_check_in_force(self) -> None:
        self.fresh_conformance("quill", "conformance-quill-2")
        self.assertEqual(({QUILL: "newer_result"}, None), (self.lifecycle.passed_over(), self.selected()))
        digest, proof = self.confirmed()
        done = self.restart(self.alex, digest, proof)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(({}, QUILL), (self.lifecycle.passed_over(), self.selected()))

    def test_one_proof_two_events_and_two_audit_rows_that_name_the_restart(self) -> None:
        granted = len(self.audit("STEP_UP_GRANTED"))
        digest, proof = self.confirmed()
        done = self.restart(self.alex, digest, proof)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual([f"{QUILL}:ENABLED", f"{QUILL}:DISABLED", f"{QUILL}:ENABLED"], self.events())
        self.assertEqual((granted + 1, 0), (len(self.audit("STEP_UP_GRANTED")), self.live_proofs()))
        used = self.audit("STEP_UP_USED")[-1]
        self.assertEqual(done["intent_id"], used["intent_id"])
        self.assertIn("restart", used["reason"])
        for row in (self.audit("ADAPTER_DISABLED")[-1], self.audit("ADAPTER_ENABLED")[-1]):
            details = json.loads(row["details_json"])
            self.assertEqual((done["intent_id"], done["intent_id"], RESTART, "Use the newer check", done["result"]["step_up_id"]),
                             (row["intent_id"], details["intent_id"], details["part_of"], details["reason"], details["step_up_id"]))
            self.assertIn("part of a restart", row["reason"])
        self.assertEqual(done["result"]["disabled_event_id"], json.loads(self.audit("ADAPTER_DISABLED")[-1]["details_json"])["event_id"])

    def test_an_enable_digest_never_confirms_a_restart_and_the_reverse(self) -> None:
        plan = self.restart_plan()
        self.assertEqual("AdapterRestartPlan", plan["plan"]["payload"]["kind"])
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        enable = self.plan(self.alex, QUILL)["plan_digest"]
        self.assertNotEqual(enable, plan["plan_digest"])
        refused = self.service.submit(self.local, self.enable_envelope(self.local, QUILL, plan["plan_digest"], None))
        self.assertEqual("FAILED", refused["outcome"], refused)
        self.assertEqual("DISABLED", self.state())
        self.enable_as_admin(self.alex, QUILL)
        before = self.events()
        refused = self.restart(self.local, enable, None)
        self.assertEqual("FAILED", refused["outcome"], refused)
        self.assertIn("does not match the current restart plan", refused["error"]["message"])
        proof = self.proof(self.alex, enable)["proof"]
        refused = self.restart(self.alex, enable, proof)
        self.assertIn("no confirmation was used", refused["error"]["message"])
        self.assertEqual((before, 1, "ENABLED"), (self.events(), self.live_proofs(), self.state()))

    def test_a_plan_that_would_be_refused_changes_nothing_and_spends_nothing(self) -> None:
        digest, proof = self.confirmed()
        self.deactivate_and_activate_fleet("activation-two")
        before = (self.events(), self.counts())
        with self.assertRaises(IntentConflict) as caught:
            self.restart_plan()
        self.assertIn("is still turned on", str(caught.exception))
        answer = self.restart(self.alex, digest, proof)
        self.assertEqual("FAILED", answer["outcome"], answer)
        for words in ("is still turned on", "Nothing was changed and no confirmation was used"):
            self.assertIn(words, answer["error"]["message"])
        self.assertEqual((before, 1, "ENABLED"), ((self.events(), self.counts()), self.live_proofs(), self.state()))
        with self.assertRaises(ConfigurationError):
            self.lifecycle.restart(QUILL, confirm=digest, actor="operator-one", reason="fixture")
        self.assertEqual(before, (self.events(), self.counts()))

    def check_left_off(self, patcher, why: str, secret: str) -> None:
        digest, proof = self.confirmed()
        disabled, enabled = self.counts()
        envelope = self.restart_envelope(self.alex, digest, proof, key="refused-half")
        with patcher:
            answer = self.service.submit(self.alex, envelope)
        self.assertEqual(("FAILED", "ConfirmationUsed"), (answer["outcome"], answer["error"]["type"]), answer)
        message = answer["error"]["message"]
        for words in ("Your confirmation was used", "The adapter is now turned off", why, "select Turn on"):
            self.assertIn(words, message)
        self.assertNotIn(secret, message, "a session never sees exception text")
        self.assertEqual("password", answer["error"]["reauthenticated_by"])
        self.assertEqual([f"{QUILL}:ENABLED", f"{QUILL}:DISABLED"], self.events())
        self.assertEqual(("DISABLED", (disabled + 1, enabled), 0), (self.state(), self.counts(), self.live_proofs()))
        again = self.service.submit(self.alex, envelope)
        self.assertEqual((True, "FAILED", answer["intent_id"], answer["error"]), (again["idempotent_replay"], again["outcome"], again["intent_id"], again["error"]))
        self.assertEqual(2, len(self.events()))
        self.enable_as_admin(self.alex, QUILL)      # (the card then offers Turn on, and it works)

    def test_a_database_refusal_of_the_turn_on_half_leaves_the_adapter_off(self) -> None:
        real = AdapterLifecycle._append_event  # noqa: SLF001

        def refused(connection, event, **kwargs):
            if event["event_type"] == "ENABLED":
                event = {**event, "conformance_event_id": "no-such-conformance"}      # (migration 034's own trigger refuses it)
            return real(connection, event, **kwargs)
        self.check_left_off(mock.patch.object(AdapterLifecycle, "_append_event", staticmethod(refused)), "could not record turning it on", "no-such-conformance")

    def test_a_failed_audit_row_for_the_turn_on_half_leaves_the_adapter_off(self) -> None:
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == "ADAPTER_ENABLED":
                raise sqlite3.OperationalError("the audit table is busy")
            return real(connection, **kwargs)
        self.check_left_off(mock.patch.object(self.db, "audit", failing), "could not record turning it on", "audit table is busy")

    def test_facts_refused_after_the_turn_off_half_leave_the_adapter_off(self) -> None:
        real = AdapterLifecycle._enable_facts  # noqa: SLF001

        def lapsed(lifecycle, connection, adapter_id, benchmark_run_id, **kwargs):
            if lifecycle._latest_state(connection, adapter_id)[0] == "DISABLED" and connection.in_transaction:  # noqa: SLF001
                raise ConfigurationError("its Fleet endpoint or role qualification is not currently valid: /private/detail")
            return real(lifecycle, connection, adapter_id, benchmark_run_id, **kwargs)
        self.check_left_off(mock.patch.object(AdapterLifecycle, "_enable_facts", lapsed), "qualification is not current", "/private/detail")

    def test_a_failed_audit_row_for_the_turn_off_half_changes_nothing(self) -> None:
        digest, proof = self.confirmed()
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == "ADAPTER_DISABLED":
                raise sqlite3.OperationalError("the audit table is busy")
            return real(connection, **kwargs)
        with mock.patch.object(self.db, "audit", failing):
            answer = self.restart(self.alex, digest, proof)
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertIn("Your confirmation was used", answer["error"]["message"])
        self.assertEqual(([f"{QUILL}:ENABLED"], "ENABLED"), (self.events(), self.state()))

    def test_no_other_writer_can_act_between_the_halves(self) -> None:
        real = AdapterLifecycle._append_event  # noqa: SLF001
        tried: list[str] = []

        def watched(connection, event, **kwargs):
            real(connection, event, **kwargs)
            other = sqlite3.connect(str(self.db.path), timeout=0, isolation_level=None)
            try:
                other.execute("BEGIN IMMEDIATE")
                tried.append(event["event_type"] + " open")
                other.execute("ROLLBACK")
            except sqlite3.OperationalError:
                tried.append(event["event_type"] + " locked")
            finally:
                other.close()
        digest, proof = self.confirmed()
        with mock.patch.object(AdapterLifecycle, "_append_event", staticmethod(watched)):
            self.assertEqual("SUCCEEDED", self.restart(self.alex, digest, proof)["outcome"])
        self.assertEqual(["DISABLED locked", "ENABLED locked"], tried)

    def test_an_adapter_that_is_not_turned_on_is_refused(self) -> None:
        digest = self.restart_plan()["plan_digest"]
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        with self.assertRaises(IntentConflict) as caught:
            self.restart_plan()
        self.assertEqual(adapter_web.WORDS["not_on"][0], str(caught.exception))
        answer = self.restart(self.local, digest, None)
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertIn("must be turned on to be restarted", answer["error"]["message"])
        self.assertEqual([f"{QUILL}:ENABLED", f"{QUILL}:DISABLED"], self.events())
        self.ready("orbit")
        with self.assertRaisesRegex(ConfigurationError, "registered but never turned on"):
            self.lifecycle.restart_plan(ADAPTERS["orbit"][0])
        with self.assertRaisesRegex(ConfigurationError, "is not registered"):
            self.lifecycle.restart_plan("never-registered-v1")

    def test_the_read_only_view_cannot_restart(self) -> None:
        digest = self.restart_plan()["plan_digest"]
        with self.assertRaisesRegex(ConfigurationError, "read-only adapter view"):
            self.service._adapter_metadata().restart(QUILL, confirm=digest, actor="operator-one", reason="fixture")  # noqa: SLF001
        self.assertEqual([f"{QUILL}:ENABLED"], self.events())


class RestartAuthorityTests(RestartWorld):
    def test_an_operator_a_session_without_a_proof_and_automation_are_refused(self) -> None:
        digest = self.restart_plan()["plan_digest"]
        _answer, sam = self.sign_in("Sam")
        for attempt in (lambda: self.restart_plan(sam), lambda: self.restart(sam, digest, None), lambda: self.proof(sam, digest)):
            with self.assertRaises(IntentForbidden):
                attempt()
        spare = self.proof(self.alex, digest)["proof"]
        self.refused(self.alex, self.restart_envelope(self.alex, digest, None), adapter_web.no_restart_proof_words(QUILL))
        robot = self.token("robot-adapters", None, "read", "adapter:lifecycle", "job:submit", kind="automation")
        with self.assertRaisesRegex(IntentForbidden, "human decision"):
            self.service.submit(robot, self.restart_envelope(self.local, digest, None))
        self.assertEqual(([f"{QUILL}:ENABLED"], 1), (self.events(), self.live_proofs()))
        self.assertTrue(spare)

    def test_a_session_is_offered_restart_only_as_an_administrator(self) -> None:
        _answer, sam = self.sign_in("Sam")
        self.assertIn(RESTART, self.service.session(self.alex)["actions"])
        self.assertNotIn(RESTART, self.service.session(sam)["actions"])

    def test_a_refused_proof_leaves_the_adapter_on(self) -> None:
        digest = self.restart_plan()["plan_digest"]
        wrong = self.proof(self.alex, "b2" * 32)["proof"]
        answer = self.restart(self.alex, digest, wrong)
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertIn("nothing was enabled or restarted", answer["error"]["message"])
        self.assertEqual([f"{QUILL}:ENABLED"], self.events())

    def test_the_workstation_and_a_token_restart_with_no_proof(self) -> None:
        done = self.restart(self.local, self.restart_plan(self.local)["plan_digest"], None)
        self.assertEqual(("SUCCEEDED", step_up_module.LOCAL, None), (done["outcome"], done["result"]["reauthenticated_by"], done["result"]["step_up_id"]), done)
        self.service.accounts.create("Ops", "operator", actor="test")
        token = self.token("ops-phone", "Ops", "read", "adapter:lifecycle")
        spare = self.proof(self.alex, "c3" * 32)["proof"]
        done = self.restart(token, self.restart_plan(token)["plan_digest"], spare)
        self.assertEqual(("SUCCEEDED", ADAPTER_TOKEN_REAUTH), (done["outcome"], done["result"]["reauthenticated_by"]), done)
        self.assertEqual((1, 5), (self.live_proofs(), len(self.events())))

    def test_the_workstation_is_told_the_adapter_is_off_and_gets_the_controllers_reason(self) -> None:
        digest = self.restart_plan(self.local)["plan_digest"]
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == "ADAPTER_ENABLED":
                raise sqlite3.OperationalError("the audit table is busy")
            return real(connection, **kwargs)
        with mock.patch.object(self.db, "audit", failing):
            answer = self.restart(self.local, digest, None)
        self.assertEqual(("FAILED", "AdapterRestartRefused"), (answer["outcome"], answer["error"]["type"]), answer)
        for words in ("is now turned OFF", "the audit table is busy", f"forgecommand adapter enable {QUILL} --plan"):
            self.assertIn(words, answer["error"]["message"])
        self.assertEqual("DISABLED", self.state())

    def test_the_lifecycle_error_does_not_say_nothing_was_changed(self) -> None:
        digest = self.lifecycle.restart_plan(QUILL)["payload_sha256"]
        real = AdapterLifecycle._append_event  # noqa: SLF001

        def refused(connection, event, **kwargs):
            if event["event_type"] == "ENABLED":
                event = {**event, "conformance_event_id": "no-such-conformance"}
            return real(connection, event, **kwargs)
        with mock.patch.object(AdapterLifecycle, "_append_event", staticmethod(refused)), self.assertRaises(ConductorError) as caught:
            self.lifecycle.restart(QUILL, confirm=digest, actor="operator-one", reason="fixture")
        self.assertIn("The database refused the ENABLED event", str(caught.exception))
        self.assertNotIn("Nothing was changed", str(caught.exception))
        self.assertEqual("DISABLED", self.state())

    def test_the_step_up_words_cover_a_restart(self) -> None:
        rules = step_up_module.RULES[PURPOSE]
        self.assertIn("restart", rules.note)
        for words in (step_up_module.ADAPTER_NO_FACTOR, step_up_module.ADAPTER_MISSING, step_up_module.ADAPTER_UNKNOWN, step_up_module.ADAPTER_MISMATCH):
            self.assertIn("restart", words)


class RestartPlanRouteTests(RestartWorld):
    def test_the_restart_plan_route_has_the_gate_of_the_enable_plan(self) -> None:
        sam_answer, _sam = self.sign_in("Sam")
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.service.token_store)
        background = BackgroundServer(server, "restart-api").start()
        self.addCleanup(background.stop)

        def get(path: str, session: str | None) -> tuple[int, dict]:
            headers = {} if session is None else {"Authorization": f"Bearer {session}"}
            status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=20), "GET", path, headers=headers)
            return status, body
        path, alex = f"/api/v1/adapters/{QUILL}/restart-plan", self.alex_answer["session"]
        status, body = get(path, alex)
        self.assertEqual(200, status, body)
        self.assertEqual((QUILL, "AdapterRestartPlan", body["plan_digest"]), (body["adapter_id"], body["plan"]["payload"]["kind"], body["plan"]["payload_sha256"]))
        self.assertEqual(self.service.precondition_digest(RESTART, QUILL, {}, self.alex), body["precondition_digest"])
        self.assertIn("stays selected for reviews after the restart", body["effect"]["roles"][0]["words"])
        self.assertEqual((401, 403), (get(path, None)[0], get(path, sam_answer["session"])[0]))
        self.assertEqual(404, get("/api/v1/adapters/never-registered-v1/restart-plan", alex)[0])
        self.assertEqual(400, get(path + "?benchmark_run_id=a&benchmark_run_id=b", alex)[0])
        self.assertEqual(404, get("/api/v1/adapters/has%20space/restart-plan", alex)[0])
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        self.assertEqual(409, get(path, alex)[0])

    def test_the_effect_says_when_a_restart_gives_the_adapter_the_role_back(self) -> None:
        self.fresh_conformance("quill", "conformance-quill-2")
        role = self.restart_plan()["effect"]["roles"][0]
        self.assertEqual((None, True), (role["serving_now"], role["takes_over"]))
        self.assertIn("After the restart this adapter would be selected for reviews", role["words"])


class RestartBenchmarkTests(RestartWorld):
    """The benchmark run id recorded at turn-on stays through a restart."""

    def setUp(self) -> None:
        super().setUp()
        self.record_benchmark_runs(FIRST_RUN, SECOND_RUN)
        self.turn_on_with(FIRST_RUN)

    def test_the_plan_carries_the_id_recorded_at_turn_on(self) -> None:
        self.assertEqual((FIRST_RUN, "carried"), planned(self.restart_plan()["plan"]))
        self.assertEqual((FIRST_RUN, "carried"), planned(self.lifecycle.restart_plan(QUILL)))

    def test_the_digest_covers_the_carried_id_and_a_confirm_after_it_changed_is_refused(self) -> None:
        first = self.restart_plan()
        proof = self.proof(self.alex, first["plan_digest"])["proof"]
        self.turn_on_with(SECOND_RUN)
        second = self.restart_plan()
        old, new = first["plan"]["payload"], second["plan"]["payload"]
        self.assertEqual(["benchmark_run_id"], [name for name in old if old[name] != new[name]])
        self.assertNotEqual(first["plan_digest"], second["plan_digest"])
        before = recorded(self.db)
        refused = self.restart(self.alex, first["plan_digest"], proof)
        self.assertEqual("FAILED", refused["outcome"], refused)
        for words in ("restart plan changed after you read it", "or the benchmark run id on its record changed", "no confirmation was used"):
            self.assertIn(words, refused["error"]["message"])
        with self.assertRaisesRegex(ConfigurationError, "does not match the current restart plan.*the benchmark run id the restart would record"):
            self.lifecycle.restart(QUILL, confirm=first["plan_digest"], actor="operator-one", reason="fixture")
        self.assertEqual((before, 1), (recorded(self.db), self.live_proofs()))

    def test_a_given_id_wins_and_the_plan_says_it_was_given(self) -> None:
        carried = self.lifecycle.restart_plan(QUILL)
        same = self.lifecycle.restart_plan(QUILL, benchmark_run_id=FIRST_RUN)
        self.assertEqual((FIRST_RUN, "given"), planned(same))
        self.assertNotEqual(carried["payload_sha256"], same["payload_sha256"])
        plan = self.lifecycle.restart_plan(QUILL, benchmark_run_id=SECOND_RUN)
        self.assertEqual((SECOND_RUN, "given"), planned(plan))
        with self.assertRaisesRegex(ConfigurationError, "does not match the current restart plan"):
            self.lifecycle.restart(QUILL, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture")
        self.lifecycle.restart(QUILL, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture", benchmark_run_id=SECOND_RUN)
        self.assertEqual([("DISABLED", None), ("ENABLED", SECOND_RUN)], recorded(self.db)[-2:])
        self.assertEqual((SECOND_RUN, "carried"), planned(self.lifecycle.restart_plan(QUILL)))

    def test_a_confirmed_restart_records_the_carried_id_every_time(self) -> None:
        digest, proof = self.confirmed()
        done = self.restart(self.alex, digest, proof)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual([("DISABLED", None), ("ENABLED", FIRST_RUN)], recorded(self.db)[-2:])
        stored = json.loads(self.db.query("SELECT payload_json FROM adapter_enablement_events ORDER BY sequence_id DESC LIMIT 1")[0]["payload_json"])
        self.assertNotIn("benchmark_run_id_source", stored, "where the id came from is part of the plan, not of the stored event")
        plan = self.lifecycle.restart_plan(QUILL)
        self.lifecycle.restart(QUILL, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture")
        self.assertEqual([("DISABLED", None), ("ENABLED", FIRST_RUN)], recorded(self.db)[-2:])

    def test_with_no_id_on_the_record_and_none_given_the_plan_says_so_and_records_none(self) -> None:
        self.turn_on_with(None)      # (the id on an earlier record is not looked for)
        self.assertEqual((None, "none"), planned(self.restart_plan()["plan"]))
        digest, proof = self.confirmed()
        done = self.restart(self.alex, digest, proof)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual([("DISABLED", None), ("ENABLED", None)], recorded(self.db)[-2:])

    def test_turning_on_carries_nothing_and_its_plan_has_no_new_field(self) -> None:
        restart = self.lifecycle.restart_plan(QUILL)["payload"]
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        enable = self.lifecycle.enable_plan(QUILL)["payload"]
        self.assertIsNone(enable["benchmark_run_id"])
        self.assertEqual(set(restart) - {"benchmark_run_id_source"}, set(enable))


class BenchmarkShownTests(RestartWorld):
    """The Adapters card payload and the intent results carry the run id of the current ENABLED record."""

    def card(self) -> dict:
        view = adapter_web.adapters_view(self.db, self.service._adapter_metadata())  # noqa: SLF001
        return next(item for item in view["adapters"] if item["adapter_id"] == QUILL)

    def test_a_turned_on_card_carries_the_id_or_none_and_a_turned_off_one_has_no_field(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.turn_on_with(FIRST_RUN)
        self.assertEqual(FIRST_RUN, self.card()["benchmark_run_id"])
        self.turn_on_with(None)
        self.assertIn("benchmark_run_id", self.card())
        self.assertIsNone(self.card()["benchmark_run_id"])
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        self.assertNotIn("benchmark_run_id", self.card())

    def test_the_restart_result_names_the_id_the_new_record_holds(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.turn_on_with(FIRST_RUN)
        digest, proof = self.confirmed()
        self.assertEqual(FIRST_RUN, self.restart(self.alex, digest, proof)["result"]["benchmark_run_id"])
        self.turn_on_with(None)
        digest, proof = self.confirmed()
        done = self.restart(self.alex, digest, proof)
        self.assertEqual(("SUCCEEDED", None), (done["outcome"], done["result"]["benchmark_run_id"]), done)

    def test_the_turn_on_result_names_the_id_the_new_record_holds(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        self.assertIsNone(self.enable_as_admin(self.alex, QUILL)["result"]["benchmark_run_id"])
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        plan = self.lifecycle.enable_plan(QUILL, benchmark_run_id=FIRST_RUN)
        done = self.lifecycle.enable(QUILL, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture", benchmark_run_id=FIRST_RUN)
        self.assertEqual(FIRST_RUN, done["benchmark_run_id"])

    def test_the_turn_on_message_on_the_page_names_the_run_or_none(self) -> None:
        from pathlib import Path
        source = (Path(adapter_web.__file__).parent / "templates" / "admin.js").read_text(encoding="utf-8")
        self.assertIn("The new record holds benchmark run ", source)
        self.assertIn("The new record holds no benchmark run.", source)


PAGE = r"""
(async()=>{
  const out={};let reads=0;const views=__VIEWS__;
  boot({'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
    '/api/v1/adapters/__ID__/restart-plan':__PLAN__,'/api/v1/adapters':()=>views[Math.min(reads++,views.length-1)],
    '/api/v1/account':__ACCOUNT__,'/api/v1/step-up':{step_up:{proof:'p'.repeat(22)}},
    '/api/v1/intents':(url,method,body)=>{out.sent=body;return __ANSWER__;}});
  const tick=async()=>{for(let i=0;i<60;i++)await new Promise(done=>setImmediate(done));};
  const buttons=()=>all(E('adapters'),n=>n.tag==='button').map(n=>n.textContent);
  await tick();out.before=buttons();out.card=all(E('adapters'),n=>n.tag==='p').map(n=>n.textContent);
  all(E('adapters'),n=>n.tag==='button'&&n.textContent==='Restart')[0].click();await tick();
  out.title=said_('adapter-sheet-title');out.text=all(E('adapter-sheet-body'),n=>n.tag==='p'||n.tag==='li').map(n=>n.textContent);
  out.commands=all(E('adapter-sheet-body'),n=>n.tag==='code').map(n=>n.textContent);
  out.confirmWords=E('adapter-confirm').textContent;
  if(!E('adapter-confirm').hidden){E('adapter-reason').value='fixture';E('adapter-password').value='example';trigger(E('adapter-confirm'),'click');await tick();}
  out.said=E('admin-message').textContent;out.error=E('adapter-sheet-error').textContent;out.open=!E('adapter-sheet').hidden;out.confirmHidden=E('adapter-confirm').hidden;out.after=buttons();
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


class RestartPageTests(RestartWorld):
    def test_the_adapters_guide_reads_without_its_in_page_links(self) -> None:
        """The Docs page draws an in-page link as plain text, so a label keeps no asterisks and a sentence does not depend on the link."""
        from pathlib import Path
        guide = (Path(__file__).resolve().parents[1] / "docs" / "guides" / "adapters.md").read_text(encoding="utf-8")
        self.assertNotIn("[**", guide)
        for broken in (". [When a cloud adapter is given a review](#cloud-reviews) says", ". [At the command line](#cli) explains"):
            self.assertNotIn(broken, guide)

    def test_the_card_intro_names_all_three_commands(self) -> None:
        from pathlib import Path
        source = (Path(adapter_web.__file__).parent / "templates" / "admin.js").read_text(encoding="utf-8")
        self.assertIn("At the command line these are forgecommand adapter enable, disable and restart.", source)

    def view(self) -> dict:
        return {"schema_version": "1.0", **adapter_web.adapters_view(self.db, self.service._adapter_metadata())}  # noqa: SLF001

    def page(self, answer: str, *, account: dict | None = None, after: str = "ENABLED") -> dict:
        plan = self.restart_plan()
        on = self.view()
        if after == "DISABLED":
            self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        script = (PAGE.replace("__VIEWS__", json.dumps([on, self.view()])).replace("__ID__", QUILL).replace("__PLAN__", json.dumps(plan))
                  .replace("__ACCOUNT__", json.dumps({"password": {"set": True}} if account is None else account)).replace("__ANSWER__", answer))
        return run_node(self, ADMIN_NODE + script, "admin.js")

    def test_a_turned_on_card_offers_restart_before_turn_off_and_restarts_it(self) -> None:
        seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})")
        self.assertEqual(["Restart", "Turn off"], [name for name in seen["before"] if name in ("Restart", "Turn on", "Turn off")], seen)
        self.assertEqual(f"Restart {QUILL}", seen["title"])
        self.assertEqual((RESTART, QUILL, "p" * 22), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["params"]["step_up"]))
        self.assertIn("The adapter was restarted", seen["said"])
        self.assertFalse(seen["open"])

    def test_a_refusal_after_the_confirmation_shows_the_words_and_reloads_to_turn_on(self) -> None:
        words = "Your confirmation was used. The adapter is now turned off."
        for answer in (f"response(200,{{outcome:'FAILED',error:{{message:'{words}'}}}})", f"response(200,{{outcome:'FAILED',idempotent_replay:true,error:{{message:'{words}'}}}})"):
            with self.subTest(answer):
                if self.state() != "ENABLED":
                    self.enable_as_admin(self.alex, QUILL)
                seen = self.page(answer, after="DISABLED")
                self.assertEqual((words, True, True), (seen["error"], seen["open"], seen["confirmHidden"]), seen)
                self.assertIn("Turn on", seen["after"])
                self.assertNotIn("Restart", seen["after"])

    def test_the_confirm_button_names_only_the_factors_the_account_has(self) -> None:
        for account, words in (({"password": {"set": True}}, "Confirm with your password"),
                               ({"password": {"set": False}, "authenticator": "active"}, "Confirm with your code"),
                               ({"password": {"set": True}, "authenticator": "active"}, "Confirm with your password or code")):
            with self.subTest(account):
                if self.state() != "ENABLED":
                    self.enable_as_admin(self.alex, QUILL)
                seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})", account=account)
                self.assertEqual(words, seen["confirmWords"], seen)

    def test_an_account_that_cannot_confirm_here_gets_the_two_restart_commands(self) -> None:
        seen = self.page("response(500,{})", account={})
        self.assertEqual([f"forgecommand adapter restart {QUILL} --plan",
                          f"forgecommand adapter restart {QUILL} --confirm <plan digest> --actor <your name> --reason \"<why>\""], seen["commands"], seen)
        self.assertNotIn("sent", seen)
        self.assertIn(NONE_ON_THE_PAGE, seen["text"])

    def test_the_sheet_shows_the_carried_benchmark_run_and_where_it_came_from(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.turn_on_with(FIRST_RUN)
        seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})")
        self.assertIn(CARRIED_ON_THE_PAGE, seen["text"])
        self.assertNotIn(NONE_ON_THE_PAGE, seen["text"])
        self.assertNotIn("benchmark_run_id", seen["sent"]["params"], "the controller carries the id; the page gives none")

    def test_the_card_names_the_run_on_the_current_record_or_says_none(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.turn_on_with(FIRST_RUN)
        seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})")
        self.assertIn(CARD_WITH_RUN, seen["card"])
        self.assertNotIn(CARD_WITHOUT_RUN, seen["card"])
        self.turn_on_with(None)
        seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})")
        self.assertIn(CARD_WITHOUT_RUN, seen["card"])
        self.assertNotIn(CARD_WITH_RUN, seen["card"])

    def test_the_success_message_after_restart_names_the_run_the_new_record_holds(self) -> None:
        for result, words in (("{benchmark_run_id:'" + FIRST_RUN + "'}", f"The new record holds benchmark run {FIRST_RUN}."), ("{benchmark_run_id:null}", "The new record holds no benchmark run.")):
            with self.subTest(words):
                seen = self.page(f"response(200,{{outcome:'SUCCEEDED',result:{result}}})")
                self.assertEqual("The adapter was restarted: it was turned off and on again. Your confirmation and reason are recorded. " + words, seen["said"])

    def test_the_sheet_says_when_the_record_has_no_benchmark_run(self) -> None:
        seen = self.page("response(200,{outcome:'SUCCEEDED',result:{}})")
        self.assertIn(NONE_ON_THE_PAGE, seen["text"])


class RestartCommandTests(PrintedWorld):
    """``forgecommand adapter restart``, run through ``cli.main``; every command it prints is run as printed."""

    def setUp(self) -> None:
        super().setUp()
        self.prove("orbit")
        self.enable("orbit")

    def events(self) -> list[str]:
        return [event["event_type"] for event in self.lifecycle.status(ORBIT)["adapters"][0]["events"]]

    def refused_plan(self, *argv: str) -> str:
        before = self.lifecycle.status()
        code, printed = self.plain("adapter", "restart", ORBIT, "--plan", *argv)
        self.assertEqual(1, code, printed)
        self.assertIn("The adapter was not changed", printed)
        self.assertNotIn("What to do next", printed)
        self.assertEqual(before, self.lifecycle.status())
        return printed

    def run_the_shown_command(self, printed: str) -> None:
        commands = shown_in(printed.replace("\n", " "))
        self.assertEqual(1, len(commands), printed)
        code, done = self.plain(*shlex.split(commands[0]))
        self.assertEqual(4, code, f"{commands[0]!r}: {done}")

    def test_plan_then_the_printed_confirm_command_restarts_through_the_intent(self) -> None:
        plan = self.plan_then_confirm("adapter", "restart", ORBIT, "--plan")
        self.assertEqual("AdapterRestartPlan", plan["payload"]["kind"])
        self.assertEqual(["ENABLED", "DISABLED", "ENABLED"], self.events())
        self.assertEqual([("adapter.restart", "SUCCEEDED")],
                         [(row["intent_type"], row["outcome"]) for row in self.db.query("SELECT intent_type,outcome FROM controller_intents WHERE intent_type='adapter.restart'")])

    def turn_on_with(self, run_id: str) -> None:
        self.lifecycle.disable(ORBIT, actor="operator-one", reason="fixture")
        self.enable("orbit", benchmark_run_id=run_id)

    def restart_as_printed(self, *options: str) -> tuple[dict, str, list[str]]:
        """The plain plan, its JSON form and the command it prints; then that command is run."""
        code, printed = self.plain("adapter", "restart", ORBIT, "--plan", *options)
        self.assertEqual(4, code, printed)
        command = self.next_command(printed)
        expected = self.lifecycle.restart_plan(ORBIT, benchmark_run_id=options[1] if options else None)
        code, raw = self.plain("--json", "adapter", "restart", ORBIT, "--plan", *options)
        self.assertEqual((4, expected), (code, json.loads(raw)))
        code, done = self.plain(*command)
        self.assertEqual(0, code, done)
        return expected, printed, command

    def test_the_plain_plan_says_it_carries_the_benchmark_run_and_the_printed_command_records_it(self) -> None:
        self.record_benchmark_runs(FIRST_RUN)
        self.turn_on_with(FIRST_RUN)
        plan, printed, command = self.restart_as_printed()
        self.assertEqual((FIRST_RUN, "carried"), planned(plan))
        self.assertIn(CARRIED_AT_THE_COMMAND_LINE + "\n\nWhat to do next:", printed)
        self.assertNotIn("--benchmark-run-id", command)
        self.assertEqual([("DISABLED", None), ("ENABLED", FIRST_RUN)], recorded(self.db)[-2:])

    def test_the_plain_plan_says_a_benchmark_run_was_given_and_the_printed_command_keeps_it(self) -> None:
        self.record_benchmark_runs(FIRST_RUN, SECOND_RUN)
        self.turn_on_with(FIRST_RUN)
        plan, printed, command = self.restart_as_printed("--benchmark-run-id", SECOND_RUN)
        self.assertEqual((SECOND_RUN, "given"), planned(plan))
        self.assertIn(GIVEN_AT_THE_COMMAND_LINE + "\n\nWhat to do next:", printed)
        self.assertEqual(SECOND_RUN, command[command.index("--benchmark-run-id") + 1])
        self.assertEqual([("DISABLED", None), ("ENABLED", SECOND_RUN)], recorded(self.db)[-2:])

    def test_the_plain_plan_says_when_there_is_no_benchmark_run_to_record(self) -> None:
        plan, printed, command = self.restart_as_printed()
        self.assertEqual((None, "none"), planned(plan))
        self.assertIn(NONE_AT_THE_COMMAND_LINE + "\n\nWhat to do next:", printed)
        self.assertNotIn("--benchmark-run-id", command)
        self.assertEqual([("DISABLED", None), ("ENABLED", None)], recorded(self.db)[-2:])

    def test_usage_errors_are_those_of_enable(self) -> None:
        for argv, words in (((), "exactly one of --plan"), (("--plan", "--confirm", "0" * 64), "exactly one of --plan"),
                            (("--confirm", "0" * 64, "--reason", "fixture"), "Restarting needs --actor and --reason."),
                            (("--confirm", "0" * 64, "--actor", "operator-one"), "Restarting needs --actor and --reason.")):
            code, printed = self.plain("adapter", "restart", ORBIT, *argv)
            self.assertEqual(1, code, printed)
            self.assertIn("ADAPTER_USAGE", self.plain("--json", "adapter", "restart", ORBIT, *argv)[1])
            self.assertIn(words, printed)
        self.assertEqual(["ENABLED"], self.events())

    def test_a_plan_for_an_adapter_that_is_not_turned_on_says_nothing_was_changed(self) -> None:
        self.lifecycle.disable(ORBIT, actor="operator-one", reason="fixture")
        printed = self.refused_plan()
        self.assertIn("is turned off; it must be turned on to be restarted", printed)
        self.assertNotIn("still turned on", printed)

    def test_a_plan_for_an_unregistered_adapter_says_nothing_was_changed(self) -> None:
        code, printed = self.plain("adapter", "restart", "no-such-adapter", "--plan")
        self.assertEqual(1, code, printed)
        self.assertIn("The adapter was not changed", printed)
        self.assertIn("is not registered", printed)

    def test_a_plan_that_turn_on_would_refuse_leaves_it_on_and_its_command_runs(self) -> None:
        self.deactivate_and_activate_fleet("activation-two")
        printed = self.refused_plan()
        self.assertIn("is still turned on", printed)
        self.assertIn("turning it on again would be refused now", printed)
        self.run_the_shown_command(printed)

    def test_confirm_after_turn_on_became_refused_changes_nothing(self) -> None:
        digest = self.lifecycle.restart_plan(ORBIT)["payload_sha256"]
        self.deactivate_and_activate_fleet("activation-two")
        code, printed = self.plain("adapter", "restart", ORBIT, "--confirm", digest, "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual(1, code, printed)
        self.assertIn("The adapter was not changed and is still turned on", printed)
        self.assertEqual(["ENABLED"], self.events())

    def test_a_refused_turn_on_half_says_it_is_off_why_and_a_command_that_runs(self) -> None:
        digest = self.lifecycle.restart_plan(ORBIT)["payload_sha256"]
        real = AdapterLifecycle._append_event  # noqa: SLF001

        def refused(connection, event, **kwargs):
            if event["event_type"] == "ENABLED":
                event = {**event, "conformance_event_id": "no-such-conformance"}      # (migration 034's own trigger refuses it)
            return real(connection, event, **kwargs)
        with mock.patch.object(AdapterLifecycle, "_append_event", staticmethod(refused)):
            code, printed = self.plain("adapter", "restart", ORBIT, "--confirm", digest, "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual(1, code, printed)
        for words in ("is now turned OFF", "The database refused the ENABLED event"):
            self.assertIn(words, printed)
        self.assertNotIn("still turned on", printed)
        self.assertEqual(["ENABLED", "DISABLED"], self.events())
        commands = shown_in(printed.replace("\n", " "))
        self.assertEqual([f"adapter enable {ORBIT} --plan"], commands, printed)
        self.plan_then_confirm(*shlex.split(commands[0]))
        self.assertEqual(["ENABLED", "DISABLED", "ENABLED"], self.events())

    def test_the_command_the_session_refusal_names_runs(self) -> None:
        words = adapter_web.no_restart_proof_words(ORBIT)
        commands = shown_in(words)
        self.assertEqual([f"adapter restart {ORBIT} --plan"], commands, words)
        self.run_the_shown_command(words)
