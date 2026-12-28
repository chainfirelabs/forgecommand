"""Stage 16f (D-029): requalify and activate the Fleet from the dashboard.

Everything here uses fakes and a throwaway root: no model server, worker, service unit or network.  The qualification run itself is a
fake ``execute`` that records a real PASS (or reports a FAIL) the way the real one does, so planning, activation, the ledgers, the
switches and the intents are the controller's own code.  The pieces: eligibility, the permission and ``token grant``, the job lifecycle
(drain, requalify, ready, activate, restore; failure, cancel, decline, expiry, restart), concurrency refusals, the intents and their
preconditions, and the schema 45 migration.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import sqlite3
import subprocess
import threading
import time
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import attention, cli, fleet_requalify as fr, qualification_run as qrun
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.controller_lock import acquire_controller_lock
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, _time, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.intents import (
    DASHBOARD_ACTIONS, IntentForbidden, IntentPreconditionFailed, IntentService, OperatorTokens, SCOPES, TOKEN_PRESETS, local_principal,
)
from tests import fast_fixtures, policy_helpers
from tests.schema_downgrade import drop_schema45_objects, drop_schema88_objects
from tests.test_environment_contracts import qualification_body
from tests.test_qualified_dispatch import BUILD, ENDPOINT, OTHER_BUILD, QualifiedWorld, iso
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID

FLEET = "fleet-one"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class Clock:
    """The service's clock, moved by hand: records are made against real time, the assessment against this."""

    def __init__(self, offset: timedelta = timedelta(0)) -> None:
        self.offset = offset

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset


class FakeRun:
    """Stands in for ``qualification_run.execute``: reports progress, honors a cancel, records a real PASS (or says what failed)."""

    def __init__(self, world: "RequalifyWorld", *, fail: dict[str, str] | None = None, hold: bool = False, roles: tuple[str, ...] = ("implementation",)) -> None:
        self.world, self.fail, self.roles = world, fail, roles
        self.requests: list[qrun.RunRequest] = []
        self.switches: list[dict[str, bool]] = []
        self.started = threading.Event()
        self.release = threading.Event()
        if not hold:
            self.release.set()
        self.canceled = False

    def __call__(self, request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
        self.requests.append(request)
        self.switches.append(fr.read_switches(self.world.controller.db))
        seams.on_progress({"event": "started", "endpoint_id": request.endpoint_id, "roles": list(self.roles)})
        results: dict[str, str] = {}
        for index, role in enumerate(self.roles, start=1):
            seams.on_progress({"event": "role_started", "endpoint_id": request.endpoint_id, "role": role, "index": index, "total": len(self.roles)})
            self.started.set()
            while not self.release.is_set():
                if seams.should_cancel():
                    self.canceled = True
                    raise qrun.RunCanceled()
                time.sleep(0.01)
            ok = not (self.fail and role in self.fail)
            seams.on_progress({"event": "role_finished", "endpoint_id": request.endpoint_id, "role": role, "index": index, "total": len(self.roles), "result": "PASS" if ok else "FAIL"})
            results[role] = "PASS" if ok else "FAIL"
        if self.fail:
            failed = {role: text for role, text in self.fail.items()}
            return 1, {"result": "PARTIAL" if "PASS" in results.values() else "FAIL", "roles": {"passed": [r for r, v in results.items() if v == "PASS"], "failed": failed},
                       "records": {"pass": None, "fail": {"qualification_id": "fixture-fail"}}}
        now = datetime.now(UTC)
        record = self.world.record_for(request.endpoint_id, f"requal-{len(self.requests)}-{int(time.time() * 1000) % 100000}", observed=now - timedelta(minutes=1), expires=now + timedelta(days=30))
        stored = seams.root_controller_factory(Settings.from_root(self.world.root)).record_qualification(
            record, actor=request.actor, reason=request.reason, declared_actor=record.envelope.payload["actor"])
        return 0, {"result": "PASS", "roles": {"passed": ["implementation"], "failed": {}},
                   "records": {"pass": {"qualification_id": stored.envelope.object_id, "payload_sha256": stored.digest, "roles": ["implementation"]}, "fail": None}}


ACP_TOOL = {"adapter_id": qrun.RUNTIME_ADAPTER_ID, "version": "example-agent/1.0", "sha256": "c" * 64}   # the default transport's program (FC-48s5b)


class RequalifyWorld(QualifiedWorld):
    """An active Fleet whose one endpoint has a configured service unit.  ``old`` makes the record that is about to need renewing."""

    units = {ENDPOINT: {"unit": "model-server.service"}}

    def build_controller(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        if self.units is not None:
            body["qualification_service_units"] = self.units
        path.write_text(json.dumps(body))
        super().build_controller()

    def record_for(self, endpoint_id: str, qid: str, *, observed: datetime, expires: datetime, build: str | None = BUILD):
        """A PASS record for one endpoint of the Fleet that was activated (``self.manifest``), exactly bound to that endpoint's identity."""
        endpoint = next(item for item in self.manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id)
        body = copy.deepcopy(qualification_body(self.manifest.digest))
        payload = body["payload"]
        payload.update(qualification_id=qid, endpoint_id=endpoint_id, capability_id=endpoint["capability_id"], roles=["implementation"], kind="QUICK", result="PASS", max_output=16384,
                       provider=endpoint["provider"], model=endpoint["model"], build=endpoint["build"], resource_profile=endpoint["resource_profile"], catalog_digest=endpoint["catalog_digest"],
                       config_digest=endpoint["config_digest"], harness_digest=endpoint["harness_digest"], observed_at=iso(observed), expires_at=iso(expires), controller_build=build)
        body["object_id"] = qid
        body["payload_sha256"] = payload_sha256(payload)
        return QualificationRecord.from_object(body)

    # ---- shapes of the active Fleet
    def active_expiring_in(self, hours: float) -> Clock:
        """Activate with a record that expires ``hours`` from now and return a clock set past that expiry (the record is then EXPIRED)."""
        self.activate({"expires": self.now + timedelta(hours=hours)})
        return Clock(timedelta(hours=hours + 24))

    def active_expiring_soon(self) -> Clock:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=2), "agent_tool": ACP_TOOL})
        return Clock()

    def active_other_build(self) -> Clock:
        self.activate_as_build(OTHER_BUILD, {"expires": self.now + timedelta(days=20)})
        return Clock()

    # ---- the job under test
    def requalifier(self, run: FakeRun | None = None, clock: Clock | None = None, **options) -> fr.FleetRequalifier:
        self.run = run or FakeRun(self)
        values = dict(clock=clock or Clock(), start_thread=lambda work: work(), execute_fn=self.run, sleep=lambda _seconds: None, drain_poll=0.0,
                      maintenance_blocker=lambda _settings: None)
        values.update(options)
        return fr.FleetRequalifier(lambda: self.controller, **values)

    def require_standard_suite(self) -> None:
        def stricter(policies):
            for profile in policies["profiles"].values():
                profile["require_qualified_dispatch"] = True
                profile["min_qualification_kind"] = "STANDARD"
        policy_helpers.change_policies(self.controller.db, stricter)       # the controller's own version of the policies decides, not the file

    def assessment(self, clock: Clock | None = None) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return fr.assess(connection, Settings.from_root(self.root), now=(clock or Clock())())

    def switches(self) -> dict[str, bool]:
        return fr.read_switches(self.controller.db)

    def head_event(self) -> str:
        return self.controller.db.query("SELECT event_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")[0]["event_id"]

    def job(self, job_id: str) -> dict:
        found = fr.get_job(self.controller.db, job_id)
        assert found is not None
        return found

    def audit_types(self) -> list[str]:
        return [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'FLEET_REQUALIFY%' ORDER BY audit_id")]


class DispatchAdapterTests(RequalifyWorld):
    """FC-48s5b: the assessment judges a record's agent program by the adapter dispatch uses (the configured transport), never by the Fleet manifest's
    capability id, which need not carry an adapter prefix (this fixture's is ``capability-one``)."""

    TOOL = ACP_TOOL

    def acp_assessment(self) -> dict:
        settings = replace(Settings.from_root(self.root), omp_execution_transport="acp")
        with self.controller.db.transaction(immediate=False) as connection:
            return fr.assess(connection, settings, now=Clock()())

    def test_the_manifest_capability_names_no_adapter(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=30), "agent_tool": self.TOOL})
        self.assertNotIn(":", self.manifest.envelope.payload["endpoints"][0]["capability_id"])

    def test_a_record_naming_the_acp_program_has_nothing_to_fix(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=30), "agent_tool": self.TOOL})
        found = self.acp_assessment()
        self.assertEqual((fr.NOTHING_TO_DO, fr.NOTHING_TO_DO), (found["code"], found["endpoints"][0]["cause"]), found)

    def test_a_record_naming_no_program_is_not_valid_under_the_acp_transport(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=30)})
        found = self.acp_assessment()
        self.assertEqual(fr.AGENT_TOOL_UNRECORDED, found["endpoints"][0]["cause"], found)

    def test_a_record_naming_no_program_names_the_agent_tool_as_the_next_step(self) -> None:
        # Stack review (2026-11-11): a pane-era record is readable; the person is told the real cause and the one command that fixes it, never "could not be read".
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=30)})
        found = self.acp_assessment()
        self.assertEqual((fr.AGENT_TOOL_UNRECORDED, False), (found["code"], found["eligible"]), found)
        self.assertIn("does not record which agent tool", found["reason"])
        self.assertNotIn("could not be read", found["reason"])
        self.assertIn("`forgecommand agent-tool qualify`", found["steps"][0])


# ------------------------------------------------------------------------------------------------ eligibility
class EligibilityTests(RequalifyWorld):
    def test_an_expired_qualification_is_fixable_with_one_button(self) -> None:
        clock = self.active_expiring_in(1)
        found = self.assessment(clock)
        self.assertEqual((fr.EXPIRED, True, FLEET), (found["code"], found["eligible"], found["fleet_id"]))
        self.assertEqual([ENDPOINT], [entry["endpoint_id"] for entry in found["endpoints"]])
        self.assertIn("expired", found["reason"])
        self.assertEqual([], found["steps"])

    def test_a_qualification_about_to_expire_is_fixable(self) -> None:
        self.active_expiring_soon()
        found = self.assessment()
        self.assertEqual((fr.EXPIRING, True), (found["code"], found["eligible"]))
        self.assertIsNotNone(found["endpoints"][0]["expires_at"])

    def test_a_controller_upgrade_is_fixable(self) -> None:
        self.active_other_build()
        found = self.assessment()
        self.assertEqual((fr.BUILD_MISMATCH, True), (found["code"], found["eligible"]))
        self.assertIn("upgraded", found["reason"])

    def test_a_healthy_fleet_has_nothing_to_fix(self) -> None:
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=30), "agent_tool": ACP_TOOL})
        found = self.assessment()
        self.assertEqual((fr.NOTHING_TO_DO, False), (found["code"], found["eligible"]))

    def test_no_active_fleet_is_not_fixable_and_shows_the_guided_steps(self) -> None:
        found = self.assessment()
        self.assertEqual((fr.NO_ACTIVE_FLEET, False), (found["code"], found["eligible"]))
        self.assertIn("No Fleet is active", found["reason"])
        self.assertTrue(any("fleet draft" in step for step in found["steps"]))

    def test_a_model_that_changed_is_not_fixable_with_a_button(self) -> None:
        clock = self.active_expiring_in(1)
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["build"] = "a-different-build"
        path.write_text(json.dumps(body))
        found = self.assessment(clock)
        self.assertEqual((fr.IDENTITY_CHANGED, False), (found["code"], found["eligible"]))
        self.assertIn("no longer matches", found["reason"])
        self.assertTrue(any("model change" in step for step in found["steps"]))

    def test_a_revoked_record_is_a_retry_not_a_simple_expiry(self) -> None:
        clock = self.active_expiring_in(1)
        self.revoke()
        found = self.assessment(clock)
        self.assertEqual((fr.RETRY_REVOKED, True), (found["code"], found["eligible"]), found)
        self.assertIn("was revoked", found["reason"])

    def test_an_endpoint_without_a_known_service_unit_is_not_offered_the_button(self) -> None:
        clock = self.active_expiring_in(1)
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body.pop("qualification_service_units")
        path.write_text(json.dumps(body))
        found = self.assessment(clock)
        self.assertEqual((fr.SERVICE_UNIT_UNKNOWN, False), (found["code"], found["eligible"]))
        self.assertIn("service unit", found["reason"])
        self.assertTrue(any("run `forgecommand setup wizard` and choose the qualification step" in step for step in found["steps"]))

    def test_a_policy_that_wants_more_than_the_quick_suite_is_not_fixable(self) -> None:
        clock = self.active_expiring_in(1)
        self.require_standard_suite()
        found = self.assessment(clock)
        self.assertEqual((fr.POLICY_MINIMUM, False), (found["code"], found["eligible"]))
        text = " ".join(found["steps"])
        self.assertIn("QUICK only", found["reason"])
        self.assertIn("policy set profile-option PROFILE --min-qualification-kind QUICK", text)
        self.assertNotIn("qualification record", text)

    def test_unreadable_policy_fails_closed(self) -> None:
        clock = self.active_expiring_in(1)
        with patch("forgecommand.fleet_requalify.live_policies_body", side_effect=ConfigurationError("the stored policies cannot be trusted")):
            found = self.assessment(clock)
        self.assertEqual((fr.UNREADABLE, False), (found["code"], found["eligible"]))

    def test_the_digest_changes_when_the_facts_a_person_decided_on_change(self) -> None:
        clock = self.active_expiring_in(1)
        first = self.assessment(clock)
        self.assertEqual(first["digest"], self.assessment(clock)["digest"])
        self.revoke()
        self.assertNotEqual(first["digest"], self.assessment(clock)["digest"])

    def test_the_attention_item_offers_the_button_only_on_the_dashboard(self) -> None:
        clock = self.active_expiring_in(1)
        service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=clock, transport_provider=lambda: "acp")
        dashboard = attention.list_items(self.controller, service=service, now=clock(), dashboard=True)
        cli_view = attention.list_items(self.controller, service=service, now=clock(), dashboard=False)
        qualification = next(item for item in dashboard if item.kind == attention.QUALIFICATION)
        self.assertEqual(["requalify"], [choice.key for choice in qualification.choices])
        choice = qualification.choices[0]
        self.assertEqual(("fleet.requalify", FLEET, True), (choice.intent, choice.target, choice.human_only))
        self.assertTrue(choice.precondition_digest)
        self.assertEqual([], [choice for item in cli_view if item.kind == attention.QUALIFICATION for choice in item.choices])  # the command line shows the command

    def test_the_attention_item_explains_why_there_is_no_button(self) -> None:
        clock = self.active_expiring_in(1)
        self.require_standard_suite()   # (FC-43d1: a revoked record is now a retry the button can run, so the no-button case is a policy asking for more than the QUICK suite)
        service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=clock, transport_provider=lambda: "acp")
        item = next(i for i in attention.list_items(self.controller, service=service, now=clock(), dashboard=True) if i.kind == attention.QUALIFICATION)
        self.assertEqual((), item.choices)
        labels = dict(item.facts)
        self.assertIn("Why there is no button", labels)
        self.assertIn("What to do", labels)


class MachineSourceLifecycleTests(RequalifyWorld):
    """FC-46e2: an endpoint whose restart telemetry comes from an enrolled machine is requalifiable, and its run request carries the machine form."""

    units = {ENDPOINT: {"machine": "example-machine", "service": "model-a"}}

    def test_a_machine_source_counts_as_known_and_the_run_request_carries_the_machine_fields(self) -> None:
        clock = self.active_expiring_in(1)
        found = self.assessment(clock)
        self.assertNotEqual(fr.SERVICE_UNIT_UNKNOWN, found["code"], found)
        requalifier = self.requalifier(clock=clock)
        with patch.object(requalifier, "_running_claims", return_value=0):
            started = requalifier.start("local:uid:1000")
        self.assertEqual("PASSED", started["endpoints"][0]["state"], started)
        request = self.run.requests[0]
        self.assertEqual(("example-machine", "model-a", None), (request.telemetry_machine, request.machine_service, request.service_unit))



# ------------------------------------------------------------------------------- permission and token grant
class PermissionTests(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.tokens = OperatorTokens(self.controller.db)
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")

    def token(self, name: str, kind: str, *scopes: str) -> tuple[str, str]:
        issued = self.tokens.issue(principal_id=name, kind=kind, scopes=list(scopes), expires_in_seconds=3600, actor="tester")
        return issued["token_id"], issued["token"]

    def cli(self, *args: str, answers: list[str] | None = None, terminal: bool = False) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        asked: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            return (answers or [""]).pop(0)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def test_the_scope_exists_and_only_the_actions_preset_carries_it(self) -> None:
        self.assertIn("fleet:requalify", SCOPES)
        self.assertIn("fleet:requalify", TOKEN_PRESETS["dashboard-actions"])
        self.assertNotIn("fleet:requalify", TOKEN_PRESETS["dashboard-read"])
        self.assertTrue({"fleet.requalify", "fleet.activate_requalified", "fleet.requalify_cancel"} <= DASHBOARD_ACTIONS)

    def test_a_new_actions_token_carries_the_scope_and_the_dashboard_may_offer_the_actions(self) -> None:
        _id, secret = self.token("phone", "human", *TOKEN_PRESETS["dashboard-actions"])
        principal = self.tokens.authenticate(f"Bearer {secret}")
        self.assertIn("fleet:requalify", principal.scopes)
        self.assertTrue({"fleet.requalify", "fleet.activate_requalified", "fleet.requalify_cancel"} <= set(self.service.session(principal)["actions"]))

    def test_a_read_only_device_never_sees_the_actions(self) -> None:
        _id, secret = self.token("reader", "human", "read")
        actions = self.service.session(self.tokens.authenticate(f"Bearer {secret}"))["actions"]
        self.assertFalse([name for name in actions if name.startswith("fleet.")])

    def test_automation_with_the_scope_is_not_offered_the_actions_and_is_refused(self) -> None:
        _id, secret = self.token("robot", "automation", "read", "fleet:requalify")
        principal = self.tokens.authenticate(f"Bearer {secret}")
        self.assertFalse([name for name in self.service.session(principal)["actions"] if name.startswith("fleet.")])
        envelope = self.service.new_envelope("fleet.requalify", FLEET, {}, precondition_digest="a" * 64)
        with self.assertRaisesRegex(IntentForbidden, "human"):
            self.service.submit(principal, envelope)

    def test_a_human_without_the_scope_is_refused(self) -> None:
        _id, secret = self.token("phone", "human", "read", "work:submit")
        principal = self.tokens.authenticate(f"Bearer {secret}")
        envelope = self.service.new_envelope("fleet.requalify", FLEET, {}, precondition_digest="a" * 64)
        with self.assertRaisesRegex(IntentForbidden, "fleet:requalify"):
            self.service.submit(principal, envelope)

    # ---- token grant
    def test_grant_shows_before_and_after_asks_and_audits(self) -> None:
        token_id, secret = self.token("phone", "human", "read", "task:cancel")
        code, out, err = self.cli("token", "grant", token_id, "--scope", "fleet:requalify", "--reason", "phone may requalify", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out[out.index("{"):])
        self.assertEqual(("GRANTED", ["read", "task:cancel"], ["fleet:requalify", "read", "task:cancel"]), (result["status"], result["scopes_before"], result["scopes_after"]))
        self.assertEqual(["Give phone the fleet:requalify scope? [y/N]"], self.asked)
        self.assertIn("Scopes now:   read, task:cancel", err)
        self.assertIn("Scopes after: fleet:requalify, read, task:cancel", err)
        self.assertIn("fleet:requalify", self.tokens.authenticate(f"Bearer {secret}").scopes)  # the same token, no re-issue
        listed = {item["token_id"]: item for item in self.tokens.list()}[token_id]
        self.assertEqual(["fleet:requalify", "read", "task:cancel"], listed["scopes"])
        self.assertEqual(["fleet:requalify"], listed["granted_scopes"])
        audit = self.controller.db.query("SELECT actor,reason,details_json FROM audit_events WHERE event_type='OPERATOR_TOKEN_SCOPE_GRANTED'")
        self.assertEqual(1, len(audit))
        self.assertEqual("phone may requalify", audit[0]["reason"])
        self.assertEqual(token_id, json.loads(audit[0]["details_json"])["token_id"])
        self.assertNotIn(secret, json.dumps([dict(row) for row in audit]))

    def test_anything_but_yes_changes_nothing(self) -> None:
        token_id, secret = self.token("phone", "human", "read")
        for answer in ("", "n", "maybe"):
            code, out, _err = self.cli("token", "grant", token_id, "--scope", "fleet:requalify", answers=[answer], terminal=True)
            self.assertEqual(0, code)
            self.assertEqual("DECLINED", json.loads(out[out.index("{"):])["status"])
        self.assertNotIn("fleet:requalify", self.tokens.authenticate(f"Bearer {secret}").scopes)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='OPERATOR_TOKEN_SCOPE_GRANTED'"))

    def test_grant_needs_a_terminal_or_yes(self) -> None:
        token_id, secret = self.token("phone", "human", "read")
        code, out, err = self.cli("token", "grant", token_id, "--scope", "fleet:requalify", terminal=False)
        self.assertEqual(1, code)
        self.assertIn("terminal", out + err)
        code, out, err = self.cli("token", "grant", token_id, "--scope", "fleet:requalify", "--yes", terminal=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("fleet:requalify", self.tokens.authenticate(f"Bearer {secret}").scopes)

    def test_grant_refuses_automation_unknown_scopes_unknown_revoked_and_expired_tokens(self) -> None:
        robot_id, _ = self.token("robot", "automation", "read")
        human_id, _ = self.token("phone", "human", "read")
        revoked_id, _ = self.token("old", "human", "read")
        self.tokens.revoke(revoked_id, actor="tester", reason="gone")
        cases = (([robot_id, "--scope", "fleet:requalify"], "automation"), ([human_id, "--scope", "nonsense"], "Unknown scope"), (["0" * 16, "--scope", "fleet:requalify"], "not known"),
                 ([revoked_id, "--scope", "fleet:requalify"], "revoked"))
        for args, needle in cases:
            with self.subTest(args=args):
                code, out, err = self.cli("token", "grant", *args, "--yes")
                self.assertEqual(1, code)
                self.assertIn(needle, out + err)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM operator_token_scope_grants"))

    def test_granting_a_held_scope_is_a_no_op(self) -> None:
        token_id, _ = self.token("phone", "human", "read", "fleet:requalify")
        code, out, _err = self.cli("token", "grant", token_id, "--scope", "fleet:requalify", "--yes")
        self.assertEqual(0, code)
        self.assertEqual("ALREADY_HELD", json.loads(out[out.index("{"):])["status"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM operator_token_scope_grants"))

    def test_token_list_shows_the_scopes(self) -> None:
        token_id, _ = self.token("phone", "human", "read")
        self.tokens.grant_scope(token_id, "fleet:requalify", actor="tester", reason="test")
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["--root", str(self.root), "token", "list"])
        listed = json.loads(out.getvalue())["tokens"][0]  # redirected output is JSON; the terminal text is checked below
        self.assertEqual((["fleet:requalify", "read"], ["fleet:requalify"]), (listed["scopes"], listed["granted_scopes"]))
        from forgecommand import render
        self.assertIn("allows fleet:requalify, read", render.render(("token", "list"), {"tokens": [listed]}))

    def test_grants_cannot_be_changed_or_removed(self) -> None:
        token_id, _ = self.token("phone", "human", "read")
        self.tokens.grant_scope(token_id, "fleet:requalify", actor="tester", reason="test")
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            for statement in ("UPDATE operator_token_scope_grants SET scope='read'", "DELETE FROM operator_token_scope_grants"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                    connection.execute(statement)


# -------------------------------------------------------------------------------------------- job lifecycle
class LifecycleTests(RequalifyWorld):
    def test_pause_drain_wait_requalify_ready_then_activate_and_restore(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        waits = iter([2, 1, 0])
        requalifier = self.requalifier(clock=clock)
        with patch.object(requalifier, "_running_claims", side_effect=lambda *_a: next(waits)) as claims:
            started = requalifier.start("local:uid:1000")
        self.assertGreaterEqual(claims.call_count, 3, "the job waited for running work, and stopped nothing")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        job_id = started["job_id"]
        # the models were requalified while new work was paused and drained
        self.assertEqual([{"paused": True, "workers_drain": True, "emergency_stop": False}], self.run.switches)
        # ready (P8-02): the previous Fleet is still active and new work runs on it while the person decides
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertIsNotNone(self.job(started["job_id"])["dispatch_restored_at"])
        self.assertIn("until you activate, it runs on the current Fleet", started["message"])
        ready = started["ready"]
        self.assertEqual((FLEET, None), (ready["fleet_id"], ready["needs_workstation"]))
        self.assertEqual([ENDPOINT], [model["endpoint_id"] for model in ready["models"]])
        self.assertEqual("QUICK", ready["models"][0]["qualification"]["kind"])
        self.assertEqual("PASSED", started["endpoints"][0]["state"])
        self.assertEqual("local-uid-1000", self.run.requests[0].actor)
        self.assertEqual(("model-server.service", False, "QUICK", False), (self.run.requests[0].service_unit, self.run.requests[0].system_service, self.run.requests[0].kind, self.run.requests[0].plan_activation))
        self.assertIs(False, self.run.requests[0].keep_passed_roles)      # QF-3: a requalify job reruns every role on purpose; it never keeps an earlier pass
        result = requalifier.activate("local:uid:1000", job_id, ready["plan_digest"])
        self.assertEqual((fr.ACTIVATED, f"activate-{job_id}"), (result["state"], result["event_id"]))
        self.assertEqual(f"activate-{job_id}", self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())  # dispatch is back as it was
        done = self.job(job_id)
        self.assertEqual((fr.ACTIVATED, True), (done["state"], done["dispatch_restored_at"] is not None))
        self.assertTrue(self.verdict().qualified)
        self.assertEqual(["FLEET_REQUALIFY_STARTED", "FLEET_REQUALIFY_READY", "FLEET_REQUALIFY_ACTIVATED"], self.audit_types())

    def test_a_person_activating_the_moment_results_are_ready_is_not_reported_as_a_failure(self) -> None:
        """The job thread's last look happens after the results are published: a person (or the command line) may already be activating them."""
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        original = requalifier._execute_job

        def then_activation_starts(controller, job_id, actor, reason):
            original(controller, job_id, actor, reason)
            with controller.db.transaction() as connection:  # the person's activation has begun but not finished
                connection.execute("UPDATE fleet_requalify_jobs SET state=? WHERE job_id=? AND state=?", (fr.ACTIVATING, job_id, fr.READY_TO_ACTIVATE))

        with patch.object(requalifier, "_execute_job", side_effect=then_activation_starts):
            started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.ACTIVATING, self.job(started["job_id"])["state"])
        self.assertNotIn("FLEET_REQUALIFY_FAILED", self.audit_types())

    def test_dispatch_that_was_already_paused_stays_paused(self) -> None:
        clock = self.active_expiring_in(1)
        self.controller.set_switch("paused", True, actor="tester", reason="test")
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(["workers_drain"], self.job(started["job_id"])["dispatch_changed"])
        requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual({"paused": True, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_p8_02_new_work_runs_on_the_current_fleet_while_results_wait_and_activate_still_works(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())   # nobody has to click for work to go on
        self.assertEqual(before, self.head_event())                                                              # ... and it goes on on the current Fleet
        self.assertNotIn("stays paused", started["message"])
        self.assertIn("runs on the current Fleet", started["message"])
        self.assertTrue(fr.view(self.job(started["job_id"]))["dispatch"]["restored"])
        clock.offset += timedelta(hours=1, minutes=30)                                     # past nothing: the 4-hour hold no longer applies to a job that holds nothing
        self.assertEqual([], requalifier.sweep())
        done = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, done["state"])
        self.assertEqual(f"activate-{started['job_id']}", self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertNotIn("stays paused", done["message"])

    def test_p8_02_a_waiting_job_past_the_hold_deadline_is_not_failed_and_expires_as_declined(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000", hold_seconds=3600.0)
        clock.offset += timedelta(hours=1, minutes=1)                                       # past the hold, before the 2-hour decision expiry
        self.assertEqual([], requalifier.sweep())
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])
        clock.offset += timedelta(hours=1)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        self.assertEqual(fr.DECLINED, self.job(started["job_id"])["state"])
        self.assertNotIn("FLEET_REQUALIFY_FAILED", self.audit_types())

    def test_p8_02_a_pause_a_person_set_during_the_checks_stays_while_results_wait(self) -> None:
        world = self

        class PausingRun(FakeRun):
            def __call__(self, request, seams):
                world.controller.set_switch("paused", True, actor="local:uid:1000", reason="hold everything")
                return super().__call__(request, seams)
        requalifier = self.requalifier(PausingRun(self), clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual({"paused": True, "workers_drain": False, "emergency_stop": False}, self.switches())   # the job's drain is back; the person's pause is theirs
        self.assertIn("New work stays paused", started["message"])
        self.assertIn("Resume", started["message"])
        self.assertNotIn("allowed again", started["message"])

    def test_p8_02_activation_refuses_when_the_fleet_moved_while_results_waited_with_work_running(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.assertFalse(self.switches()["paused"])
        with patch.object(fr, "fleet_mutation_conflict", return_value="Fleet workstation-001 was activated again while the results waited."):
            with self.assertRaises(fr.RequalifyRefused) as caught:
                requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertIn("activated again", str(caught.exception))
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertNotIn("FLEET_REQUALIFY_ACTIVATED", self.audit_types())

    def claim(self, claim_id: str, capability: str, state: str = "ACTIVE") -> None:
        with closing(sqlite3.connect(self.controller.db.path)) as connection:  # a raw connection does not enforce the foreign keys a real dispatch satisfies
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at) VALUES(?,?,?,?,1,?,'2026-10-09T00:00:00+00:00')",
                               (claim_id, capability, "t-" + claim_id, "a-" + claim_id, state))
            connection.commit()

    def test_running_work_is_counted_by_its_claims_on_the_fleets_models_only(self) -> None:
        self.activate({"expires": self.now + timedelta(hours=1)})
        requalifier = self.requalifier()
        self.claim("one", "omp-acp:" + ENDPOINT)
        self.claim("two", PANE_ADAPTER_ID + ":" +ENDPOINT)
        self.claim("released", "omp-acp:" + ENDPOINT, "RELEASED")
        self.claim("other", "omp-acp:" + ENDPOINT + "-2")
        self.claim("elsewhere", "omp-acp:somewhere-else")
        self.assertEqual(2, requalifier._running_claims(self.controller, [ENDPOINT]))

    def test_the_job_waits_for_a_real_claim_to_be_released_and_never_stops_the_work(self) -> None:
        self.activate({"expires": self.now + timedelta(hours=1)})
        self.claim("running", "omp-acp:" + ENDPOINT)
        slept: list[float] = []

        def sleep(seconds: float) -> None:  # the worker finishes while the job waits
            slept.append(seconds)
            with closing(sqlite3.connect(self.controller.db.path)) as connection:
                connection.execute("UPDATE capability_claims SET state='RELEASED',released_at='2026-10-09T01:00:00+00:00'")
                connection.commit()
        started = self.requalifier(clock=Clock(timedelta(hours=30)), sleep=sleep).start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual(1, len(slept), "the job waited exactly while the claim was active")
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM audit_events WHERE event_type IN ('CANCELED','CANCELLATION_COMPLETED','TASK_CANCELED')")[0]["c"])

    def test_work_that_never_finishes_ends_the_job_without_stopping_it(self) -> None:
        clock = self.active_expiring_in(1)
        now = [datetime.now(UTC)]

        def sleep(seconds: float) -> None:
            now[0] += timedelta(hours=1)
        moved = lambda: now[0] + timedelta(hours=30)  # noqa: E731
        requalifier = self.requalifier(clock=moved, sleep=sleep, drain_timeout=1800.0)
        with patch.object(requalifier, "_running_claims", return_value=1):
            started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("did not finish", started["message"])
        self.assertIn("Nothing was stopped", started["message"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual([], self.run.requests)

    def test_a_failed_model_fails_the_job_keeps_the_fleet_and_restores_dispatch(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(FakeRun(self, fail={"documentation": "the check did not pass"}), clock=clock)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("documentation: the check did not pass", started["message"])
        self.assertIn("Fleet was not changed", started["message"])
        self.assertEqual("FAILED", started["endpoints"][0]["state"])
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual("FAILED", self.job(started["job_id"])["state"])

    def test_a_long_reason_for_a_model_is_never_cut_inside_a_word(self) -> None:
        """The card shows a model's reason as stored: a reason of ordinary length is kept whole, and a very long one ends at a sentence and says it was shortened."""
        sentence = "Check it with `first command --all` and then run it again. "
        whole = (sentence * 14).strip()                                # longer than 600 characters
        endless = (sentence * 60).strip()                              # longer than any bound
        clock = self.active_expiring_in(1)
        for text, expected in ((whole, whole), (endless, None)):
            def refuse(request: qrun.RunRequest, seams: qrun.Seams, text: str = text) -> tuple[int, dict]:
                raise qrun.refusal("TELEMETRY_UNREADABLE", text, "Nothing was run.", "run again.")
            for run in (refuse, FakeRun(self, fail={"implementation": text})):
                started = self.requalifier(clock=clock, execute_fn=run).start("local:uid:1000") if run is refuse else self.requalifier(run, clock=clock).start("local:uid:1000")
                reason = started["endpoints"][0]["reason"]
                for shown in (reason, started["message"]):
                    self.assertEqual(0, shown.count("`") % 2, shown[-200:])
                if expected is not None:
                    self.assertIn(expected, reason)
                    self.assertIn(expected, started["message"])
                else:
                    self.assertIn("again. (The rest of this text is too long to show.)", reason)
                    self.assertIn("again. (The rest of this text is too long to show.)", started["message"])

    def test_a_refusal_from_the_run_fails_the_job_plainly(self) -> None:
        clock = self.active_expiring_in(1)

        def refuse(request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
            raise qrun.refusal("ENDPOINT_IN_USE", "Endpoint x has 1 active worker claim(s).", "It would distort the run.", "wait for the work to finish.")
        requalifier = self.requalifier(clock=clock, execute_fn=refuse)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("active worker claim", started["message"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_an_unexpected_error_still_ends_the_job_and_restores_dispatch(self) -> None:
        clock = self.active_expiring_in(1)

        def explode(request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
            raise RuntimeError("boom")
        started = self.requalifier(clock=clock, execute_fn=explode).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("unexpected problem", started["message"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_declining_the_results_changes_nothing_and_restores_dispatch(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        declined = requalifier.cancel("local:uid:1000", started["job_id"])
        self.assertEqual(fr.DECLINED, declined["state"])
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual(fr.DECLINED, self.job(started["job_id"])["state"])
        with self.assertRaisesRegex(fr.RequalifyRefused, "not waiting for a decision"):
            requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])

    def test_results_nobody_decides_on_expire_and_restore_dispatch(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock, ready_expiry=600.0)
        started = requalifier.start("local:uid:1000")
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())   # P8-02: already back while the results wait
        clock.offset += timedelta(minutes=11)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        self.assertEqual(fr.DECLINED, self.job(started["job_id"])["state"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_cancel_while_waiting_for_running_work(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock, start_thread=None, sleep=lambda _s: time.sleep(0.01))
        with patch.object(requalifier, "_running_claims", return_value=1):
            started = requalifier.start("local:uid:1000")
            deadline = time.time() + 10
            while self.job(started["job_id"])["state"] != fr.WAITING_FOR_WORK and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(fr.WAITING_FOR_WORK, self.job(started["job_id"])["state"])
            self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
            self.assertEqual("CANCELLING", requalifier.cancel("local:uid:1000", started["job_id"])["state"])
            requalifier.wait(started["job_id"])
        done = self.job(started["job_id"])
        self.assertEqual(fr.CANCELED, done["state"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual([], self.run.requests)
        self.assertEqual("NOT_RUN", done["endpoints"][0]["state"])

    def test_cancel_during_a_run_stops_the_run_and_restores_dispatch(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        running = fr.view(self.job(started["job_id"]))
        self.assertEqual((fr.REQUALIFYING, "RUNNING", "implementation"), (running["state"], running["endpoints"][0]["state"], running["endpoints"][0]["current_role"]))
        requalifier.cancel("local:uid:1000", started["job_id"])
        requalifier.wait(started["job_id"])
        done = self.job(started["job_id"])
        self.assertEqual((fr.CANCELED, True), (done["state"], self.run.canceled))
        self.assertEqual("CANCELED", done["endpoints"][0]["state"])
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_progress_reports_each_role_of_each_model(self) -> None:
        clock = self.active_expiring_in(1)
        seen: list[tuple[str, int, int, str | None]] = []
        fake = FakeRun(self)

        def watching(request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
            inner = seams.on_progress
            job_id = fr.active_job(self.controller.db)["job_id"]

            def spy(event: dict) -> None:
                inner(event)
                entry = fr.get_job(self.controller.db, job_id)["endpoints"][0]
                seen.append((entry["state"], entry["role_index"], entry["role_total"], entry["current_role"]))
            return fake(request, replace(seams, on_progress=spy))
        started = self.requalifier(fake, clock=clock, execute_fn=watching).start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertIn(("RUNNING", 1, 1, "implementation"), seen)
        self.assertEqual([("implementation", "PASS")], [(role["role"], role["result"]) for role in started["endpoints"][0]["roles"]])
        self.assertEqual("PASSED", started["endpoints"][0]["state"])

    def test_progress_lists_every_role_that_runs_side_by_side(self) -> None:      # FC-47i: current_role was only the latest started role
        clock = self.active_expiring_in(1)
        seen: list[tuple[str | None, list[str]]] = []
        fake = FakeRun(self)

        def watching(request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
            inner = seams.on_progress
            job_id = fr.active_job(self.controller.db)["job_id"]
            endpoint = request.endpoint_id

            def look() -> None:
                entry = fr.get_job(self.controller.db, job_id)["endpoints"][0]
                seen.append((entry["current_role"], list(entry["current_roles"])))
            for event in ({"event": "role_started", "role": "answer", "index": 1}, {"event": "role_started", "role": "vision", "index": 2},
                          {"event": "role_finished", "role": "vision", "index": 2, "result": "PASS"}, {"event": "role_finished", "role": "answer", "index": 1, "result": "PASS"}):
                inner({**event, "endpoint_id": endpoint, "total": 2})
                look()
            return fake(request, seams)
        self.requalifier(fake, clock=clock, execute_fn=watching).start("local:uid:1000")
        self.assertEqual([("answer", ["answer"]), ("vision", ["answer", "vision"]), ("answer", ["answer"]), (None, [])], seen)

    def test_a_service_restart_mid_job_interrupts_it_restores_dispatch_and_keeps_the_fleet(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
        dead = subprocess.Popen(["true"])
        dead.wait()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:  # the process that owned the job is gone
            connection.execute("UPDATE fleet_requalify_jobs SET owner_pid=?,owner_start_ticks=1 WHERE job_id=?", (dead.pid, started["job_id"]))
            connection.commit()
        restarted = Controller.from_root(self.root)  # the new process
        report = restarted.recover()
        self.assertEqual([started["job_id"]], report["requalify_jobs_settled"])
        done = self.job(started["job_id"])
        self.assertEqual(fr.INTERRUPTED, done["state"])
        self.assertIn("previous Fleet is still active", done["message"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual(before, self.head_event())
        self.assertIsNotNone(done["dispatch_restored_at"])
        self.run.release.set()  # the old process's thread unwinds without effect
        requalifier.wait(started["job_id"])
        self.assertEqual(fr.INTERRUPTED, self.job(started["job_id"])["state"])
        self.assertEqual(before, self.head_event())

    def test_a_live_owner_keeps_its_job_through_recovery(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        self.assertEqual([], fr.recover_jobs(self.controller))
        self.assertEqual(fr.REQUALIFYING, self.job(started["job_id"])["state"])
        requalifier.cancel("local:uid:1000", started["job_id"])
        requalifier.wait(started["job_id"])

    def test_a_restart_during_activation_is_settled_by_what_the_ledger_shows(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        dead = subprocess.Popen(["true"])
        dead.wait()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET state='ACTIVATING',owner_pid=?,owner_start_ticks=1 WHERE job_id=?", (dead.pid, started["job_id"]))
            connection.commit()
        self.assertEqual([started["job_id"]], fr.recover_jobs(self.controller))
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])  # no activation event exists: the Fleet was not changed
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_profile_change_or_any_extra_confirmation_is_sent_to_the_workstation(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(clock=clock)
        with patch.object(Controller, "fleet_required_confirmation_types", lambda self_, plan: ["FLEET_ACTIVATION", "PROFILE_CHANGE"]):
            started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertIn("PROFILE_CHANGE", started["ready"]["needs_workstation"])
        with self.assertRaisesRegex(fr.RequalifyRefused, "PROFILE_CHANGE"):
            requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(before, self.head_event())
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])
        requalifier.cancel("local:uid:1000", started["job_id"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_a_different_plan_digest_is_refused(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        with self.assertRaisesRegex(fr.RequalifyRefused, "no longer the ones waiting"):
            requalifier.activate("local:uid:1000", started["job_id"], "0" * 64)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])

    def test_a_refused_activation_fails_the_job_keeps_the_fleet_and_restores_dispatch(self) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        with patch.object(Controller, "activate_fleet", side_effect=ConfigurationError("the plan moved")):
            with self.assertRaisesRegex(fr.RequalifyRefused, "refused to activate"):
                requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_dispatch_is_never_restored_over_an_emergency_stop(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        self.controller.set_switch("emergency_stop", True, actor="tester", reason="stop")
        requalifier.cancel("local:uid:1000", started["job_id"])
        requalifier.wait(started["job_id"])
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": True}, self.switches())

    def test_nothing_secret_is_in_the_job_record_or_its_view(self) -> None:
        clock = self.active_expiring_in(1)
        started = self.requalifier(clock=clock).start("phone")
        row = dict(self.controller.db.query("SELECT * FROM fleet_requalify_jobs")[0])
        text = json.dumps(row) + json.dumps(started)
        for needle in ("fct1.", "Bearer", "token_sha256"):
            self.assertNotIn(needle, text)
        self.assertNotIn("plan", started)  # the plan body stays server-side; the view carries its digest
        self.assertEqual("phone", started["actor"])

    def test_the_job_view_names_every_state_in_words(self) -> None:
        for state in (*fr.ACTIVE_STATES, *fr.TERMINAL_STATES):
            self.assertIn(state, fr.STATE_WORDS)


# ----------------------------------------------------------------------------------------- concurrency refusals
class PersonPausesDuringJobTests(RequalifyWorld):
    """QTA-s4: the job restores only a switch it still owns; a pause a person sets while the job holds it stays on, and the message says so."""

    PAUSED_ONLY = {"paused": True, "workers_drain": False, "emergency_stop": False}
    ALL_BACK = {"paused": False, "workers_drain": False, "emergency_stop": False}

    def person_pauses(self) -> None:
        self.controller.set_switch("paused", True, actor="local:uid:1000", reason="hold everything")

    def check_says_still_paused(self, message: str) -> None:
        self.assertIn("paused", message)
        self.assertIn("someone paused it", message.lower())
        self.assertIn("Resume", message)
        self.assertNotIn("allowed again as before", message)

    def pausing_run(self, **options) -> FakeRun:
        world = self

        class PausingRun(FakeRun):
            def __call__(self, request, seams):
                world.person_pauses()
                return super().__call__(request, seams)
        return PausingRun(self, **options)

    def test_activation_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.person_pauses()
        done = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, done["state"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(done["message"])
        self.check_says_still_paused(self.job(started["job_id"])["message"])
        view = fr.view(self.job(started["job_id"]))
        self.assertEqual(["paused"], view["dispatch"]["left_on_by_someone_else"])
        self.assertEqual(["workers_drain"], view["dispatch"]["turned_on_by_this_job"])
        details = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='FLEET_REQUALIFY_ACTIVATED'")[0]["details_json"]
        self.assertEqual(["paused"], json.loads(details)["left_on"])

    def test_a_failed_model_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(self.pausing_run(fail={"documentation": "the check did not pass"}), clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])

    def test_a_refused_activation_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.person_pauses()
        with patch.object(Controller, "activate_fleet", side_effect=ConfigurationError("the plan moved")):
            with self.assertRaisesRegex(fr.RequalifyRefused, "refused to activate"):
                requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])

    def test_declining_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.person_pauses()
        requalifier.cancel("local:uid:1000", started["job_id"])
        self.assertEqual(fr.DECLINED, self.job(started["job_id"])["state"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])

    def test_cancelling_a_running_job_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=self.active_expiring_in(1), start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        self.person_pauses()
        requalifier.cancel("local:uid:1000", started["job_id"])
        requalifier.wait(started["job_id"])
        self.assertEqual(fr.CANCELED, self.job(started["job_id"])["state"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])

    def test_expiry_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock, ready_expiry=600.0)
        started = requalifier.start("local:uid:1000")
        self.person_pauses()
        clock.offset += timedelta(minutes=11)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])

    def test_restart_recovery_leaves_a_pause_a_person_set_during_the_job(self) -> None:
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=self.active_expiring_in(1), start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        self.person_pauses()
        dead = subprocess.Popen(["true"])
        dead.wait()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET owner_pid=?,owner_start_ticks=1 WHERE job_id=?", (dead.pid, started["job_id"]))
            connection.commit()
        self.assertEqual([started["job_id"]], Controller.from_root(self.root).recover()["requalify_jobs_settled"])
        self.assertEqual(fr.INTERRUPTED, self.job(started["job_id"])["state"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.check_says_still_paused(self.job(started["job_id"])["message"])
        self.run.release.set()
        requalifier.wait(started["job_id"])
        self.assertEqual(self.PAUSED_ONLY, self.switches())

    def test_a_person_who_resumed_and_a_job_that_paused_again_is_restored_as_before(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        self.person_pauses()
        self.controller.set_switch("paused", False, actor="local:uid:1000", reason="carry on")
        requalifier._pause(self.controller, self.job(started["job_id"]))        # what the job does before each endpoint
        self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
        done = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertIn("allowed again as before", done["message"])
        self.assertEqual([], fr.view(self.job(started["job_id"]))["dispatch"]["left_on_by_someone_else"])

    def test_unreadable_ownership_leaves_the_switches_on(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        with patch.object(fr, "_job_owns_switch", side_effect=sqlite3.OperationalError("disk I/O error")):
            started = requalifier.start("local:uid:1000")               # P8-02: the restore when the checks end is where ownership is read
            self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
            self.assertNotIn("allowed again", started["message"])
            self.assertIn("Resume", started["message"])
            done = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
        self.assertEqual(fr.ACTIVATED, done["state"])
        self.assertNotIn("allowed again as before", done["message"])
        self.assertIn("Resume", done["message"])

    # ---- QTA-s4b: a crash between a switch write and the job row update
    def crashed_pause(self, *, crash_on: int, before: dict[str, bool] | None = None) -> str:
        """Run a job to its held run, put the switches back as they were, then pause again and 'crash' on the ``crash_on``-th job row update; return the job id."""
        for key, value in (before or {}).items():
            self.controller.set_switch(key, value, actor="local:uid:1000", reason="already on before the job")
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=self.active_expiring_in(1), start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        job_id = started["job_id"]
        for key in fr.SWITCHES:
            self.controller.set_switch(key, bool((before or {}).get(key, False)), actor="local:uid:1000", reason="reset for the crash test")
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET dispatch_changed_json='[]' WHERE job_id=?", (job_id,))
            connection.commit()
        real, calls = requalifier._update, []

        def update(controller, jid, fields, **options):
            calls.append(fields)
            if len(calls) >= crash_on:
                raise sqlite3.OperationalError("the process died here")
            return real(controller, jid, fields, **options)
        with patch.object(requalifier, "_update", side_effect=update), self.assertRaises(sqlite3.OperationalError):
            requalifier._pause(self.controller, self.job(job_id))
        dead = subprocess.Popen(["true"])
        dead.wait()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET owner_pid=?,owner_start_ticks=1 WHERE job_id=?", (dead.pid, job_id))
            connection.commit()
        self.addCleanup(lambda: (self.run.release.set(), requalifier.wait(job_id)))
        return job_id

    def test_a_crash_after_the_first_switch_write_is_restored_from_the_owner_mark(self) -> None:
        job_id = self.crashed_pause(crash_on=1)
        self.assertEqual({"paused": True, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual([], self.job(job_id)["dispatch_changed"])  # the job row never heard about it
        self.assertEqual([job_id], fr.recover_jobs(self.controller))
        self.assertEqual(self.ALL_BACK, self.switches())
        done = self.job(job_id)
        self.assertEqual(["paused"], done["dispatch_changed"])
        self.assertEqual(["paused"], fr.view(done)["dispatch"]["turned_on_by_this_job"])
        newest = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='KILL_SWITCH_CHANGED' ORDER BY audit_id DESC LIMIT 1")[0]["details_json"]
        details = json.loads(newest)
        self.assertEqual((job_id, "paused"), (details["requalify_job_id"], details["switch"]))

    def test_a_crash_with_a_person_switch_afterwards_leaves_it_on(self) -> None:
        job_id = self.crashed_pause(crash_on=1)
        self.person_pauses_again()
        self.assertEqual([job_id], fr.recover_jobs(self.controller))
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        self.assertNotIn("allowed again as before", self.job(job_id)["message"])

    def person_pauses_again(self) -> None:
        self.controller.set_switch("paused", False, actor="local:uid:1000", reason="carry on")
        self.controller.set_switch("paused", True, actor="local:uid:1000", reason="hold everything")

    def test_a_switch_already_on_before_the_job_is_untouched_by_recovery(self) -> None:
        job_id = self.crashed_pause(crash_on=1, before={"workers_drain": True})
        self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
        self.assertEqual([job_id], fr.recover_jobs(self.controller))
        self.assertEqual({"paused": False, "workers_drain": True, "emergency_stop": False}, self.switches())

    def test_a_crash_after_the_second_switch_write_restores_both(self) -> None:
        job_id = self.crashed_pause(crash_on=2)
        self.assertEqual(["paused"], self.job(job_id)["dispatch_changed"])  # persisted right after the first write
        self.assertEqual({"paused": True, "workers_drain": True, "emergency_stop": False}, self.switches())
        self.assertEqual([job_id], fr.recover_jobs(self.controller))
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertEqual(["paused", "workers_drain"], self.job(job_id)["dispatch_changed"])

    def test_the_job_marks_its_own_switch_changes_and_the_emergency_stop_is_untouched(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        started = requalifier.start("local:uid:1000")
        rows = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='KILL_SWITCH_CHANGED' ORDER BY audit_id")
        marked = [json.loads(row["details_json"]) for row in rows]
        self.assertEqual({"paused", "workers_drain"}, {item["switch"] for item in marked if item.get("requalify_job_id") == started["job_id"]})
        requalifier.cancel("local:uid:1000", started["job_id"])
        self.assertFalse(self.switches()["emergency_stop"])


class HoldDeadlineTests(RequalifyWorld):
    """QTA-d1b: a job keeps new work paused only until its stored hold deadline (default 4 hours, at most 24); past it an active job fails and dispatch is restored the way every other end restores it."""

    ALL_BACK = {"paused": False, "workers_drain": False, "emergency_stop": False}
    BOTH_ON = {"paused": True, "workers_drain": True, "emergency_stop": False}
    PAUSED_ONLY = {"paused": True, "workers_drain": False, "emergency_stop": False}
    LONG_READY = 30 * 86_400.0       # so the older expiry of a passed result is not what ends the job

    def started(self, hours: float = 1, *, restore_fails: bool = False, **options) -> tuple[fr.FleetRequalifier, Clock, dict]:
        """``restore_fails``: dispatch could not be put back when the checks ended (P8-02), so the waiting job still holds new work and its hold deadline applies."""
        clock = self.active_expiring_in(hours)
        requalifier = self.requalifier(clock=clock, ready_expiry=self.LONG_READY)
        with patch.object(fr, "restore_dispatch_report", side_effect=OSError("disk")) if restore_fails else contextlib.nullcontext():
            return requalifier, clock, requalifier.start("local:uid:1000", **options)

    def job_rows(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) AS n FROM fleet_requalify_jobs")[0]["n"]

    def test_the_default_hold_is_four_hours_and_is_stored_as_an_absolute_time(self) -> None:
        _requalifier, _clock, started = self.started()
        job = self.job(started["job_id"])
        span = _time(job["hold_deadline_at"], "hold_deadline_at") - _time(job["created_at"], "created_at")
        self.assertLessEqual(abs(span - timedelta(hours=4)), timedelta(seconds=5))
        self.assertTrue(job["hold_deadline_at"].endswith("+00:00"))
        self.assertEqual(job["hold_deadline_at"], started["hold_deadline_at"])
        self.assertEqual(fr.HOLD_DEFAULT_SECONDS, 4 * 3600.0)

    def test_a_longer_hold_up_to_the_cap_is_kept_and_nothing_extends_it(self) -> None:
        requalifier, clock, started = self.started(hold_seconds=24 * 3600.0)
        job = self.job(started["job_id"])
        self.assertLessEqual(abs(_time(job["hold_deadline_at"], "x") - _time(job["created_at"], "x") - timedelta(hours=24)), timedelta(seconds=5))
        clock.offset += timedelta(hours=10)
        self.assertEqual([], requalifier.sweep())                                   # still held
        self.assertEqual(job["hold_deadline_at"], self.job(started["job_id"])["hold_deadline_at"])
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            current = job["hold_deadline_at"]
            for value in ("2000-01-01T00:00:00+00:00", None):                            # lowering or clearing is refused
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute("UPDATE fleet_requalify_jobs SET hold_deadline_at=?", (value,))
            self.assertEqual(current, self.job(started["job_id"])["hold_deadline_at"])
            connection.execute("UPDATE fleet_requalify_jobs SET hold_deadline_at='2099-01-01T00:00:00+00:00'")   # raising is allowed
            connection.commit()
        self.assertEqual("2099-01-01T00:00:00+00:00", self.job(started["job_id"])["hold_deadline_at"])

    def test_a_hold_over_the_cap_is_refused_in_plain_words_and_nothing_is_written(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        audits = len(self.audit_types())
        for hold in (24 * 3600.0 + 1, 30 * 3600.0, 10 ** 9):
            with self.subTest(hold=hold), self.assertRaises(fr.RequalifyRefused) as caught:
                requalifier.start("local:uid:1000", hold_seconds=hold)
            self.assertEqual("REQUALIFY_HOLD_TOO_LONG", caught.exception.code)
            self.assertIn("24 hours", str(caught.exception))
            self.assertIn("Nothing was paused or changed", str(caught.exception))
        for hold in (0, -5, True, float("nan"), float("inf"), "4"):
            with self.subTest(hold=hold), self.assertRaises(fr.RequalifyRefused) as caught:
                requalifier.start("local:uid:1000", hold_seconds=hold)
            self.assertEqual("REQUALIFY_HOLD_INVALID", caught.exception.code)
        self.assertEqual(0, self.job_rows())
        self.assertEqual(audits, len(self.audit_types()))
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertEqual([], self.run.requests)

    def test_p8_02_a_ready_job_with_dispatch_back_is_not_ended_by_the_hold_deadline(self) -> None:
        requalifier, clock, started = self.started()
        self.assertEqual(self.ALL_BACK, self.switches())
        clock.offset += timedelta(hours=5)
        self.assertEqual([], requalifier.sweep())                                   # it holds nothing, so only the decision expiry ends it
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])

    def test_an_idle_ready_job_past_its_deadline_fails_and_restores_dispatch(self) -> None:
        requalifier, clock, started = self.started(restore_fails=True)
        self.assertEqual(self.BOTH_ON, self.switches())
        self.assertIn("could not be allowed again automatically", started["message"])
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])
        clock.offset += timedelta(hours=3, minutes=50)
        self.assertEqual([], requalifier.sweep())                                   # not yet
        self.assertEqual(self.BOTH_ON, self.switches())
        clock.offset += timedelta(minutes=20)
        self.assertEqual([started["job_id"]], requalifier.sweep())                  # the periodic tick calls exactly this; no page or command is involved
        done = self.job(started["job_id"])
        self.assertEqual(fr.FAILED, done["state"])
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertIsNotNone(done["dispatch_restored_at"])
        for words in ("4 hours", "kept as evidence", "allowed again", "previous Fleet is still active"):
            self.assertIn(words, done["message"])
        self.assertEqual([], requalifier.sweep())                                   # settled once
        self.assertEqual(1, self.audit_types().count("FLEET_REQUALIFY_FAILED"))
        self.assertEqual(fr.FAILED, fr.view(done)["state"])
        self.assertEqual(done["hold_deadline_at"], fr.view(done)["hold_deadline_at"])

    def test_the_deadline_is_judged_before_the_older_expiry_only_when_it_comes_first(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock, ready_expiry=600.0)
        started = requalifier.start("local:uid:1000", hold_seconds=3 * 3600.0)
        clock.offset += timedelta(minutes=11)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        self.assertEqual(fr.DECLINED, self.job(started["job_id"])["state"])        # the result expiry came first, as before

    def test_a_running_job_past_its_deadline_fails_and_its_runner_cannot_pause_again(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000", hold_seconds=3600.0)
        self.assertTrue(self.run.started.wait(10))
        self.assertEqual(fr.REQUALIFYING, self.job(started["job_id"])["state"])
        self.assertEqual(self.BOTH_ON, self.switches())
        clock.offset += timedelta(hours=2)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        done = self.job(started["job_id"])
        self.assertEqual((fr.FAILED, "INTERRUPTED"), (done["state"], done["endpoints"][0]["state"]))
        self.assertEqual(self.ALL_BACK, self.switches())
        controller = self.controller
        stale = dict(done, state=fr.REQUALIFYING, finished_at=None)               # what the runner still holds in memory
        with self.assertRaises(qrun.RunCanceled):                                  # it may not pause new work again ...
            requalifier._pause(controller, stale)
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertFalse(requalifier._update(controller, started["job_id"], {"message": "late"}))   # ... nor write to the finished job
        requalifier._set_endpoints(controller, started["job_id"], done["endpoints"], "late", fr.REQUALIFYING)
        self.run.release.set()
        requalifier.wait(started["job_id"])                                        # the run stops itself: its cancel check sees the job has ended
        self.assertTrue(self.run.canceled)
        after = self.job(started["job_id"])
        self.assertEqual((fr.FAILED, done["message"], done["updated_at"]), (after["state"], after["message"], after["updated_at"]))
        self.assertEqual(self.ALL_BACK, self.switches())
        self.assertEqual(1, [t for t in self.audit_types() if t != "FLEET_REQUALIFY_STARTED"].count("FLEET_REQUALIFY_FAILED"))
        self.assertEqual([], [t for t in self.audit_types() if t in ("FLEET_REQUALIFY_CANCELED", "FLEET_REQUALIFY_INTERRUPTED")])

    def test_a_pause_that_lands_just_as_the_job_ends_is_put_back(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000", hold_seconds=3600.0)
        self.assertTrue(self.run.started.wait(10))
        job = dict(self.job(started["job_id"]))
        self.controller.set_switch("paused", False, actor="local:uid:1000", reason="resume")
        self.controller.set_switch("workers_drain", False, actor="local:uid:1000", reason="resume")
        clock.offset += timedelta(hours=2)
        requalifier.sweep()
        self.run.release.set()
        requalifier.wait(started["job_id"])
        with patch.object(requalifier, "_check_cancel"):                           # the check passed, then the job ended before the write
            with self.assertRaises(qrun.RunCanceled):
                requalifier._pause(self.controller, job)
        self.assertEqual(self.ALL_BACK, self.switches())

    def test_restart_recovery_ends_a_job_past_its_deadline_even_with_a_live_owner(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = requalifier.start("local:uid:1000", hold_seconds=3600.0)
        self.assertTrue(self.run.started.wait(10))
        self.assertEqual([], fr.recover_jobs(self.controller, clock=clock))          # a live owner inside its hold keeps the job
        later = Clock(clock.offset + timedelta(hours=2))
        self.assertEqual([started["job_id"]], fr.recover_jobs(self.controller, clock=later))
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertEqual(self.ALL_BACK, self.switches())
        self.run.release.set()
        requalifier.wait(started["job_id"])

    def test_the_controller_recover_at_startup_settles_a_ready_job_past_its_deadline(self) -> None:
        requalifier = self.requalifier(clock=self.active_expiring_soon(), ready_expiry=self.LONG_READY)
        with patch.object(fr, "restore_dispatch_report", side_effect=OSError("disk")):   # dispatch not back when the checks ended (P8-02), so the hold still applies
            started = requalifier.start("local:uid:1000", hold_seconds=1.0)
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])
        time.sleep(2.2)
        self.assertEqual([started["job_id"]], Controller.from_root(self.root).recover()["requalify_jobs_settled"])
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertEqual(self.ALL_BACK, self.switches())

    def test_a_pause_a_person_set_during_the_job_is_kept(self) -> None:
        requalifier, clock, started = self.started(restore_fails=True)
        self.controller.set_switch("paused", True, actor="local:uid:1000", reason="hold everything")
        clock.offset += timedelta(hours=5)
        self.assertEqual([started["job_id"]], requalifier.sweep())
        self.assertEqual(self.PAUSED_ONLY, self.switches())
        message = self.job(started["job_id"])["message"]
        self.assertIn("someone paused it", message.lower())
        self.assertIn("Resume", message)
        self.assertNotIn("allowed again as before", message)

    def test_a_job_that_is_activating_or_finished_or_has_no_deadline_is_left_alone(self) -> None:
        now = datetime(2026, 1, 1, tzinfo=UTC)
        past = "2025-12-31T00:00:00+00:00"
        for state, deadline, passed in ((fr.REQUALIFYING, past, True), (fr.WAITING_FOR_WORK, past, True), (fr.READY_TO_ACTIVATE, past, True), (fr.PREPARING, past, True),
                                        (fr.ACTIVATING, past, False), (fr.ACTIVATED, past, False), (fr.FAILED, past, False), (fr.REQUALIFYING, None, False),
                                        (fr.REQUALIFYING, "2026-01-01T00:00:01+00:00", False), (fr.REQUALIFYING, "not a time", True)):
            with self.subTest(state=state, deadline=deadline):
                self.assertEqual(passed, fr.hold_deadline_passed({"state": state, "hold_deadline_at": deadline}, now))

    def test_the_tick_and_startup_already_call_the_enforcing_paths(self) -> None:
        root = Path(fr.__file__).parent
        self.assertIn("intents.requalifier.sweep()", (root / "service.py").read_text(encoding="utf-8"))
        self.assertIn("fleet_requalify.recover_jobs(self", (root / "lifecycle_ops.py").read_text(encoding="utf-8"))


class RefusalTests(RequalifyWorld):
    def test_a_second_job_is_refused_while_one_is_active(self) -> None:
        clock = self.active_expiring_in(1)
        first = self.requalifier(FakeRun(self, hold=True), clock=clock, start_thread=None)
        started = first.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        second = self.requalifier(clock=clock)
        with self.assertRaisesRegex(fr.RequalifyRefused, "already in progress") as caught:
            second.start("local:uid:1000")
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) c FROM fleet_requalify_jobs")[0]["c"])
        first.cancel("local:uid:1000", started["job_id"])
        first.wait(started["job_id"])

    def test_a_unit_that_only_starts_a_container_client_is_refused_before_anything_is_paused_or_run(self) -> None:       # 11m2c1
        clock = self.active_expiring_in(1)
        seen: list[tuple[str, bool]] = []

        def unit_state(unit: str, system: bool) -> dict:
            seen.append((unit, system))
            return {"ActiveState": "active", "NRestarts": 0, "MainPID": 1, "ContainerClient": True}
        readers = replace(qrun.Seams().readers, unit_state=unit_state)
        requalifier = self.requalifier(clock=clock, seams_provider=lambda: qrun.Seams(readers=readers))
        before = self.switches()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            requalifier.start("local:uid:1000")
        self.assertEqual("CONTAINER_NOT_NAMED", caught.exception.code)
        self.assertIn(f"forgecommand setup endpoint telemetry {ENDPOINT} --local", str(caught.exception))
        self.assertIn("Nothing was paused", str(caught.exception))
        self.assertEqual([("model-server.service", False)], seen[:1])
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM fleet_requalify_jobs")[0]["c"])
        self.assertEqual(before, self.switches())
        self.assertEqual([], self.run.requests)

    def test_the_database_itself_allows_only_one_active_job(self) -> None:
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")  # READY counts as active
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            columns = [row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")]
            row = list(connection.execute("SELECT * FROM fleet_requalify_jobs WHERE job_id=?", (started["job_id"],)).fetchone())
            row[columns.index("job_id")] = "rj-" + "0" * 16
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"INSERT INTO fleet_requalify_jobs({','.join(columns)}) VALUES({','.join('?' for _ in columns)})", row)

    def test_a_command_line_run_holding_an_endpoint_refuses_the_job(self) -> None:
        clock = self.active_expiring_in(1)
        settings = Settings.from_root(self.root)
        held, release = threading.Event(), threading.Event()

        def hold() -> None:
            with qrun.endpoint_run_lock(settings, ENDPOINT):
                held.set()
                release.wait(20)
        thread = threading.Thread(target=hold, daemon=True)
        thread.start()
        self.assertTrue(held.wait(10))
        try:
            with self.assertRaisesRegex(qrun.QualificationRefusal, "already active"):
                self.requalifier(clock=clock).start("local:uid:1000")
        finally:
            release.set()
            thread.join(10)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_an_upgrade_or_restore_running_refuses_the_job(self) -> None:
        clock = self.active_expiring_in(1)
        state_dir = Path(self.controller.settings.database).parent
        self.assertIsNone(fr._maintenance_blocker(Settings.from_root(self.root)))
        with acquire_controller_lock(state_dir, purpose="upgrade"):
            self.assertIn("upgrade", fr._maintenance_blocker(Settings.from_root(self.root)) or "")
            requalifier = fr.FleetRequalifier(lambda: self.controller, clock=clock, execute_fn=FakeRun(self), start_thread=lambda work: work())
            with self.assertRaisesRegex(fr.RequalifyRefused, "upgrade is running") as caught:
                requalifier.start("local:uid:1000")
            self.assertEqual("REQUALIFY_MAINTENANCE_RUNNING", caught.exception.code)
        with acquire_controller_lock(state_dir, purpose="serve"):  # the running service itself holding the lock is normal
            self.assertIsNone(fr._maintenance_blocker(Settings.from_root(self.root)))
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_an_emergency_stop_refuses_the_job(self) -> None:
        clock = self.active_expiring_in(1)
        self.controller.set_switch("emergency_stop", True, actor="tester", reason="stop")
        with self.assertRaisesRegex(fr.RequalifyRefused, "emergency stop is on"):
            self.requalifier(clock=clock).start("local:uid:1000")

    def test_an_ineligible_fleet_is_refused_with_the_reason_and_the_steps_and_nothing_is_paused(self) -> None:
        clock = self.active_expiring_in(1)
        self.require_standard_suite()   # (FC-43d1: a revoked record is now a retry the button can run, so the no-button case is a policy asking for more than the QUICK suite)
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier(clock=clock).start("local:uid:1000")
        self.assertEqual("REQUALIFY_NOT_AVAILABLE", caught.exception.code)
        self.assertIn("Next:", str(caught.exception))
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))

    def test_a_job_for_another_fleet_is_refused(self) -> None:
        clock = self.active_expiring_in(1)
        with self.assertRaisesRegex(fr.RequalifyRefused, "no longer the active Fleet"):
            self.requalifier(clock=clock).start("local:uid:1000", fleet_id="some-other-fleet")


# ------------------------------------------------------------------------------------- intents and preconditions
class IntentTests(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.clock = Clock()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: "acp")
        self.local = local_principal(Path(self.controller.settings.database).parent)

    def use(self, clock: Clock, run: FakeRun | None = None, **options) -> fr.FleetRequalifier:
        self.clock.offset = clock.offset
        requalifier = self.requalifier(run, clock=self.clock, **options)
        self.service._requalifier_cache = requalifier
        return requalifier

    def bound(self, intent: str, target: str, params: dict | None = None, digest: str | None = None) -> dict:
        return self.service.new_envelope(intent, target, params or {}, precondition_digest=digest or self.service.precondition_digest(intent, target, params or {}))

    def test_the_whole_flow_through_the_intents(self) -> None:
        self.use(self.active_expiring_in(1))
        before = self.head_event()
        started = self.service.submit(self.local, self.bound("fleet.requalify", FLEET))
        self.assertEqual("SUCCEEDED", started["outcome"], started)
        job_id = started["result"]["job_id"]
        self.assertEqual(fr.READY_TO_ACTIVATE, started["result"]["state"])
        plan_digest = started["result"]["ready"]["plan_digest"]
        activated = self.service.submit(self.local, self.bound("fleet.activate_requalified", job_id, {"plan_digest": plan_digest}))
        self.assertEqual(("SUCCEEDED", fr.ACTIVATED), (activated["outcome"], activated["result"]["state"]), activated)
        self.assertNotEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_cancel_through_the_intent_declines_the_results(self) -> None:
        self.use(self.active_expiring_in(1))
        job_id = self.service.submit(self.local, self.bound("fleet.requalify", FLEET))["result"]["job_id"]
        declined = self.service.submit(self.local, self.bound("fleet.requalify_cancel", job_id))
        self.assertEqual(("SUCCEEDED", fr.DECLINED), (declined["outcome"], declined["result"]["state"]))

    def test_a_stale_requalify_precondition_is_a_412_and_nothing_starts(self) -> None:
        self.use(self.active_expiring_in(1))
        digest = self.service.precondition_digest("fleet.requalify", FLEET)
        self.revoke()  # what the person was shown has changed
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound("fleet.requalify", FLEET, digest=digest))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_a_stale_activation_precondition_is_a_412_and_nothing_is_activated(self) -> None:
        requalifier = self.use(self.active_expiring_in(1))
        before = self.head_event()
        started = self.service.submit(self.local, self.bound("fleet.requalify", FLEET))["result"]
        stale = self.service.precondition_digest("fleet.activate_requalified", started["job_id"])
        requalifier.cancel("local:uid:1000", started["job_id"])  # the job moved on while the person was looking
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound("fleet.activate_requalified", started["job_id"], {"plan_digest": started["ready"]["plan_digest"]}, digest=stale))
        self.assertEqual(before, self.head_event())

    def test_a_precondition_is_required_and_the_target_is_checked(self) -> None:
        self.use(self.active_expiring_in(1))
        with self.assertRaisesRegex(Exception, "precondition_digest"):
            self.service.submit(self.local, self.service.new_envelope("fleet.requalify", FLEET))
        for intent, target in (("fleet.requalify", "BAD ID"), ("fleet.activate_requalified", "not-a-job"), ("fleet.requalify_cancel", "rj-xyz")):
            with self.subTest(intent), self.assertRaises(Exception):
                self.service.submit(self.local, self.service.new_envelope(intent, target, {"plan_digest": "a" * 64} if "activate" in intent else {}, precondition_digest="a" * 64))
        with self.assertRaisesRegex(Exception, "plan_digest"):
            self.service.submit(self.local, self.service.new_envelope("fleet.activate_requalified", "rj-" + "a" * 16, {"plan_digest": "short"}, precondition_digest="a" * 64))

    def test_a_refusal_comes_back_as_a_failed_outcome_with_the_plain_message(self) -> None:
        self.use(self.active_expiring_in(1), maintenance_blocker=lambda _s: "An upgrade is running on this controller right now.")
        outcome = self.service.submit(self.local, self.bound("fleet.requalify", FLEET))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("An upgrade is running", outcome["error"]["message"])
        self.assertIn("Next:", outcome["error"]["message"])

    def test_the_intent_ledger_and_audit_record_who_acted(self) -> None:
        self.use(self.active_expiring_in(1))
        started = self.service.submit(self.local, self.bound("fleet.requalify", FLEET))
        rows = self.controller.db.query("SELECT actor,event_type FROM audit_events WHERE event_type='FLEET_REQUALIFY_STARTED'")
        self.assertEqual([self.local.principal_id], [row["actor"] for row in rows])
        self.assertEqual("SUCCEEDED", started["outcome"])


# ------------------------------------------------------------------------------------------ a Fleet of two models
SECOND = "local-small"


class TwoModelWorld(RequalifyWorld):
    """The same world with a second model server in the Fleet (identity as written in the shipped configuration)."""

    units = {ENDPOINT: {"unit": "model-server.service"}, SECOND: {"unit": "second-server.service", "system": True}}

    def build_controller(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == SECOND:
                endpoint["model_identity"] = endpoint["provider"] + "/" + endpoint["served_model_id"]
        path.write_text(json.dumps(body))
        super().build_controller()

    def fleet_payload(self) -> dict:
        fleet = super().fleet_payload()
        second = copy.deepcopy(fleet["payload"]["endpoints"][0])
        second.update(endpoint_id=SECOND, capability_id="capability-two", url="http://127.0.0.1:8002", provider="example-provider", model="example-small", build="example-small",
                      catalog_digest="d" * 64, config_digest="e" * 64, harness_digest="f" * 64, resource_profile="local-gpu")
        fleet["payload"]["endpoints"].append(second)
        suites = fleet["payload"]["activation_policy"]["required_suites"]
        suites.append({**suites[0], "capability_id": "capability-two"})
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        return fleet

    def activate_both(self, hours: float) -> Clock:
        ledger, life = self.controller.contract_ledger, self.controller.fleet_lifecycle
        self.manifest = ledger.append_fleet(FleetManifest.from_object(self.fleet_payload()), actor="operator-one", reason="fixture")
        for number, endpoint in enumerate(self.manifest.envelope.payload["endpoints"], start=1):
            ledger.append_qualification(self.record_for(endpoint["endpoint_id"], f"qualification-{number}", observed=self.now - timedelta(hours=1), expires=self.now + timedelta(hours=hours)),
                                        actor="operator-one", reason="fixture")
        plan = life.plan_activation(fleet_id=FLEET, confirmation_ids=["confirm-both"])
        life.record_confirmation(confirmation_id="confirm-both", confirmation_type="FLEET_ACTIVATION", fleet_id=FLEET, plan_digest=plan["plan_digest"],
                                 deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=hashlib.sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                 expires_at=iso(self.now + timedelta(days=1)), actor="operator-one", reason="confirm")
        life.activate(event_id="activation-both", plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="activate")
        return Clock(timedelta(hours=hours + 24))

    def qualified(self, endpoint_id: str, capability: str) -> bool:
        from forgecommand.build_identity import controller_build
        from forgecommand.qualification_gate import qualified_capability
        with self.controller.db.transaction(immediate=False) as connection:
            return qualified_capability(connection, Settings.from_root(self.root), endpoint_id=endpoint_id, capability_id=capability, role="implementation", now=datetime.now(UTC),
                                        controller_build=controller_build()).qualified

    def test_both_models_are_requalified_one_at_a_time_and_activated_together(self) -> None:
        clock = self.activate_both(1)
        found = self.assessment(clock)
        self.assertEqual((fr.EXPIRED, True, [ENDPOINT, SECOND]), (found["code"], found["eligible"], [entry["endpoint_id"] for entry in found["endpoints"]]))
        requalifier = self.requalifier(clock=clock)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual([ENDPOINT, SECOND], [request.endpoint_id for request in self.run.requests])  # one at a time, in a fixed order
        self.assertEqual([("model-server.service", False), ("second-server.service", True)], [(request.service_unit, request.system_service) for request in self.run.requests])
        self.assertEqual(["PASSED", "PASSED"], [entry["state"] for entry in started["endpoints"]])
        self.assertEqual([ENDPOINT, SECOND], [model["endpoint_id"] for model in started["ready"]["models"]])
        requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])  # one activation for the whole Fleet
        self.assertEqual(f"activate-{started['job_id']}", self.head_event())
        self.assertEqual(2, self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events WHERE event_type='ACTIVATED'")[0]["c"])
        self.assertTrue(self.qualified(ENDPOINT, PANE_ADAPTER_ID + ":" +ENDPOINT))
        self.assertTrue(self.qualified(SECOND, PANE_ADAPTER_ID + ":" +SECOND))
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_if_the_second_model_fails_the_first_result_is_not_activated(self) -> None:
        clock = self.activate_both(1)
        before = self.head_event()
        failing = FakeRun(self)
        original = failing.__call__

        def second_fails(request: qrun.RunRequest, seams: qrun.Seams) -> tuple[int, dict]:
            failing.fail = {"implementation": "wrong answer"} if request.endpoint_id == SECOND else None
            return original(request, seams)
        started = self.requalifier(failing, clock=clock, execute_fn=second_fails).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertEqual(["PASSED", "FAILED"], [entry["state"] for entry in started["endpoints"]])
        self.assertIn(SECOND, started["message"])
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_a_missing_unit_for_any_model_makes_the_whole_button_unavailable(self) -> None:
        clock = self.activate_both(1)
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["qualification_service_units"] = {ENDPOINT: {"unit": "model-server.service"}}
        path.write_text(json.dumps(body))
        found = self.assessment(clock)
        self.assertEqual((fr.SERVICE_UNIT_UNKNOWN, False), (found["code"], found["eligible"]))
        self.assertIn(SECOND, found["reason"])

    def test_one_changed_model_is_enough_to_withhold_the_button(self) -> None:
        clock = self.activate_both(1)
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == SECOND:
                endpoint["build"] = "another-build"
        path.write_text(json.dumps(body))
        found = self.assessment(clock)
        self.assertEqual((fr.IDENTITY_CHANGED, False), (found["code"], found["eligible"]))
        self.assertIn(SECOND, found["reason"])


# ---------------------------------------------------------------------------------------------- the CLI parity
class CliTests(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()
        self.active_other_build()  # eligible at the real time: the controller was upgraded since the record was made

    def run_cli(self, answers: list[str], *, terminal: bool = True, fake: FakeRun | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        self.run = fake or FakeRun(self)
        asked: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            return answers.pop(0) if answers else ""
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), patch.object(qrun, "execute", self.run), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), patch("time.sleep", lambda _seconds: None), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "--json", "qualification", "requalify-fleet", "--actor", "me", "--reason", "renew"])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def test_it_needs_a_terminal_before_anything_is_paused_or_run(self) -> None:
        code, out, err = self.run_cli([], terminal=False)
        self.assertEqual(1, code)
        self.assertIn("interactive terminal", out + err)
        self.assertEqual([], self.run.requests)
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_yes_activates_the_fleet_and_restores_dispatch(self) -> None:
        before = self.head_event()
        code, out, err = self.run_cli(["y"])
        self.assertEqual(0, code, out + err)
        result = json.loads(out[out.index("{"):])
        self.assertEqual(fr.ACTIVATED, result["job"]["state"])
        self.assertEqual("ACTIVATED", result["activation"]["status"])
        self.assertEqual([f"Activate Fleet {FLEET} now? [y/N]"], self.asked)
        self.assertNotEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertEqual("local-uid-" + str(__import__("os").geteuid()), self.run.requests[0].actor)

    def test_anything_else_declines(self) -> None:
        before = self.head_event()
        code, out, err = self.run_cli([""])
        self.assertEqual(0, code, out + err)
        result = json.loads(out[out.index("{"):])
        self.assertEqual((fr.DECLINED, "DECLINED"), (result["job"]["state"], result["activation"]["status"]))
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_a_failed_model_exits_with_a_refusal_and_keeps_the_fleet(self) -> None:
        before = self.head_event()
        code, out, err = self.run_cli([], fake=FakeRun(self, fail={"implementation": "wrong answer"}))
        self.assertEqual(1, code, out + err)
        self.assertEqual(before, self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())


# --------------------------------------------------------------------------------------------- configuration
class ConfigurationTests(RequalifyWorld):
    def test_the_unit_map_is_read_and_validated(self) -> None:
        settings = Settings.from_root(self.root)
        self.assertEqual(("model-server.service", False), settings.service_unit(ENDPOINT))
        self.assertIsNone(settings.service_unit("nothing"))
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for bad in ({"unknown-endpoint": {"unit": "a.service"}}, {ENDPOINT: {"unit": "bad unit name"}}, {ENDPOINT: {"unit": "a.service", "extra": 1}}, {ENDPOINT: {"unit": "a.service", "system": "yes"}}, [1]):
            with self.subTest(bad=bad):
                path.write_text(json.dumps({**body, "qualification_service_units": bad}))
                with self.assertRaises(ConfigurationError):
                    Settings.from_root(self.root)
        path.write_text(json.dumps({**body, "qualification_service_units": {ENDPOINT: {"unit": "a.service", "system": True}}}))
        self.assertEqual(("a.service", True), Settings.from_root(self.root).service_unit(ENDPOINT))


# --------------------------------------------------------------------------------------------- the migration
class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_a_fresh_install_has_the_job_record_and_the_grants(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 45)
        self.assertTrue({"fleet_requalify_jobs", "operator_token_scope_grants"} <= self.tables())
        from forgecommand import database as database_module
        self.assertIn(45, database_module.MIGRATION_DIGESTS)
        self.assertIn(45, database_module.MIGRATION_STEPS)

    def test_a_schema_44_database_upgrades_keeping_every_row_and_gets_the_tables(self) -> None:
        database = Database(self.path)
        database.migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('phone','human','2026-10-01T00:00:00+00:00','tester')")
            connection.execute("INSERT INTO operator_tokens(token_id,principal_id,token_sha256,scopes_json,issued_at,expires_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                               ("0" * 16, "phone", "a" * 64, '["read"]', "2026-10-01T00:00:00+00:00", "2026-11-01T00:00:00+00:00", "tester"))
            connection.commit()
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", ("0" * 16, "ISSUED", "2026-10-01T00:00:00+00:00", "tester", "token issued"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM operator_tokens"))
            drop_schema45_objects(connection)
            connection.execute("PRAGMA user_version=44")
            connection.commit()
        self.assertFalse({"fleet_requalify_jobs", "operator_token_scope_grants"} & self.tables())
        Database(self.path).migrate()
        self.assertTrue({"fleet_requalify_jobs", "operator_token_scope_grants"} <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT * FROM operator_tokens")))
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))

    def job_row(self, state: str = "REQUALIFYING", **overrides) -> dict:
        row = {"job_id": "rj-" + "1" * 16, "state": state, "fleet_id": "fleet-one", "manifest_digest": "a" * 64, "activation_event_id": "e1", "cause": "EXPIRED", "actor": "x",
               "dispatch_before_json": "{}", "endpoints_json": "[]", "created_at": "t", "updated_at": "t"}
        if state in fr.TERMINAL_STATES:
            row["finished_at"] = "t"
        if state in ("READY_TO_ACTIVATE", "ACTIVATING", "ACTIVATED"):
            row.update(plan_json="{}", plan_digest="b" * 64)
        row.update(overrides)
        return row

    def insert(self, connection: sqlite3.Connection, row: dict) -> None:
        connection.execute(f"INSERT INTO fleet_requalify_jobs({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))

    def test_the_table_enforces_its_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.insert(connection, self.job_row())
            with self.assertRaises(sqlite3.IntegrityError):  # one active job at a time
                self.insert(connection, self.job_row(job_id="rj-" + "2" * 16))
            for bad in (self.job_row(job_id="rj-" + "3" * 16, state="BOGUS"), self.job_row(job_id="rj-" + "4" * 16, state="FAILED", finished_at=None),
                        self.job_row(job_id="rj-ZZ", state="FAILED"), self.job_row(job_id="rj-" + "5" * 16, state="READY_TO_ACTIVATE", plan_json=None, plan_digest=None)):
                with self.subTest(bad=bad["job_id"] + bad["state"]), self.assertRaises(sqlite3.IntegrityError):
                    self.insert(connection, bad)
            connection.execute("UPDATE fleet_requalify_jobs SET message='working',updated_at='t2'")  # an active job may change
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                connection.execute("UPDATE fleet_requalify_jobs SET fleet_id='another'")  # but not what it started from
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                connection.execute("DELETE FROM fleet_requalify_jobs")
            connection.execute("UPDATE fleet_requalify_jobs SET state='FAILED',finished_at='t3',message='done'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):  # a finished job is frozen
                connection.execute("UPDATE fleet_requalify_jobs SET message='changed'")
            self.insert(connection, self.job_row(job_id="rj-" + "6" * 16))  # and a new job may start once none is active

    def to_schema_86(self, connection: sqlite3.Connection) -> None:
        """Put a migrated database back to what schema 86 had: no hold-deadline column, the immutable-fields trigger without it."""
        drop_schema88_objects(connection)      # (schemas 90, 89 and 88 come off first)
        connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
        connection.execute("ALTER TABLE fleet_requalify_jobs DROP COLUMN hold_deadline_at")
        connection.execute("""CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
            WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
              OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
            BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END""")
        connection.execute("PRAGMA user_version=86")
        connection.commit()

    def test_schema_87_adds_the_hold_deadline_keeping_every_row_and_old_rows_read_null(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.to_schema_86(connection)
            self.insert(connection, self.job_row("FAILED", job_id="rj-" + "7" * 16))
            self.insert(connection, self.job_row("DECLINED", job_id="rj-" + "8" * 16))
            self.insert(connection, self.job_row("REQUALIFYING"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY job_id"))
            self.assertEqual(3, len(before))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            after = list(connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY job_id"))
            self.assertEqual([tuple(row) + (None, "attended", None, None, None) for row in before], [tuple(row) for row in after])      # every value kept, the new column NULL
            names = {row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}
            self.assertIn("hold_deadline_at", names)
            self.assertEqual({"fleet_requalify_jobs_one_active_idx", "fleet_requalify_jobs_created_idx"},
                             {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='fleet_requalify_jobs' AND sql IS NOT NULL")})
            self.assertEqual({"fleet_requalify_jobs_immutable_fields", "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete", "fleet_requalify_jobs_renewal_key_insert"},
                             {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='fleet_requalify_jobs'")})
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):  # a NULL one can not be given a deadline later
                connection.execute("UPDATE fleet_requalify_jobs SET hold_deadline_at='2099-01-01T00:00:00+00:00' WHERE state='REQUALIFYING'")
            connection.execute("UPDATE fleet_requalify_jobs SET message='working' WHERE state='REQUALIFYING'")   # the rest of an active job still changes
            with self.assertRaises(sqlite3.IntegrityError):                              # the column is bounded
                self.insert(connection, self.job_row("FAILED", job_id="rj-" + "9" * 16, hold_deadline_at="x"))
            Database._verify_requalify_renewal_key_shape(connection)
        Database(self.path).migrate()                                                    # a current database opens again unchanged

    def test_the_schema_87_verifier_notices_a_weakened_trigger_or_a_missing_column(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_requalify_renewal_key_shape(connection)
            definition = connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_requalify_jobs_immutable_fields'").fetchone()[0]
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute(definition.replace("NEW.hold_deadline_at < OLD.hold_deadline_at", "0"))
            with self.assertRaises(ConfigurationError):
                Database._verify_requalify_renewal_key_shape(connection)
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute(definition)
            Database._verify_requalify_renewal_key_shape(connection)
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute("ALTER TABLE fleet_requalify_jobs DROP COLUMN hold_deadline_at")
            with self.assertRaises(ConfigurationError):
                Database._verify_requalify_renewal_key_shape(connection)

    def test_the_verifier_notices_a_missing_or_weakened_object(self) -> None:
        Database(self.path).migrate()
        for drop in ("DROP TRIGGER fleet_requalify_jobs_immutable_finished", "DROP INDEX fleet_requalify_jobs_one_active_idx", "DROP TRIGGER operator_token_scope_grants_immutable_update"):
            with self.subTest(drop=drop):
                with closing(sqlite3.connect(self.path)) as connection:
                    definitions = connection.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name IN (?,?,?)",
                                                     ("fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_one_active_idx", "operator_token_scope_grants_immutable_update")).fetchall()
                    connection.execute(drop)
                    with self.assertRaises(ConfigurationError):
                        Database._verify_fleet_requalify_jobs_shape(connection)
                    for _kind, _name, sql in definitions:
                        with contextlib.suppress(sqlite3.OperationalError):
                            connection.execute(sql)
                    connection.commit()
                with closing(sqlite3.connect(self.path)) as connection:
                    Database._verify_fleet_requalify_jobs_shape(connection)


if __name__ == "__main__":
    unittest.main()
