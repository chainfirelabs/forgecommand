"""R22-ADD-ROLES-ADMIN: the requalify job qualifies one named, imported, never-activated Fleet version that adds roles, in full, and the Admin intents that add roles and start it.

Part one uses the real controller, ledgers and job code over a throwaway root, with the same fake qualification run the requalify tests use.  Part two drives the two Admin intents
through the intent pipeline over a real configuration and a stand-in requalifier, so no qualification runs.  No network and no live controller.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import fleet_requalify as fr
from forgecommand import setup_endpoint_add_roles as sear
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.intents import Principal
from tests import fast_fixtures
from tests import test_fleet_requalify_candidate as cand
from tests import test_setup_endpoint_add_roles as add_roles
from tests.admin_world import AdminWorld
from tests.test_fleet_requalify import FLEET, SECOND, FakeRun
from tests.test_qualified_dispatch import ENDPOINT

VERSION_ID = "fleet-one-002"
ADD_ROLES = "admin.endpoints.add_roles"
QUALIFY_VERSION = "admin.fleet.qualify_version"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class VersionWorld(cand.CandidateWorld):
    """Two qualified models in the active Fleet; the version under test gives ENDPOINT one more role (test) and nothing else."""

    def version_payload(self, *, change=None) -> dict:
        payload = copy.deepcopy(self.active_manifest.envelope.payload)
        payload["fleet_id"] = VERSION_ID
        for endpoint in payload["endpoints"]:
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["roles"] = [*endpoint["roles"], "test"]
                suites = payload["activation_policy"]["required_suites"]
                suites.append({**next(item for item in suites if item["capability_id"] == endpoint["capability_id"]), "role": "test"})
        if change is not None:
            change(payload)
        return payload

    def import_version(self, *, change=None, fleet_id: str = VERSION_ID) -> FleetManifest:
        payload = self.version_payload(change=change)
        payload["fleet_id"] = fleet_id
        body = {"schema_version": self.active_manifest.envelope.schema_version, "object_id": fleet_id, "payload": payload, "payload_sha256": payload_sha256(payload)}
        stored = self.controller.contract_ledger.append_fleet(FleetManifest.from_object(body), actor="operator-one", reason="fixture")
        self.drafted = stored.digest
        return stored

    def setUp(self) -> None:
        super().setUp()
        self.drafted: str | None = None
        patcher = patch.object(sear, "redraft_sha256", lambda _settings, _active, _fleet_id: self.drafted)     # what the configuration drafts now; set per test
        patcher.start()
        self.addCleanup(patcher.stop)

    def record_for(self, endpoint_id, qid, **kwargs):
        record = super().record_for(endpoint_id, qid, **kwargs)
        if self.target is None:
            return record
        roles = next(item["roles"] for item in self.target.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id)
        payload = {**record.envelope.payload, "roles": list(roles)}
        return QualificationRecord.from_object({"schema_version": record.envelope.schema_version, "object_id": qid, "payload": payload, "payload_sha256": payload_sha256(payload)})

    def start_version(self, fleet_id: str = VERSION_ID, **options) -> dict:
        row = self.controller.db.query("SELECT * FROM fleet_manifests WHERE fleet_id=? ORDER BY sequence_id DESC LIMIT 1", (fleet_id,))[0]
        self.target = FleetManifest.from_object({"schema_version": row["schema_version"], "object_id": row["fleet_id"], "payload": json.loads(str(row["payload_json"])),
                                                 "payload_sha256": row["payload_sha256"]})
        self.requalifier_in_use = self.requalifier(run=FakeRun(self, roles=("implementation", "test")))
        return self.requalifier_in_use.start_version(cand.PRINCIPAL, fleet_id, reason="add the test role", **options)

    def refuses_version(self, fleet_id: str, code: str, **options) -> str:
        before = self.state()
        service = self.requalifier()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            service.start_version(cand.PRINCIPAL, fleet_id, reason="add the test role", **options)
        self.assertEqual(code, caught.exception.code, str(caught.exception))
        self.assertEqual(before, self.state(), "a refusal wrote something")
        self.assertIn("Next:", str(caught.exception))
        self.assertEqual([], self.run.requests, "a model check ran")
        return str(caught.exception)


class QualifyVersionJob(VersionWorld):
    def test_every_role_of_every_server_is_qualified_and_nothing_activates_without_the_yes(self) -> None:
        stored = self.import_version()
        started = self.start_version()
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual((VERSION_ID, fr.ROLES_ADDED), (started["fleet_id"], started["cause"]))
        self.assertEqual(sorted([ENDPOINT, SECOND]), sorted(request.endpoint_id for request in self.run.requests))   # every server, not only the one with the new role
        self.assertEqual([None, None], [request.roles for request in self.run.requests])                               # every required role: nothing is carried
        self.assertEqual({VERSION_ID}, {request.fleet_id for request in self.run.requests})
        job = self.job(started["job_id"])
        self.assertEqual((stored.digest, "activation-both"), (job["manifest_digest"], job["activation_event_id"]))
        self.assertEqual(self.active_manifest.digest, self.head()["manifest_digest"])                                   # still the old Fleet
        self.assertEqual(FLEET, self.head()["fleet_id"])
        found = self.requalifier_in_use.activate(cand.PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, found["state"])
        self.assertEqual((VERSION_ID, stored.digest), (self.head()["fleet_id"], self.head()["manifest_digest"]))
        audit = self.controller.db.query("SELECT actor,reason,details_json FROM audit_events WHERE event_type='FLEET_REQUALIFY_STARTED'")[0]
        self.assertEqual((cand.PRINCIPAL, "add the test role"), (audit["actor"], audit["reason"]))
        self.assertEqual({ENDPOINT: ["test"]}, json.loads(audit["details_json"])["roles_added"])

    def test_the_version_plan_names_the_roles_and_binds_a_digest_and_a_stale_digest_is_refused(self) -> None:
        self.import_version()
        plan = self.requalifier().version_plan(VERSION_ID)
        self.assertEqual({ENDPOINT: ["test"]}, plan["roles_added"])
        self.assertEqual(sear.WHOLE_VERSION, plan["qualification"])
        self.assertRegex(plan["digest"], "^[0-9a-f]{64}$")
        self.refuses_version(VERSION_ID, "REQUALIFY_VERSION_CHANGED", plan_digest="0" * 64)

    def test_a_second_start_is_refused_while_the_first_job_is_unfinished(self) -> None:
        self.import_version()
        hold = FakeRun(self, roles=("implementation", "test"), hold=True)
        service = self.requalifier(run=hold, start_thread=lambda work: None)
        service.start_version(cand.PRINCIPAL, VERSION_ID, reason="first")
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start_version(cand.PRINCIPAL, VERSION_ID, reason="second")
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)
        with self.assertRaises(fr.RequalifyRefused) as again:
            self.requalifier().preflight_version([ENDPOINT, SECOND], None)
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", again.exception.code)

    def test_the_pending_read_lists_a_passing_version_only(self) -> None:
        self.assertEqual([], self.requalifier().pending_roles_versions())
        stored = self.import_version()
        (found,) = self.requalifier().pending_roles_versions()
        self.assertEqual({"fleet_id": VERSION_ID, "manifest_digest": stored.digest, "active_fleet_id": FLEET, "roles_added": {ENDPOINT: ["test"]}}, found)
        self.drafted = "f" * 64                                       # the configuration no longer drafts it
        self.assertEqual([], self.requalifier().pending_roles_versions())


class QualifyVersionRefusals(VersionWorld):
    def test_not_imported(self) -> None:
        self.assertIn("not imported", self.refuses_version("fleet-one-404", "ROLES_VERSION_NOT_IMPORTED"))

    def test_the_active_version(self) -> None:
        self.refuses_version(FLEET, "ROLES_VERSION_IS_ACTIVE")

    def test_a_version_that_changes_more_than_roles(self) -> None:
        self.import_version(change=lambda payload: payload["activation_policy"]["health_policy"].update(max_restarts=3))
        self.refuses_version(VERSION_ID, "ROLES_VERSION_NOT_ROLES")

    def test_a_version_that_removes_a_role(self) -> None:
        def drop(payload):
            for endpoint in payload["endpoints"]:
                if endpoint["endpoint_id"] == SECOND:
                    endpoint["roles"] = ["test"]
                    for item in payload["activation_policy"]["required_suites"]:
                        if item["capability_id"] == endpoint["capability_id"]:
                            item["role"] = "test"
        self.import_version(change=drop)
        self.refuses_version(VERSION_ID, "ROLES_VERSION_NOT_ROLES")

    def test_a_version_the_configuration_does_not_draft_now(self) -> None:
        self.import_version()
        self.drafted = "e" * 64
        self.assertIn("draft", self.refuses_version(VERSION_ID, "ROLES_VERSION_NOT_ROLES"))

    def test_an_unfinished_requalify_job(self) -> None:
        self.import_version()
        service = self.requalifier(run=FakeRun(self, hold=True), start_thread=lambda work: None)
        service.start(cand.PRINCIPAL, candidate=self.candidate())
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start_version(cand.PRINCIPAL, VERSION_ID, reason="r")
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)

    def test_an_assistant_fleet(self) -> None:
        self.import_version()
        with patch.object(fr, "is_assistant_fleet", return_value=True):
            self.refuses_version(VERSION_ID, "ROLES_VERSION_ASSISTANT_FLEET")

    def test_a_tier_too_low_for_a_named_role(self) -> None:
        def repair(payload):
            for endpoint in payload["endpoints"]:
                if endpoint["endpoint_id"] == ENDPOINT:
                    endpoint["roles"] = [role for role in endpoint["roles"] if role != "test"] + ["bounded_repair"]
                    endpoint["tier"] = "basic"
        def basic(payload):
            repair(payload)
            suites = payload["activation_policy"]["required_suites"]
            for item in suites:
                if item["role"] == "test":
                    item["role"] = "bounded_repair"
        stored_active = copy.deepcopy(self.active_manifest.envelope.payload)
        self.assertNotEqual("basic", next(item for item in stored_active["endpoints"] if item["endpoint_id"] == ENDPOINT)["tier"])
        self.import_version(change=basic)
        self.refuses_version(VERSION_ID, "ROLES_VERSION_NOT_ROLES")                 # a tier change is more than roles
        with patch.object(sear, "tier_shortfalls", return_value=[("bounded_repair", "advanced")]):
            self.import_version(fleet_id="fleet-one-003")
            words = self.refuses_version("fleet-one-003", "ROLES_VERSION_TIER")
            self.assertIn("too low", words)
            self.assertIn("setup setting capability_tier --endpoint", words)
            self.assertIn("add --root and its folder after forgecommand", words)      # a page is sent no path, so the words say how to name the root
            self.assertNotIn(str(self.root), words)

    def test_an_endpoint_the_configuration_does_not_know(self) -> None:
        self.import_version()
        real = Settings.endpoint

        def endpoint(settings, endpoint_id):
            if endpoint_id == SECOND:
                raise ConfigurationError("unknown")
            return real(settings, endpoint_id)
        with patch.object(Settings, "endpoint", endpoint):
            self.refuses_version(VERSION_ID, "ROLES_VERSION_ENDPOINT_UNKNOWN")

    def test_no_telemetry_source(self) -> None:
        self.import_version()
        with patch.object(Settings, "telemetry_source", lambda _settings, _endpoint_id: None):
            self.refuses_version(VERSION_ID, "ROLES_VERSION_NO_TELEMETRY")

    def test_no_fleet_active(self) -> None:
        self.import_version()
        with patch.object(fr, "load_active_fleet", return_value=(None, "NO_ACTIVE_FLEET_EPOCH")):
            self.refuses_version(VERSION_ID, "ROLES_VERSION_NO_ACTIVE_FLEET")


# ================================================================================================= the Admin intents
class _Controller:
    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def settings(self) -> Settings:
        return Settings.from_root(self.root)

    def import_fleet_manifest(self, manifest, *, actor, reason):
        return Controller.from_root(self.root).import_fleet_manifest(manifest, actor=actor, reason=reason)


class FakeRequalifier:
    """Stands in for the job: records what the intents asked for; ``start_fails`` makes the start refuse after the import."""

    def __init__(self) -> None:
        self.asked: list[tuple] = []
        self.start_fails = False
        self.busy = False

    def preflight_version(self, endpoint_ids, hold_seconds):
        self.asked.append(("preflight", tuple(endpoint_ids), hold_seconds))
        if self.busy:
            raise fr.refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Nothing was paused or changed.", "watch it on the Status page.")

    def start_version(self, principal_id, fleet_id, *, reason, plan_digest=None, hold_seconds=None):
        self.asked.append(("start", principal_id, fleet_id, reason, plan_digest, hold_seconds))
        if self.start_fails:
            raise fr.refused("REQUALIFY_EMERGENCY_STOP", "The emergency stop is on.", "Nothing was paused.", "clear it, then try again.")
        return {"job_id": "rj-1", "state": fr.PREPARING, "fleet_id": fleet_id, "cause": fr.ROLES_ADDED}

    def version_plan(self, fleet_id):
        self.asked.append(("plan", fleet_id))
        return {"fleet_id": fleet_id, "active_fleet_id": "team", "manifest_digest": "a" * 64, "activation_event_id": "e1", "roles_added": {"model-server-1": ["test"]},
                "endpoints": [{"endpoint_id": "model-server-1", "roles": ["implementation", "test"]}], "qualification": sear.WHOLE_VERSION, "digest": "b" * 64}

    def pending_roles_versions(self):
        return []


class AddRolesFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.helper = add_roles.Base("run")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        self.database = self.helper.world()
        self.config = self.helper.config
        self.root = self.helper.root
        self.service.admin.machine_controller = lambda: _Controller(self.root)
        self.fake = FakeRequalifier()
        self.service.admin.requalifier_provider = lambda: self.fake
        self.service.admin.machines_overview = lambda principal=None: {}
        self.assertEqual(200, self.start_session()[0])

    def versions(self) -> list[str]:
        return self.helper.versions(self.database)

    def preview_of(self, intent: str, target: str, params: dict, device: str = "alex-phone") -> dict:
        status, shown = self.preview(device, intent, target, params)
        self.assertEqual(200, status, shown)
        return shown

    def confirm(self, intent: str, target: str, params: dict, digest: str, key: str, device: str = "alex-phone") -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, target, params, idempotency_key=key, precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_the_preview_is_the_read_only_plan(self) -> None:
        before = (self.config.read_bytes(), self.versions())
        preview = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})["preview"]
        self.assertIsNone(preview["blocked"], preview)
        words = " ".join(preview["changes"])
        for part in ("model-server-1", "test", "implementation", "team-001", sear.WHOLE_VERSION):
            self.assertIn(part, words)
        self.assertRegex(preview["plan_digest"], "^[0-9a-f]{64}$")
        self.assertEqual({"endpoint_id": "model-server-1", "roles_added": ["test"], "roles_kept": ["implementation"], "fleet_id": "team-001", "active_fleet_id": "team"},
                         {key: preview["add_roles"][key] for key in ("endpoint_id", "roles_added", "roles_kept", "fleet_id", "active_fleet_id")})
        self.assertEqual(before, (self.config.read_bytes(), self.versions()))
        self.assertEqual([], [item for item in self.fake.asked if item[0] == "start"])

    def test_a_stale_digest_writes_nothing(self) -> None:
        shown = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})
        before = (self.config.read_bytes(), self.versions())
        status, body = self.confirm(ADD_ROLES, "model-server-1", {"roles": ["test"], "plan_digest": "0" * 64}, shown["precondition_digest"], "stale")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(before, (self.config.read_bytes(), self.versions()))
        self.assertEqual([], [item for item in self.fake.asked if item[0] == "start"])

    def test_a_busy_job_refuses_before_anything_is_written(self) -> None:
        self.fake.busy = True
        shown = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})
        before = (self.config.read_bytes(), self.versions())
        _status, body = self.confirm(ADD_ROLES, "model-server-1", {"roles": ["test"], "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"], "busy")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(before, (self.config.read_bytes(), self.versions()))

    def test_confirm_writes_imports_and_starts_the_job(self) -> None:
        shown = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"], "reason": "more work", "hold_seconds": 7200})
        status, body = self.confirm(ADD_ROLES, "model-server-1", {"roles": ["test"], "reason": "more work", "hold_seconds": 7200, "plan_digest": shown["preview"]["plan_digest"]},
                                    shown["precondition_digest"], "good")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("team-001", self.versions())
        self.assertIn("test", json.dumps(json.loads(self.config.read_text())["inference_endpoints"]))
        (start,) = [item for item in self.fake.asked if item[0] == "start"]
        self.assertEqual(("team-001", "more work", 7200), (start[2], start[3], start[5]))
        self.assertEqual("team-001", body["result"]["fleet_id"])

    def test_a_start_that_fails_after_the_import_says_so_and_a_repeat_does_not_import_a_second_copy(self) -> None:
        self.fake.start_fails = True
        shown = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})
        _status, body = self.confirm(ADD_ROLES, "model-server-1", {"roles": ["test"], "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"], "fails")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        words = json.dumps(body)
        self.assertIn("team-001 is imported and not active", words)
        self.assertIn("Qualify version team-001 appears on the Admin page once that is fixed", words)   # F4: not a button that may be absent
        self.assertNotIn("then select Qualify version", words)
        self.assertEqual(["team", "team-001"], self.versions())
        again = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})["preview"]
        self.assertIn("team-001", again["blocked"] or "")                         # the repeat points at the imported version instead of drafting another
        self.assertEqual(["team", "team-001"], self.versions())
        self.fake.start_fails = False
        shown = self.preview_of(QUALIFY_VERSION, "team-001", {})
        self.assertIn(sear.WHOLE_VERSION, " ".join(shown["preview"]["changes"]))
        status, body = self.confirm(QUALIFY_VERSION, "team-001", {"plan_digest": shown["preview"]["plan_digest"], "reason": "start it"}, shown["precondition_digest"], "start-only")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(("team-001", "start it", "b" * 64), self.fake.asked[-1][2:5])
        self.assertEqual(["team", "team-001"], self.versions())

    def test_a_member_and_no_principal_are_refused(self) -> None:
        for intent, target in ((ADD_ROLES, "model-server-1"), (QUALIFY_VERSION, "team-001")):
            self.assertEqual(403, self.preview("team-phone", intent, target, {"roles": ["test"]} if intent == ADD_ROLES else {})[0])

    def test_the_emergency_administrator_the_workstation_and_automation_are_refused(self) -> None:
        for principal in (Principal("emergency-admin", "human", frozenset({"read"}), "emergency", "k"), Principal("local:uid:1", "human", frozenset({"read"}), "local", None),
                          Principal("robot", "automation", frozenset({"read"}), "token", "t")):
            for intent in (ADD_ROLES, QUALIFY_VERSION):
                words = self.service.admin.extra_refusal(intent, {}, principal, "model-server-1")
                self.assertIsNotNone(words, (intent, principal.auth_method))
                self.assertIn("Nothing was changed", words)
        self.assertIn(ADD_ROLES, self.service.admin.intents)
        self.assertIn(QUALIFY_VERSION, self.service.admin.intents)


class SharedConfirm(add_roles.Base):
    def test_the_cli_and_the_intent_share_one_confirm(self) -> None:
        self.world()
        settings = Settings.from_root(self.root)
        plan = sear.build(settings, endpoint_id="model-server-1", roles=["test"], reason=None)
        before = self.versions(Path(settings.database))
        with self.assertRaises(Exception) as caught:
            sear.confirm(settings, plan, "0" * 64, actor="a", reason="r")
        self.assertIn("SETUP_ENDPOINT_CHANGED", str(getattr(caught.exception, "code", "")) + str(caught.exception))
        self.assertEqual(before, self.versions(Path(settings.database)))
        done = sear.confirm(settings, plan, plan["digest"], actor="a", reason="r")
        self.assertIn("team-001", self.versions(Path(settings.database)))
        self.assertTrue(done["changed"])
        with closing(sqlite3.connect(Path(settings.database))) as connection:
            rows = connection.execute("SELECT payload_json FROM fleet_manifests WHERE fleet_id='team'").fetchall()
        self.assertEqual({"model-server-1": ["test"]}, sear.roles_only_difference(json.loads(rows[0][0]), plan["_envelope"]["payload"]))
        self.assertEqual(["team-001"], sear.imported_roles_versions(Path(settings.database)))


class PendingVersionRule(add_roles.Base):
    """The Admin plan refuses only a repeat of the same version; a stale or different imported version never blocks a new plan."""

    def import_with(self, roles: list[str]) -> str:
        settings = Settings.from_root(self.root)
        plan = sear.admin_plan(settings, endpoint_id="model-server-1", roles=roles, reason=None)
        sear.confirm(settings, plan, plan["digest"], actor="a", reason="r")
        return plan["fleet_id"]

    def pending_refusal(self, roles: list[str]) -> str:
        before = (self.config.read_bytes(), self.versions(self.database))
        with self.assertRaises(Exception) as caught:
            sear.admin_plan(Settings.from_root(self.root), endpoint_id="model-server-1", roles=roles, reason=None)
        self.assertEqual("SETUP_ENDPOINT_PENDING", getattr(caught.exception, "code", None), str(caught.exception))
        self.assertEqual(before, (self.config.read_bytes(), self.versions(self.database)))
        return str(caught.exception)

    def setUp(self) -> None:
        super().setUp()
        self.database = self.world()

    def test_a_repeat_of_the_same_request_is_refused_and_names_the_imported_version(self) -> None:
        self.assertEqual("team-001", self.import_with(["test"]))
        words = self.pending_refusal(["test"])
        self.assertIn("Fleet team-001", words)
        self.assertIn("Qualify version team-001", words)
        self.assertEqual(["team", "team-001"], self.versions(self.database))

    def test_a_request_for_other_roles_gets_a_new_plan(self) -> None:
        self.import_with(["test"])
        plan = sear.admin_plan(Settings.from_root(self.root), endpoint_id="model-server-1", roles=["test", "documentation"], reason=None)
        self.assertEqual("team-002", plan["fleet_id"])
        self.assertEqual(["documentation", "test"], sorted(plan["roles_added"]))
        self.assertEqual("team-002", self.import_with(["test", "documentation"]))
        self.assertIn("Fleet team-002", self.pending_refusal(["test", "documentation"]))     # the new version is now the one a repeat names

    def test_a_version_the_configuration_no_longer_drafts_does_not_block(self) -> None:
        self.import_with(["test"])
        body = self.body()
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint.get("endpoint_id") == "model-server-1":
                endpoint["model_roles"] = [*endpoint["model_roles"], "documentation"]
        self.write(body)
        plan = sear.admin_plan(Settings.from_root(self.root), endpoint_id="model-server-1", roles=["test"], reason=None)
        self.assertEqual("team-002", plan["fleet_id"])
        self.assertIn("documentation", plan["roles_in_new_version"])

    def test_a_pending_version_that_cannot_start_now_gives_the_reason_and_when_the_button_appears(self) -> None:
        self.import_with(["test"])

        def blocked(*_args, **_kwargs):
            raise fr.RequalifyRefused("ROLES_VERSION_NO_TELEMETRY", "No telemetry source is recorded for model-server-2. A qualification without it is never valid. Next: record it.")
        with patch.object(fr, "check_roles_version", blocked):
            words = self.pending_refusal(["test"])
        self.assertIn("No telemetry source is recorded for model-server-2.", words)
        self.assertIn("Qualify version team-001 appears on the Admin page once that is fixed", words)
        self.assertEqual(1, words.count("Next:"), words)

    def test_an_assistant_fleet_is_refused_before_anything_is_written(self) -> None:
        before = (self.config.read_bytes(), self.versions(self.database))
        with patch.object(fr, "is_assistant_payload", return_value=True), self.assertRaises(Exception) as caught:
            sear.admin_plan(Settings.from_root(self.root), endpoint_id="model-server-1", roles=["test"], reason=None)
        self.assertEqual("SETUP_ENDPOINT_ASSISTANT_FLEET", getattr(caught.exception, "code", None), str(caught.exception))
        words = str(caught.exception)
        self.assertIn("assistant", words)
        self.assertIn("Next:", words)
        self.assertIn("forgecommand setup endpoint add-roles model-server-1 --role test --plan", words)
        self.assertEqual(before, (self.config.read_bytes(), self.versions(self.database)))


class ImportFailureOnThePage(AddRolesFromTheAdminPage):
    def test_an_import_failure_gives_page_words(self) -> None:
        class Failing(_Controller):
            def import_fleet_manifest(self, manifest, *, actor, reason):  # noqa: ARG002 - a test double that always refuses
                raise ConfigurationError("the store refused the version")
        self.service.admin.machine_controller = lambda: Failing(self.root)
        shown = self.preview_of(ADD_ROLES, "model-server-1", {"roles": ["test"]})
        _status, body = self.confirm(ADD_ROLES, "model-server-1", {"roles": ["test"], "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"], "import-fails")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        words = json.dumps(body)
        self.assertIn("was not imported", words)
        self.assertNotIn("--plan", words)
        self.assertIn("preview", words)


# ================================================================================================= review findings F2 to F5
class PreflightChecksTheContainerClient(VersionWorld):
    def test_preflight_refuses_a_container_client_problem_before_any_write(self) -> None:
        from types import SimpleNamespace
        finding = SimpleNamespace(words="The container client is not named for local-server-1. Next: name it.", fix_command="forgecommand doctor")
        before = self.state()
        with patch.object(fr.qrun, "container_client_problems", return_value=[finding]), self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().preflight_version([ENDPOINT, SECOND], None)
        self.assertEqual("CONTAINER_NOT_NAMED", caught.exception.code)
        self.assertEqual(before, self.state())


class RolesAddedJobMessages(VersionWorld):
    def test_a_model_failure_keeps_the_active_qualification_and_names_qualify_version(self) -> None:
        self.import_version()
        self.target = None
        service = self.requalifier(run=FakeRun(self, roles=("implementation", "test"), fail={"test": "wrong answer"}))
        try:
            started = service.start_version(cand.PRINCIPAL, VERSION_ID, reason="add the test role")
            message = self.job(started["job_id"])["message"]
        except fr.RequalifyRefused as exc:
            message = str(exc)
        self.assertIn(f"Qualify version {VERSION_ID}", message)
        self.assertNotIn("equalify again", message)
        self.assertNotIn("no longer counts", message)
        self.assertIn("qualification of the active Fleet", message)

    def test_one_helper_words_every_retry_step(self) -> None:
        import inspect
        # Two places only: retry_step itself, and the candidate check's telemetry refusal, which a ROLES_ADDED job never reaches.
        self.assertEqual(2, inspect.getsource(fr).count("equalify again"), "a retry step is worded outside retry_step")
        self.assertEqual(1, inspect.getsource(fr.retry_step).count("equalify again"))
        self.assertEqual("requalify again", fr.retry_step({"cause": fr.LIMITS_CHANGED, "fleet_id": FLEET}))
        self.assertEqual("Requalify again", fr.retry_step({"cause": fr.MISSING, "fleet_id": FLEET}, capital=True))
        self.assertEqual(f"select Qualify version {VERSION_ID} on the Admin page", fr.retry_step({"cause": fr.ROLES_ADDED, "fleet_id": VERSION_ID}))


if __name__ == "__main__":
    unittest.main()
