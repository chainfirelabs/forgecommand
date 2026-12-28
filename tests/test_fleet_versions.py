"""D-016: reusable Fleet ids.  A Fleet id is taken only while that Fleet is ACTIVE; any other id holds immutable manifest versions.

Covers schema 43 (a v42 database upgrades without changing a row or breaking a foreign key), the import rule and its refusal, version
resolution (newest by default, exact by digest), old activations/qualifications/overrides resolving to the exact version they were bound
to, the suggestion rule, ``fleet check-id`` / ``list`` / ``draft``, and the whole recovery flow from a failed Fleet to a qualified one.
Nothing here touches a live root: every database and root is a temporary directory.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__, cli, database as database_module
from forgecommand.config import Settings
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database, reset_verification_cache
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from forgecommand.errors import ConfigurationError, FleetIdTaken
from forgecommand.fleet_ids import describe_fleet_id, is_valid_fleet_id, suggest_fleet_id
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests import fast_fixtures
from tests.schema_downgrade import drop_schema43_objects, SCHEMA71_72_TABLES
from tests.test_environment_contracts import fleet_body, qualification_body
from tests.test_fleet_lifecycle import FleetLifecycleTests
from tests.test_qualified_dispatch import BUILD, ENDPOINT, QualifiedWorld, iso

ACTOR = "operator-one"
GIB = 1073741824


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def fleet_variant(fleet_id: str = "fleet-one", swap: int = 0, *, base: dict | None = None) -> dict:
    """The fixture Fleet manifest under ``fleet_id`` with another health bound, so every ``swap`` is a different manifest digest."""
    body = copy.deepcopy(base or fleet_body())
    body["object_id"] = fleet_id
    body["payload"]["fleet_id"] = fleet_id
    body["payload"]["activation_policy"]["health_policy"]["max_swap_delta_bytes"] = swap
    body["payload_sha256"] = payload_sha256(body["payload"])
    return body


def record_for(manifest: FleetManifest, qid: str, *, result: str = "PASS", swap: int = 0, observed: str = "2026-09-24T12:00:00+00:00",
               expires: str = "2026-09-25T12:00:00+00:00") -> QualificationRecord:
    body = copy.deepcopy(qualification_body(manifest.digest))
    payload = body["payload"]
    payload.update(qualification_id=qid, result=result, observed_at=observed, expires_at=expires)
    payload["telemetry"]["swap_delta_bytes"] = swap
    body["object_id"] = qid
    body["payload_sha256"] = payload_sha256(payload)
    return QualificationRecord.from_object(body)


# ------------------------------------------------------------------------------------------------ the suggestion rule
class SuggestionTests(unittest.TestCase):
    def test_the_next_sequential_id(self) -> None:
        self.assertEqual("workstation-001", suggest_fleet_id("workstation", {"workstation": 1}, "workstation"))
        self.assertEqual("workstation-002", suggest_fleet_id("workstation", {"workstation": 1, "workstation-001": 1}, "workstation"))
        self.assertEqual("workstation-008", suggest_fleet_id("workstation-007", {"workstation": 1, "workstation-007": 1}, "workstation-007"))
        self.assertEqual("workstation-002", suggest_fleet_id("workstation-001", {"workstation-001": 1}, "workstation-001"))

    def test_the_largest_suffix_wins_other_bases_are_ignored_and_the_active_id_is_skipped(self) -> None:
        existing = {"workstation": 1, "workstation-001": 1, "workstation-004": 1, "workstation-x-009": 1, "other-050": 1, "workstation-12": 1}
        self.assertEqual("workstation-005", suggest_fleet_id("workstation", existing, "workstation"))
        self.assertEqual("workstation-005", suggest_fleet_id("workstation-001", existing, "workstation-001"))
        self.assertEqual("workstation-101", suggest_fleet_id("workstation", {"workstation": 1, "workstation-100": 1}, None))
        self.assertEqual("alpha-004", suggest_fleet_id("alpha", {"alpha": 1, "alpha-002": 1}, "alpha-003"), "the active id is never suggested, even if it is not listed")

    def test_every_suggestion_satisfies_the_fleet_id_pattern_even_for_a_long_base(self) -> None:
        long_id = "a" + "b" * 62
        self.assertTrue(is_valid_fleet_id(long_id))
        suggestion = suggest_fleet_id(long_id, {long_id: 1}, long_id)
        self.assertTrue(is_valid_fleet_id(suggestion), suggestion)
        self.assertTrue(suggestion.endswith("-001") and len(suggestion) == 63)
        self.assertEqual("a-001", suggest_fleet_id("a", {"a": 1}, "a"))

    def test_describe_states(self) -> None:
        unused = describe_fleet_id("workstation", {}, None)
        self.assertEqual({"fleet_id": "workstation", "available": True, "state": "UNUSED", "versions": 0, "suggested_id": None}, {key: unused[key] for key in unused if key != "message"})
        inactive = describe_fleet_id("workstation", {"workstation": 2}, "other")
        self.assertEqual((True, "INACTIVE", 2, None), (inactive["available"], inactive["state"], inactive["versions"], inactive["suggested_id"]))
        active = describe_fleet_id("workstation", {"workstation": 1}, "workstation")
        self.assertEqual((False, "ACTIVE", 1, "workstation-001"), (active["available"], active["state"], active["versions"], active["suggested_id"]))
        self.assertIn("Fleet 'workstation' is active and taken", active["message"])
        self.assertIn("'workstation-001'", active["message"])


# ------------------------------------------------------------------------------------------------ ledger and lifecycle
class VersionedFleetBase(unittest.TestCase):
    """The ``test_fleet_lifecycle`` fixture: ``fleet-one`` v1 (swap bound 0) imported, ``qualification-one`` PASS recorded, one task plan-node."""

    now = FleetLifecycleTests.now

    def setUp(self) -> None:
        FleetLifecycleTests.setUp(self)
        self.v1 = self.manifest

    def tearDown(self) -> None:
        FleetLifecycleTests.tearDown(self)

    def import_version(self, swap: int, fleet_id: str = "fleet-one") -> FleetManifest:
        return self.ledger.append_fleet(FleetManifest.from_object(fleet_variant(fleet_id, swap)), actor="tester", reason=f"import swap {swap}")

    def qualify(self, manifest: FleetManifest, qid: str, **options) -> QualificationRecord:
        return self.ledger.append_qualification(record_for(manifest, qid, **options), actor=ACTOR, reason="record")

    def activate_version(self, manifest: FleetManifest, event_id: str, *, explicit: bool = True) -> dict:
        plan = self.life.plan_activation(fleet_id=manifest.envelope.object_id, manifest_digest=manifest.digest if explicit else None, confirmation_ids=["c-" + event_id])
        self.life.record_confirmation(confirmation_id="c-" + event_id, confirmation_type="FLEET_ACTIVATION", fleet_id=manifest.envelope.object_id, manifest_digest=plan["manifest_digest"],
                                      plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=_digest(plan["network_posture"]),
                                      expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="confirm")
        self.life.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        return plan

    def versions(self, fleet_id: str = "fleet-one") -> int:
        return self.db.query("SELECT COUNT(*) c FROM fleet_manifests WHERE fleet_id=?", (fleet_id,))[0]["c"]


class ReuseTests(VersionedFleetBase):
    def test_a_never_activated_id_takes_a_different_manifest_as_a_new_version(self) -> None:
        v2 = self.import_version(GIB)
        self.assertNotEqual(self.v1.digest, v2.digest)
        self.assertEqual(2, self.versions())
        self.assertEqual(v2.digest, self.ledger.get_fleet("fleet-one").digest, "the newest version is the default")
        self.assertEqual(self.v1.digest, self.ledger.get_fleet("fleet-one", self.v1.digest).digest, "an exact digest returns that exact version")
        self.assertEqual(v2.digest, self.ledger.get_fleet("fleet-one", v2.digest).digest)
        self.assertIsNone(self.ledger.get_fleet("fleet-one", "f" * 64))
        self.assertIsNone(self.ledger.get_fleet("fleet-missing"))
        self.assertEqual([self.v1.digest, v2.digest], [item.digest for item in self.ledger.list_fleets()])

    def test_an_exact_reimport_is_idempotent_even_after_a_newer_version_exists(self) -> None:
        v2 = self.import_version(GIB)
        audits = self.db.query("SELECT COUNT(*) c FROM audit_events WHERE event_type='CONTRACT_LEDGER_APPENDED'")[0]["c"]
        again1 = self.ledger.append_fleet(FleetManifest.from_object(fleet_variant("fleet-one", 0)), actor="someone-else", reason="retry")
        again2 = self.ledger.append_fleet(FleetManifest.from_object(fleet_variant("fleet-one", GIB)), actor="someone-else", reason="retry")
        self.assertEqual((self.v1.digest, v2.digest), (again1.digest, again2.digest))
        self.assertEqual(2, self.versions())
        self.assertEqual(audits, self.db.query("SELECT COUNT(*) c FROM audit_events WHERE event_type='CONTRACT_LEDGER_APPENDED'")[0]["c"], "a retry records nothing new")

    def test_the_same_manifest_under_another_id_is_still_refused(self) -> None:
        body = copy.deepcopy(fleet_body())
        body["object_id"] = "fleet-other"
        with self.assertRaises(ConfigurationError):  # the payload names fleet-one, so the envelope cannot claim another id
            FleetManifest.from_object(body)
        with self.assertRaisesRegex(ConfigurationError, "digest already has another ID"):
            with self.db.transaction() as connection:  # a hand-built row under a different id carrying v1's digest
                self.ledger._append_on_connection(connection, table="fleet_manifests", id_column="fleet_id",
                                                  item=type("Item", (), {"digest": self.v1.digest, "envelope": type("E", (), {"object_id": "fleet-other", "schema_version": "1.0", "payload": self.v1.envelope.payload})()})(),
                                                  projections={}, source="NATIVE", legacy_repository_id=None, actor="tester", reason="x")

    def test_a_deactivated_id_is_reusable(self) -> None:
        self.activate_version(self.v1, "activation-one")
        with self.assertRaises(FleetIdTaken):
            self.import_version(GIB)
        self.life.deactivate(event_id="deactivate-one", fleet_id="fleet-one", actor="tester", reason="stop")
        v2 = self.import_version(GIB)
        self.assertEqual((2, v2.digest), (self.versions(), self.ledger.get_fleet("fleet-one").digest))

    def test_an_id_superseded_by_another_fleets_activation_is_reusable(self) -> None:
        self.activate_version(self.v1, "activation-one")
        other = self.ledger.append_fleet(FleetManifest.from_object(fleet_variant("fleet-two", 0)), actor="tester", reason="other")
        self.qualify(other, "qualification-two")
        self.activate_version(other, "activation-two")
        self.assertEqual("fleet-two", self.life.active_activation()["fleet_id"])
        v2 = self.import_version(GIB)  # fleet-one is no longer the newest activation, so it is not taken
        self.assertEqual(v2.digest, self.ledger.get_fleet("fleet-one").digest)
        with self.assertRaises(FleetIdTaken):
            self.import_version(GIB, "fleet-two")

    def test_the_active_id_refuses_a_different_manifest_with_a_plain_message_and_a_suggestion(self) -> None:
        self.activate_version(self.v1, "activation-one")
        before = self.versions()
        audits = self.db.query("SELECT COUNT(*) c FROM audit_events")[0]["c"]
        with self.assertRaises(FleetIdTaken) as caught:
            self.import_version(GIB)
        error = caught.exception
        self.assertEqual("FLEET_ID_TAKEN", error.code)
        self.assertEqual("fleet-one-001", error.suggested_id)
        self.assertEqual("Fleet 'fleet-one' is active and taken, so a different manifest cannot be imported under it. "
                         "Use the next free id 'fleet-one-001' (or deactivate 'fleet-one' first).", str(error))
        self.assertIsInstance(error, ConfigurationError)
        self.assertEqual((before, audits), (self.versions(), self.db.query("SELECT COUNT(*) c FROM audit_events")[0]["c"]), "a refused import records nothing")
        self.assertEqual(self.v1.digest, self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="x", reason="retry").digest, "the exact active manifest stays idempotent")

    def test_the_suggestion_follows_existing_numbered_ids(self) -> None:
        self.activate_version(self.v1, "activation-one")
        self.import_version(0, "fleet-one-001")
        with self.assertRaises(FleetIdTaken) as caught:
            self.import_version(GIB)
        self.assertEqual("fleet-one-002", caught.exception.suggested_id)


class VersionResolutionTests(VersionedFleetBase):
    def test_after_deactivation_v1_evidence_still_resolves_exactly_while_v2_is_newest(self) -> None:
        plan = self.activate_version(self.v1, "activation-one")
        with self.assertRaises(FleetIdTaken):  # while v1 is active no other manifest may take its id
            self.import_version(GIB)
        self.life.deactivate(event_id="deactivate-one", fleet_id="fleet-one", actor="tester", reason="stop")
        v2 = self.import_version(GIB)
        # The qualification recorded for v1 is judged against v1, not against the newest manifest.
        self.assertEqual("AVAILABLE", self.ledger.qualification_status("qualification-one", "fleet-one", now=self.now))
        old = self.life.status(fleet_id="fleet-one", manifest_digest=self.v1.digest, now=self.now)
        self.assertEqual((self.v1.digest, "INACTIVE"), (old["manifest_digest"], old["activation"]))
        new = self.life.status(fleet_id="fleet-one", now=self.now)
        self.assertEqual((v2.digest, "INACTIVE"), (new["manifest_digest"], new["activation"]), "status defaults to the newest version")
        # The activation event replays to the v1 digest it was bound to, and an exact retry of it is still idempotent.
        chain = self.life._activation_chain("fleet-one")
        self.assertEqual([self.v1.digest, self.v1.digest], [item[1]["manifest_digest"] for item in chain])
        self.assertTrue(self.life.activate(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")["idempotent"])
        # A new qualification may still be recorded against v1 after v2 exists, and the whole contract ledger replays.
        self.qualify(self.v1, "qualification-late", observed="2026-09-24T12:30:00+00:00")
        replay = self.ledger.replay_contract_ledger()
        self.assertEqual([self.v1.digest, v2.digest], replay["fleets"])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) c FROM fleet_activation_events WHERE event_type='ACTIVATED'")[0]["c"])

    def test_a_qualification_never_carries_over_to_the_next_version(self) -> None:
        v2 = self.import_version(GIB)
        with self.assertRaisesRegex(ConfigurationError, "fresh PASS qualification"):
            self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["c"], now=self.now)  # newest is v2: v1's PASS does not count
        plan = self.life.plan_activation(fleet_id="fleet-one", manifest_digest=self.v1.digest, confirmation_ids=["c"], now=self.now)
        self.assertEqual("qualification-one", plan["qualification_snapshot"][0]["qualification_id"])
        stale = [{"qualification_id": "qualification-one", "payload_sha256": self.ledger.get_qualification("qualification-one").digest}]
        with self.assertRaisesRegex(ConfigurationError, "activation qualification snapshot is unavailable"):
            self.life.plan_activation(fleet_id="fleet-one", manifest_digest=v2.digest, qualification_snapshot=stale, confirmation_ids=["c"], now=self.now)
        with self.assertRaisesRegex(ConfigurationError, "qualification manifest digest is not exact"):
            from forgecommand.environment_contracts import validate_qualification_binding
            validate_qualification_binding(self.ledger.get_qualification("qualification-one"), v2)

    def test_v1_stays_activatable_by_digest_while_v2_is_newest(self) -> None:
        v2 = self.import_version(GIB)
        plan = self.life.plan_activation(fleet_id="fleet-one", manifest_digest=self.v1.digest, confirmation_ids=["c"])
        self.assertEqual((self.v1.digest, "fleet-one"), (plan["manifest_digest"], plan["fleet_id"]))
        with self.assertRaisesRegex(ConfigurationError, "digest is not exact"):
            self.life.plan_activation(fleet_id="fleet-one", manifest_digest="e" * 64)
        self.assertNotEqual(plan["plan_digest"], v2.digest)

    def test_an_active_version_that_is_not_the_newest_is_reported_and_deactivated_exactly(self) -> None:
        v2 = self.import_version(GIB)
        self.activate_version(self.v1, "activation-one", explicit=True)  # activate the OLDER version on purpose
        listing = self.life.list_fleets()
        self.assertEqual("fleet-one", listing["active_fleet_id"])
        (entry,) = listing["fleets"]
        self.assertEqual(("fleet-one", 2, v2.digest, "ACTIVE", self.v1.digest), (entry["fleet_id"], entry["versions"], entry["manifest_digest"], entry["state"], entry["active_manifest_digest"]))
        state = self.life.status(fleet_id="fleet-one", now=self.now)
        self.assertEqual((self.v1.digest, "ACTIVE"), (state["manifest_digest"], state["activation"]), "an ACTIVE Fleet reports the activated version, not the newest")
        self.assertEqual("INACTIVE", self.life.status(fleet_id="fleet-one", manifest_digest=v2.digest, now=self.now)["activation"])
        with self.assertRaises(FleetIdTaken):
            self.import_version(2 * GIB)
        done = self.life.deactivate(event_id="deactivate-one", fleet_id="fleet-one", actor="tester", reason="stop")
        self.assertFalse(done["idempotent"])
        row = self.db.query("SELECT manifest_digest FROM fleet_activation_events WHERE event_id='deactivate-one'")[0]
        self.assertEqual(self.v1.digest, row["manifest_digest"], "the deactivation names the version that was active")
        self.assertTrue(self.life.deactivate(event_id="deactivate-one", fleet_id="fleet-one", actor="tester", reason="stop")["idempotent"])

    def test_the_task_override_snapshot_binds_the_activated_version_even_when_a_newer_one_exists(self) -> None:
        v2 = self.import_version(GIB)
        self.activate_version(self.v1, "activation-one", explicit=True)
        plan = self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", now=self.now)
        self.assertEqual(self.v1.digest, plan["manifest_digest"])
        self.assertEqual(self.v1.digest, plan["snapshot"]["payload"]["fleet"]["manifest_digest"])
        self.life.set_override(event_id="override-one", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=plan,
                               actor="tester", reason="record", now=self.now)
        resolved = self.life.resolve_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", now=self.now)
        self.assertNotIn("SNAPSHOT_STALE", resolved["reason_codes"])
        self.assertEqual("capability-one", resolved["selected_capability_id"])
        self.assertEqual(self.v1.digest, self.db.query("SELECT manifest_digest FROM task_override_events WHERE event_id='override-one'")[0]["manifest_digest"])
        self.assertEqual(self.v1.digest, self.db.query("SELECT manifest_digest FROM task_override_requirement_snapshots")[0]["manifest_digest"])
        self.assertEqual([self.v1.digest, v2.digest], self.ledger.replay_contract_ledger()["fleets"])

    def test_an_override_recorded_under_v1_goes_stale_not_wrong_once_v2_is_active(self) -> None:
        self.activate_version(self.v1, "activation-one")
        plan = self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", now=self.now)
        self.life.set_override(event_id="override-one", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=plan,
                               actor="tester", reason="record", now=self.now)
        self.life.deactivate(event_id="deactivate-one", fleet_id="fleet-one", actor="tester", reason="stop")
        v2 = self.import_version(GIB)
        self.qualify(v2, "qualification-v2")
        self.activate_version(v2, "activation-two", explicit=False)
        resolved = self.life.resolve_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", now=self.now)
        self.assertEqual(["SNAPSHOT_STALE", "LOAD_UNKNOWN"], resolved["reason_codes"])
        self.assertEqual(self.v1.digest, self.db.query("SELECT manifest_digest FROM task_override_events WHERE event_id='override-one'")[0]["manifest_digest"], "the old event keeps its version")


class ListAndConfirmationTests(VersionedFleetBase):
    def test_list_shows_each_id_once_with_versions_and_the_newest_digest(self) -> None:
        v2 = self.import_version(GIB)
        other = self.ledger.append_fleet(FleetManifest.from_object(fleet_variant("fleet-two", 0)), actor="tester", reason="other")
        self.import_version(2 * GIB, "fleet-two")
        listing = self.life.list_fleets()
        self.assertIsNone(listing["active_fleet_id"])
        self.assertEqual(["fleet-one", "fleet-two"], [item["fleet_id"] for item in listing["fleets"]])
        one, two = listing["fleets"]
        self.assertEqual((2, v2.digest, "INACTIVE"), (one["versions"], one["manifest_digest"], one["state"]))
        self.assertEqual((2, "INACTIVE"), (two["versions"], two["state"]))
        self.assertNotEqual(other.digest, two["manifest_digest"])
        self.assertNotIn("active_manifest_digest", one)
        self.assertEqual({"fleet_id", "versions", "manifest_digest", "endpoint_count", "state"}, set(one))

    def test_a_confirmation_for_an_older_version_is_checked_against_that_version(self) -> None:
        body = fleet_variant("fleet-one", GIB)
        body["payload"]["deployment_profile_id"] = "profile-two"
        body["payload_sha256"] = payload_sha256(body["payload"])
        v2 = self.ledger.append_fleet(FleetManifest.from_object(body), actor="tester", reason="other profile")
        plan = self.life.plan_activation(fleet_id="fleet-one", manifest_digest=self.v1.digest, confirmation_ids=["c-old"])
        self.assertEqual("profile-one", plan["deployment_profile_id"])
        with self.assertRaisesRegex(ConfigurationError, "deployment profile is not exact"):
            self.life.record_confirmation(confirmation_id="c-old", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id="profile-one",
                                          network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="newest profile differs")
        self.life.record_confirmation(confirmation_id="c-old", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", manifest_digest=self.v1.digest, plan_digest=plan["plan_digest"],
                                      deployment_profile_id="profile-one", network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="exact")
        self.assertNotEqual(self.v1.digest, v2.digest)


# ------------------------------------------------------------------------------------------------ schema 43
class SchemaFortyThreeTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_verification_cache()
        self.addCleanup(reset_verification_cache)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.ledger = ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")
        self.life = FleetLifecycle(self.db, self.ledger, audit=self.db.audit, controller_version=__version__, policy_version="test", clock=lambda: datetime(2026, 9, 24, 13, tzinfo=UTC), dispatch_grade=accepts_any_record)

    def seed(self) -> FleetManifest:
        """One Fleet, two qualification records bound to it, and an activation with its confirmation."""
        manifest = self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="import")
        self.ledger.append_qualification(record_for(manifest, "qualification-one"), actor=ACTOR, reason="record")
        self.ledger.append_qualification(record_for(manifest, "qualification-two", result="FAIL", observed="2026-09-24T11:30:00+00:00"), actor=ACTOR, reason="record")
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["c-one"])
        self.life.record_confirmation(confirmation_id="c-one", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"],
                                      network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="confirm")
        self.life.activate(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        return manifest

    @staticmethod
    def dump(path: Path) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path)) as connection:
            added_later = {"job_qualifications", "approval_advice", "job_route_evidence", "fleet_requalify_jobs", "operator_token_scope_grants", "accounts", "account_devices", "project_grants", "project_owners", "emergency_admin", "device_restrictions", "account_removals", "controller_settings_versions", "repository_cloud_events", "password_credentials", "oidc_identities", "oidc_pending_states", "setup_codes", "authenticators", "password_sessions", "request_documents", "request_directions", "request_plan_links", "api_keys", "api_key_versions", "api_key_entry_attempts", "policy_document_versions", "repository_profile_assignments", "repository_group_events", "repository_group_actions", "work_sets", "work_set_members", "change_set_decisions", "enrollment_codes", "machine_identities", "machine_identity_events", "machine_certificates", "worker_jobs", "worker_job_inputs", "worker_job_artifacts", "worker_job_commands", "recovered_work", "activity_streams", "activity_events", "cluster_configs", "cluster_checks", "pod_job_tokens", "cluster_pods", "cluster_events", "ssh_machine_configs", "ssh_checks", "ssh_sessions", "declared_services", "service_restarts", "machine_commands", "skill_lint_verdicts", "mcp_probe_results", "plan_templates", "plan_template_events", "external_jobs", "external_job_events", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"}  # schemas 45 to 66 add these (empty); this test is about what 43 rewrites
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name") if row[0] not in added_later]
            return {table: [tuple(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")] for table in tables}

    def downgrade(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema43_objects(connection)
            connection.execute("PRAGMA user_version=42")
            connection.commit()
        reset_verification_cache()

    def test_a_schema_42_database_upgrades_without_changing_a_row_or_breaking_a_foreign_key(self) -> None:
        manifest = self.seed()
        self.downgrade()
        with closing(sqlite3.connect(self.path)) as connection:
            old_sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_manifests'").fetchone()[0]
            self.assertIn("fleet_id TEXT NOT NULL UNIQUE", old_sql)
            self.assertEqual(2, connection.execute("SELECT COUNT(*) FROM qualification_records").fetchone()[0])
        before = self.dump(self.path)
        Database(self.path).migrate()
        after = self.dump(self.path)
        self.assertEqual(before, {name: rows for name, rows in after.items() if name in before}, "every prior table row, including sqlite_sequence, is unchanged")
        self.assertEqual({"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}, set(after) - set(before))
        self.assertTrue(all(not rows for name, rows in after.items() if name not in before), "later migrations add only empty ledgers")
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
            self.assertNotIn("fleet_id TEXT NOT NULL UNIQUE", connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_manifests'").fetchone()[0])
            indexes = {row[0]: row[1] for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='index' AND tbl_name='fleet_manifests' AND sql IS NOT NULL")}
            self.assertEqual({"fleet_manifests_id_digest_idx", "fleet_manifests_id_sequence_idx"}, set(indexes))
            self.assertIn("fleet_manifests(fleet_id,sequence_id)", indexes["fleet_manifests_id_sequence_idx"])
            self.assertIn("UNIQUE", indexes["fleet_manifests_id_digest_idx"])
            triggers = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='fleet_manifests'")}
            self.assertEqual({"fleet_manifests_immutable_update", "fleet_manifests_immutable_delete"}, triggers)
            for statement in ("UPDATE fleet_manifests SET reason='x'", "DELETE FROM fleet_manifests"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(statement)
            # The unique digest is still enforced; the id may now repeat.
            row = connection.execute("SELECT * FROM fleet_manifests").fetchone()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO fleet_manifests(fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) VALUES('x',?,'1.0','{}','t','a','r')", (row[2],))
        # Foreign keys still bind to the exact (fleet_id, digest): the activation and the new version both work.
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            for table in ("fleet_activation_events", "task_override_events", "task_override_requirement_snapshots"):
                references = connection.execute(f"SELECT sql FROM sqlite_master WHERE name='{table}'").fetchone()[0]
                self.assertIn("REFERENCES fleet_manifests(fleet_id,payload_sha256)", references)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE fleet_activation_events SET manifest_digest=?", ("e" * 64,)) if False else connection.execute(
                    "INSERT INTO fleet_activation_events(event_id,payload_sha256,schema_version,payload_json,event_type,fleet_id,manifest_digest,plan_digest,deployment_profile_id,resource_snapshot_digest,"
                    "qualification_snapshot_digest,network_posture_digest,confirmation_ids_json,occurred_at,recorded_at,recorded_by,reason) VALUES('bogus',?,'1.0','{}','ACTIVATED','fleet-one',?,?,'p',?,?,?,'[]','t','t','a','r')",
                    ("d" * 64, "e" * 64, "1" * 64, "2" * 64, "3" * 64, "4" * 64))
        db = Database(self.path)
        ledger = ContractLedger(db, audit=db.audit, controller_version=__version__, policy_version="test")
        self.assertEqual(manifest.digest, ledger.get_fleet("fleet-one").digest)
        self.assertEqual(2, len(db.query("SELECT * FROM qualification_records")))
        self.assertEqual(1, len(db.query("SELECT * FROM fleet_activation_events")))
        self.assertEqual([manifest.digest], ledger.replay_contract_ledger()["fleets"])
        again = Database(self.path)
        again.migrate()  # idempotent
        self.assertEqual(before["fleet_manifests"], self.dump(self.path)["fleet_manifests"])

    def test_the_upgrade_keeps_a_verified_backup_and_the_new_id_can_hold_a_second_version_afterwards(self) -> None:
        self.seed()
        self.downgrade()
        Database(self.path).migrate()
        backups = sorted(self.path.parent.glob(f"{self.path.name}.pre-v42-*.sqlite"))
        self.assertEqual(1, len(backups))
        with closing(sqlite3.connect(f"{backups[0].as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(42, connection.execute("PRAGMA user_version").fetchone()[0])
        db = Database(self.path)
        ledger = ContractLedger(db, audit=db.audit, controller_version=__version__, policy_version="test")
        with self.assertRaises(FleetIdTaken):
            ledger.append_fleet(FleetManifest.from_object(fleet_variant("fleet-one", GIB)), actor="t", reason="r")  # fleet-one is still ACTIVE after the upgrade
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            old = connection.execute("SELECT * FROM fleet_manifests ORDER BY sequence_id LIMIT 1").fetchone()
            sequence = connection.execute("SELECT seq FROM sqlite_sequence WHERE name='fleet_manifests'").fetchone()[0]
            connection.execute("INSERT INTO fleet_manifests(fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?)",
                               (old[1], "9" * 64, old[3], old[4], "t", "a", "second version"))
            self.assertEqual(sequence + 1, connection.execute("SELECT MAX(sequence_id) FROM fleet_manifests").fetchone()[0])

    def test_a_failing_verification_leaves_schema_42_and_the_original_table(self) -> None:
        self.seed()
        self.downgrade()
        before = self.dump(self.path)
        with patch.object(Database, "_verify_fleet_manifest_versions_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-43 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        self.assertEqual(before, self.dump(self.path))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(42, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIn("fleet_id TEXT NOT NULL UNIQUE", connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_manifests'").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(before["fleet_manifests"], self.dump(self.path)["fleet_manifests"])

    def test_the_script_is_pinned_and_the_verifier_rejects_a_unique_fleet_id_or_a_missing_trigger_or_index(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "043_fleet_manifest_versions.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[43])
        self.assertTrue(MIGRATION_STEPS[43].atomic and MIGRATION_STEPS[43].verifiers and MIGRATION_STEPS[43].pre_hooks)
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 43)
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_fleet_manifest_versions_shape(connection)
        for label, statements, message in (
            ("unique id", ["CREATE UNIQUE INDEX only_id ON fleet_manifests(fleet_id)"], "still unique"),
            ("trigger", ["DROP TRIGGER fleet_manifests_immutable_delete"], "immutable triggers are incomplete"),
            ("sequence index", ["DROP INDEX fleet_manifests_id_sequence_idx"], "indexes are incomplete"),
            ("digest index", ["DROP INDEX fleet_manifests_id_digest_idx"], "indexes are incomplete"),
            ("weak trigger", ["DROP TRIGGER fleet_manifests_immutable_update",
                              "CREATE TRIGGER fleet_manifests_immutable_update BEFORE UPDATE ON fleet_manifests BEGIN SELECT 1; /* immutable ledger row */ END"], "trigger body is not exact"),
        ):
            with self.subTest(label), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("BEGIN")
                for statement in statements:
                    connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, message):
                    Database._verify_fleet_manifest_versions_shape(connection)
                connection.execute("ROLLBACK")


# ------------------------------------------------------------------------------------------------ command line and the whole flow
class CliWorld(QualifiedWorld):
    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()  # FC-48f1: the command line reads the configuration from disk

    def cli(self, *arguments: str, root: Path | None = None) -> tuple[int, dict | None, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(root or self.root), *arguments])
        text = out.getvalue().strip()
        return status, (json.loads(text) if text.startswith("{") else None), err.getvalue()

    def write(self, name: str, body: dict) -> str:
        path = Path(self.temp.name) / name
        path.write_text(json.dumps(body))
        return str(path)

    def import_cli(self, name: str, body: dict) -> tuple[int, dict | None, str]:
        return self.cli("fleet", "import", "--manifest", self.write(name, body), "--actor", ACTOR, "--reason", "import")

    def swap_record(self, manifest_digest: str, qid: str, *, result: str, swap: int, observed: datetime) -> QualificationRecord:
        base = self.record(manifest_digest, qid=qid, result=result, observed=observed)
        payload = copy.deepcopy(base.envelope.payload)
        payload["telemetry"]["swap_delta_bytes"] = swap
        return QualificationRecord.from_object({"schema_version": "1.0", "object_id": qid, "payload": payload, "payload_sha256": payload_sha256(payload)})

    def activate_cli(self, event: str, *extra: str) -> dict:
        status, plan, _ = self.cli("fleet", "plan-activate", "--fleet-id", "fleet-one", "--confirm-id", "c-" + event, *extra)
        self.assertEqual(0, status, plan)
        path = self.write(f"plan-{event}.json", plan)
        status, confirmed, _ = self.cli("fleet", "confirm-activation", "--confirmation-id", "c-" + event, "--confirmation-type", "FLEET_ACTIVATION", "--plan", path,
                                         "--expires-at", iso(self.now + timedelta(days=1)), "--actor", ACTOR, "--reason", "confirm")
        self.assertEqual(0, status, confirmed)
        status, activated, _ = self.cli("fleet", "activate", "--event-id", event, "--plan", path, "--confirm", plan["plan_digest"], "--actor", ACTOR, "--reason", "activate")
        self.assertEqual(0, status, activated)
        return plan


class FullFlowTests(CliWorld):
    def test_a_failed_fleet_is_replaced_under_the_same_id_qualified_and_activated(self) -> None:
        v1 = self.fleet_payload()
        v1["payload"]["activation_policy"]["health_policy"]["max_swap_delta_bytes"] = 268435456  # the 256 MiB bound that was too tight
        v1["payload_sha256"] = payload_sha256(v1["payload"])
        d1 = FleetManifest.from_object(v1).digest
        status, imported, _ = self.import_cli("v1.json", v1)
        self.assertEqual((0, {"fleet_id": "fleet-one"}), (status, imported))

        # The qualification run FAILED on the swap bound: recorded against v1's digest.
        self.controller.append_qualification_record(self.swap_record(d1, "qualification-fail", result="FAIL", swap=500_000_000, observed=self.now - timedelta(hours=3)), actor=ACTOR, reason="failed run")
        status, refused, _ = self.cli("fleet", "plan-activate", "--fleet-id", "fleet-one", "--confirm-id", "c-1")
        self.assertEqual(1, status)
        self.assertIn("fresh PASS qualification", refused["error"]["message"])
        self.assertFalse(self.verdict().qualified)

        # The Fleet was never activated, so its id is free: the corrected manifest is a new version under the same id.
        v2 = copy.deepcopy(v1)
        v2["payload"]["activation_policy"]["health_policy"]["max_swap_delta_bytes"] = GIB
        v2["payload_sha256"] = payload_sha256(v2["payload"])
        d2 = FleetManifest.from_object(v2).digest
        status, imported, _ = self.import_cli("v2.json", v2)
        self.assertEqual((0, {"fleet_id": "fleet-one"}), (status, imported))
        status, again, _ = self.import_cli("v2-again.json", v2)
        self.assertEqual((0, {"fleet_id": "fleet-one"}), (status, again), "an exact re-import is idempotent")
        status, listing, _ = self.cli("fleet", "list")
        (entry,) = listing["fleets"]
        self.assertEqual((0, "fleet-one", 2, d2, "INACTIVE"), (status, entry["fleet_id"], entry["versions"], entry["manifest_digest"], entry["state"]))

        # Qualification never carries over: v2 has no record yet, v1's FAIL stays with v1.
        status, plan_error, _ = self.cli("fleet", "plan-activate", "--fleet-id", "fleet-one", "--confirm-id", "c-2")
        self.assertEqual(1, status)
        self.assertIn("fresh PASS qualification", plan_error["error"]["message"])
        self.controller.append_qualification_record(self.swap_record(d2, "qualification-pass", result="PASS", swap=500_000_000, observed=self.now - timedelta(hours=1)), actor=ACTOR, reason="requalified")

        # plan -> confirm -> activate, with no digest given: the newest version (v2) is planned and activated.
        plan = self.activate_cli("activation-two")
        self.assertEqual(d2, plan["manifest_digest"])
        verdict = self.verdict()
        self.assertTrue(verdict.qualified, verdict)
        self.assertEqual(("fleet-one", d2, "qualification-pass"), (verdict.fleet_id, verdict.manifest_digest, verdict.qualification_id))
        status, state, _ = self.cli("fleet", "status")
        self.assertEqual((0, "ACTIVE", d2), (status, state["activation"], state["manifest_digest"]))
        status, listing, _ = self.cli("fleet", "list")
        (entry,) = listing["fleets"]
        self.assertEqual(("ACTIVE", d2, d2, 2), (entry["state"], entry["manifest_digest"], entry["active_manifest_digest"], entry["versions"]))

        # Now it is taken: a third manifest is refused with the stable code and the next free id; the first one still validates by digest.
        v3 = copy.deepcopy(v2)
        v3["payload"]["activation_policy"]["health_policy"]["max_latency_ms"] = 2000
        v3["payload_sha256"] = payload_sha256(v3["payload"])
        status, refused, _ = self.import_cli("v3.json", v3)
        self.assertEqual(1, status)
        self.assertEqual("FLEET_ID_TAKEN", refused["error"]["code"])
        self.assertEqual("Fleet 'fleet-one' is active and taken, so a different manifest cannot be imported under it. "
                         "Use the next free id 'fleet-one-001' (or deactivate 'fleet-one' first).", refused["error"]["message"])
        status, old, _ = self.cli("fleet", "status", "--fleet-id", "fleet-one", "--manifest-digest", d1)
        self.assertEqual((0, d1, "INACTIVE"), (status, old["manifest_digest"], old["activation"]))
        status, qstatus, _ = self.cli("qualification", "status", "--record-id", "qualification-fail")
        self.assertEqual((0, "UNAVAILABLE"), (status, qstatus["availability"]))
        status, qstatus, _ = self.cli("qualification", "status", "--record-id", "qualification-pass")
        self.assertEqual((0, "AVAILABLE"), (status, qstatus["availability"]))
        self.assertEqual(2, self.controller.db.query("SELECT COUNT(*) c FROM fleet_manifests")[0]["c"], "v1 and v2 are the only versions: the refused v3 recorded nothing")
        self.assertEqual([d1, d2], [row["payload_sha256"] for row in self.controller.db.query("SELECT payload_sha256 FROM fleet_manifests ORDER BY sequence_id")])
        self.assertEqual([d1, d2], self.controller.contract_ledger.replay_contract_ledger()["fleets"])


class CheckIdAndDraftTests(CliWorld):
    def activate_fleet(self) -> FleetManifest:
        manifest = self.activate({})
        return manifest

    def test_an_unused_id_is_available(self) -> None:
        status, result, _ = self.cli("fleet", "check-id", "workstation")
        self.assertEqual(0, status)
        self.assertEqual({"fleet_id": "workstation", "available": True, "state": "UNUSED", "versions": 0, "suggested_id": None}, {key: result[key] for key in result if key != "message"})
        self.assertIn("free", result["message"])

    def test_an_inactive_id_is_available_and_counts_its_versions(self) -> None:
        self.import_cli("a.json", fleet_variant("fleet-one", 0, base=self.fleet_payload()))
        self.import_cli("b.json", fleet_variant("fleet-one", GIB, base=self.fleet_payload()))
        status, result, _ = self.cli("fleet", "check-id", "fleet-one")
        self.assertEqual((0, True, "INACTIVE", 2, None), (status, result["available"], result["state"], result["versions"], result["suggested_id"]))
        self.assertIn("new version", result["message"])

    def test_the_active_id_is_taken_and_a_suggestion_is_named(self) -> None:
        self.activate_fleet()
        status, result, _ = self.cli("fleet", "check-id", "fleet-one")
        self.assertEqual((0, False, "ACTIVE", 1, "fleet-one-001"), (status, result["available"], result["state"], result["versions"], result["suggested_id"]))
        self.assertEqual("Fleet 'fleet-one' is active and taken, so a different manifest cannot be imported under it. Use the next free id 'fleet-one-001' (or deactivate 'fleet-one' first).",
                         result["message"])
        status, free, _ = self.cli("fleet", "check-id", "fleet-one-001")
        self.assertEqual((0, True, "UNUSED"), (status, free["available"], free["state"]))

    def test_an_invalid_id_is_refused_plainly_and_a_missing_database_is_not_created(self) -> None:
        status, error, _ = self.cli("fleet", "check-id", "Bad_ID")
        self.assertEqual((1, "FLEET_ID_INVALID"), (status, error["error"]["code"]))
        self.assertIn("lowercase letter", error["error"]["message"])
        bare = Path(self.temp.name) / "bare"
        fast_fixtures.copy_config(self.root / "config", bare / "config")
        status, result, _ = self.cli("fleet", "check-id", "workstation", root=bare)
        self.assertEqual((0, "UNUSED", True), (status, result["state"], result["available"]))
        self.assertFalse(Path(Settings.from_root(bare).database).exists(), "check-id never creates a database")

    def test_draft_warns_on_stderr_when_the_target_id_is_active_and_still_prints_the_draft(self) -> None:
        self.activate_fleet()
        status, envelope, err = self.cli("fleet", "draft", "--fleet-id", "fleet-one", "--deployment-profile-id", "profile-one", "--endpoint", ENDPOINT)
        self.assertEqual(0, status)
        self.assertEqual("fleet-one", envelope["object_id"])
        self.assertIn("note: Fleet 'fleet-one' is active and taken", err)
        self.assertIn("'fleet-one-001'", err)
        status, envelope, err = self.cli("fleet", "draft", "--fleet-id", "fleet-fresh", "--deployment-profile-id", "profile-one", "--endpoint", ENDPOINT)
        self.assertEqual(0, status)
        self.assertNotIn("is active and taken", err)

    def test_draft_needs_no_database(self) -> None:
        bare = Path(self.temp.name) / "bare-draft"
        fast_fixtures.copy_config(self.root / "config", bare / "config")
        status, envelope, err = self.cli("fleet", "draft", "--fleet-id", "workstation", "--deployment-profile-id", "profile-one", "--endpoint", ENDPOINT, root=bare)
        self.assertEqual(0, status)
        self.assertNotIn("is active and taken", err)

    def test_status_and_plan_activate_default_to_the_newest_and_accept_an_exact_digest(self) -> None:
        v1, v2 = fleet_variant("fleet-one", 0, base=self.fleet_payload()), fleet_variant("fleet-one", GIB, base=self.fleet_payload())
        d1, d2 = FleetManifest.from_object(v1).digest, FleetManifest.from_object(v2).digest
        self.import_cli("a.json", v1)
        self.import_cli("b.json", v2)
        for digest, qid in ((d1, "q1"), (d2, "q2")):
            self.controller.append_qualification_record(self.record(digest, qid=qid), actor=ACTOR, reason="fixture")
        status, newest, _ = self.cli("fleet", "plan-activate", "--fleet-id", "fleet-one")
        self.assertEqual((0, d2), (status, newest["manifest_digest"]))
        status, older, _ = self.cli("fleet", "plan-activate", "--fleet-id", "fleet-one", "--manifest-digest", d1)
        self.assertEqual((0, d1), (status, older["manifest_digest"]))
        status, state, _ = self.cli("fleet", "status", "--fleet-id", "fleet-one")
        self.assertEqual(d2, state["manifest_digest"])
        status, state, _ = self.cli("fleet", "status", "--fleet-id", "fleet-one", "--manifest-digest", d1)
        self.assertEqual(d1, state["manifest_digest"])
        status, bad, _ = self.cli("fleet", "status", "--fleet-id", "fleet-one", "--manifest-digest", "e" * 64)
        self.assertEqual(1, status)
        self.assertIn("digest is not exact", bad["error"]["message"])


if __name__ == "__main__":
    unittest.main()
