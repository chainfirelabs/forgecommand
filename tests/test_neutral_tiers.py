"""Stage 16e (D-026): neutral capability tiers (basic < standard < advanced) and active-Fleet model-server health.

The three old tier names are read-only aliases for the immutable records that already contain them.  Nothing here touches a live root: every
database and root is a temporary directory.
"""
from __future__ import annotations

import copy
import io
import json
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, database as database_module
from forgecommand.capabilities import (
    LEGACY_TIER_ALIASES, TIER_ORDER, CapabilityRequirement, WorkerCapability, is_known_tier, normalize_requirement_tier, normalize_tier, select_capability,
    tier_in, tier_rank,
)
from forgecommand.config import InferenceEndpoint
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, reset_verification_cache
from forgecommand.doctor import host_facts
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256, qualification_availability, validate_qualification_binding
from forgecommand.errors import ConfigurationError
from forgecommand.operator_state import status_summary
from forgecommand.orchestration import minimum_tier_for
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.schema_downgrade import drop_schema45_objects
from tests.test_capabilities import NOW, capability, requirement
from tests.test_environment_contracts import fleet_body, qualification_body
from tests.test_qualified_dispatch import CAPABILITY, ENDPOINT, QualifiedWorld
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID

OLD = {"luna": "basic", "sol": "standard", "terra": "advanced"}
NEW = ("basic", "standard", "advanced")
LEGACY_WORD = re.compile(r"(?<![A-Za-z0-9-])(luna|sol|terra)(?![A-Za-z0-9-])")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


# ------------------------------------------------------------------------------------------------ the normaliser
class NormaliserTests(unittest.TestCase):
    def test_new_and_legacy_names_are_accepted_and_read_as_the_new_name(self) -> None:
        for name in NEW:
            self.assertEqual(name, normalize_tier(name))
            self.assertTrue(is_known_tier(name))
        for old, new in OLD.items():
            self.assertEqual(new, normalize_tier(old))
            self.assertTrue(is_known_tier(old))
        self.assertEqual(OLD, LEGACY_TIER_ALIASES)
        self.assertEqual({"basic": 0, "standard": 1, "advanced": 2}, TIER_ORDER)

    def test_unknown_and_non_string_tiers_are_refused(self) -> None:
        for value in ("platinum", "", "BASIC", " basic", None, 2, ["basic"], b"basic", True):
            with self.subTest(value=value):
                self.assertFalse(is_known_tier(value))
                with self.assertRaisesRegex(ConfigurationError, "basic, standard or advanced"):
                    normalize_tier(value)
                with self.assertRaises(ConfigurationError):
                    tier_rank(value)
        self.assertFalse(tier_in("platinum", NEW))

    def test_tier_comparison_is_by_rank_under_either_spelling(self) -> None:
        for low, high in (("luna", "sol"), ("sol", "terra"), ("basic", "standard"), ("standard", "advanced"), ("luna", "advanced"), ("basic", "terra")):
            self.assertLess(tier_rank(low), tier_rank(high))
        self.assertTrue(tier_in("sol", ("standard", "advanced")))
        self.assertTrue(tier_in("advanced", ("sol", "terra")))
        self.assertFalse(tier_in("luna", ("standard", "advanced")))

    def test_a_stored_requirement_is_compared_by_name_without_changing_its_bytes(self) -> None:
        stored = {"repository_id": "r", "model_role": "implementation", "required_tools": ["acp"], "minimum_context": 1, "risk_class": "LOW", "slots": 1, "minimum_tier": "luna"}
        before = json.dumps(stored, sort_keys=True)
        self.assertEqual("basic", normalize_requirement_tier(stored)["minimum_tier"])
        self.assertEqual(before, json.dumps(stored, sort_keys=True))
        self.assertEqual("platinum", normalize_requirement_tier({**stored, "minimum_tier": "platinum"})["minimum_tier"])  # unknown stays unknown, so a comparison fails

    def test_the_controller_chooses_new_names_only(self) -> None:
        self.assertEqual("advanced", minimum_tier_for("bounded-repair", "implementation"))
        self.assertEqual("standard", minimum_tier_for("analysis", "planning"))
        self.assertEqual("basic", minimum_tier_for("implementation", "implementation"))
        self.assertEqual("basic", requirement().minimum_tier)
        self.assertEqual("advanced", capability("x").capability_tier)


# ------------------------------------------------------------------------------------------------ scheduling
class SchedulerOrderingTests(unittest.TestCase):
    def pool(self, names):
        low, mid, high = names
        return [capability("low", capability_tier=low, cost_rank=1), capability("mid", capability_tier=mid, cost_rank=2), capability("high", capability_tier=high, cost_rank=3)]

    def test_selection_and_exclusions_are_the_same_under_both_spellings(self) -> None:
        for minimum in ("basic", "standard", "advanced"):
            outcomes = []
            for pool_names, minimum_name in ((NEW, minimum), (tuple(OLD), next(old for old, new in OLD.items() if new == minimum)), (NEW, next(old for old, new in OLD.items() if new == minimum)),
                                             (tuple(OLD), minimum)):
                selection = select_capability(self.pool(pool_names), requirement(minimum_tier=minimum_name), now=NOW)
                outcomes.append((selection.selected.capability_id if selection.selected else None, selection.exclusions))
            self.assertEqual(1, len({repr(item) for item in outcomes}), (minimum, outcomes))
        self.assertEqual("low", select_capability(self.pool(NEW), requirement(minimum_tier="luna"), now=NOW).selected.capability_id)
        self.assertEqual("mid", select_capability(self.pool(tuple(OLD)), requirement(minimum_tier="standard"), now=NOW).selected.capability_id)
        self.assertEqual("high", select_capability(self.pool(NEW), requirement(minimum_tier="terra"), now=NOW).selected.capability_id)

    def test_a_capability_and_a_requirement_are_held_by_the_new_name(self) -> None:
        self.assertEqual("advanced", capability("x", capability_tier="terra").capability_tier)
        self.assertEqual("standard", requirement(minimum_tier="sol").minimum_tier)
        self.assertEqual("standard", CapabilityRequirement.from_body({**requirement(minimum_tier="sol").to_object()}).minimum_tier)
        self.assertEqual("standard", requirement(minimum_tier="sol").to_object()["minimum_tier"])

    def test_an_unknown_tier_fails_closed(self) -> None:
        selection = select_capability([capability("x")], requirement(minimum_tier="platinum"), now=NOW)
        self.assertIsNone(selection.selected)
        self.assertEqual(("unknown_required_tier",), selection.exclusions["x"])
        with self.assertRaisesRegex(ConfigurationError, "unknown capability tier"):
            select_capability([capability("x", capability_tier="platinum")], requirement(), now=NOW)


# ------------------------------------------------------------------------------------------------ manifests and records
def with_tier(body: dict, tier: str) -> dict:
    result = copy.deepcopy(body)
    holder = result["payload"]["endpoints"][0] if "endpoints" in result["payload"] else result["payload"]
    holder["tier"] = tier
    result["payload_sha256"] = payload_sha256(result["payload"])
    return result


class ContractSpellingTests(unittest.TestCase):
    NOW_UTC = datetime(2026, 9, 24, 13, tzinfo=UTC)

    def pair(self, fleet_tier: str, record_tier: str):
        fleet = FleetManifest.from_object(with_tier(fleet_body(), fleet_tier))
        record = QualificationRecord.from_object(with_tier(qualification_body(fleet.digest), record_tier))
        return fleet, record

    def test_a_manifest_and_a_record_match_whichever_spelling_each_was_written_with(self) -> None:
        for fleet_tier, record_tier in (("terra", "terra"), ("advanced", "advanced"), ("terra", "advanced"), ("advanced", "terra")):
            with self.subTest(fleet=fleet_tier, record=record_tier):
                fleet, record = self.pair(fleet_tier, record_tier)
                validate_qualification_binding(record, fleet)
                self.assertEqual("AVAILABLE", qualification_availability(record, fleet, [], now=self.NOW_UTC))

    def test_different_tiers_still_do_not_match_and_unknown_tiers_are_refused(self) -> None:
        fleet, record = self.pair("advanced", "standard")
        with self.assertRaisesRegex(ConfigurationError, "does not exactly match"):
            validate_qualification_binding(record, fleet)
        self.assertEqual("UNAVAILABLE", qualification_availability(record, fleet, [], now=self.NOW_UTC))
        with self.assertRaisesRegex(ConfigurationError, "tier"):
            FleetManifest.from_object(with_tier(fleet_body(), "platinum"))
        with self.assertRaisesRegex(ConfigurationError, "QualificationRecord|schema|invalid"):
            QualificationRecord.from_object(with_tier(qualification_body(), "platinum"))

    def test_storing_an_old_manifest_keeps_its_bytes_and_digest(self) -> None:
        legacy = with_tier(fleet_body(), "terra")
        manifest = FleetManifest.from_object(legacy)
        self.assertEqual(legacy["payload_sha256"], manifest.digest)
        self.assertEqual("terra", manifest.envelope.payload["endpoints"][0]["tier"])  # immutable evidence is never rewritten

    def test_the_shipped_examples_use_the_new_names_and_stay_valid(self) -> None:
        root = Path(__file__).parents[1]
        for base in (root / "examples" / "v1", root / "src" / "forgecommand" / "contracts" / "v1"):
            fleet = FleetManifest.from_object(json.loads((base / "fleet-manifest.json").read_text(encoding="utf-8")))
            record = QualificationRecord.from_object(json.loads((base / "qualification-record.json").read_text(encoding="utf-8")))
            self.assertEqual("advanced", fleet.envelope.payload["endpoints"][0]["tier"])
            self.assertEqual("advanced", record.envelope.payload["tier"])
            self.assertEqual("AVAILABLE", qualification_availability(record, fleet, [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)))


class ConfigurationTierTests(unittest.TestCase):
    def endpoint(self, tier: str) -> InferenceEndpoint:
        return InferenceEndpoint(
            endpoint_id="e", url="http://127.0.0.1:1", harness="h", model_identity="m/m", served_model_id="m", model_roles=("implementation",), context_capacity=4096,
            supports_developer_role=None, supports_multiple_system_messages=None, max_output_tokens=None, slots=1, capability_tier=tier, cost_rank=1, max_risk="LOW",
            optional=False, schema_version="1.0", provider=None, build=None, catalog_digest=None, config_digest=None, harness_digest=None, resource_profile=None)

    def test_a_legacy_value_is_held_by_the_new_name_and_remembered_for_the_doctor(self) -> None:
        for old, new in OLD.items():
            endpoint = self.endpoint(old)
            endpoint.validate()
            self.assertEqual((new, old), (endpoint.capability_tier, endpoint.declared_tier))
        for new in NEW:
            endpoint = self.endpoint(new)
            endpoint.validate()
            self.assertEqual((new, None), (endpoint.capability_tier, endpoint.declared_tier))

    def test_an_unknown_value_is_refused_in_plain_words(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "capability_tier is unsupported; use basic, standard or advanced"):
            self.endpoint("platinum").validate()

    def test_the_shipped_configuration_uses_only_the_new_names(self) -> None:
        root = Path(__file__).parents[1] / "examples" / "config"
        for name in ("controller.json", "deployment-profiles/beta-2.0-local.json"):
            for tier in re.findall(r'"capability_tier":\s*"([^"]+)"', (root / name).read_text(encoding="utf-8")):
                self.assertIn(tier, NEW, name)


# ------------------------------------------------------------------------------------------------ a live-shaped world
class TierWorld(QualifiedWorld):
    """Dispatch through the real qualification gate with the Fleet, the record and ``controller.json`` each spelled as chosen."""

    fleet_tier = "terra"
    record_tier = "terra"
    config_tier = "advanced"

    def build_controller(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["capability_tier"] = self.config_tier
        path.write_text(json.dumps(body), encoding="utf-8")
        super().build_controller()

    def fleet_payload(self) -> dict:
        return with_tier(super().fleet_payload(), self.fleet_tier)

    def record(self, manifest_digest: str, **options):
        original = super().record(manifest_digest, **options)
        body = with_tier({"payload": dict(original.envelope.payload)}, self.record_tier)
        envelope = {"schema_version": "1.0", "object_id": original.envelope.object_id, "payload": body["payload"], "payload_sha256": body["payload_sha256"]}
        return QualificationRecord.from_object(envelope)


class _SpellingCases:
    def test_the_fleet_activates_and_qualifies_and_dispatch_proceeds(self) -> None:
        self.activate({"expires": self.now + timedelta(days=30)})
        verdict = self.verdict()
        self.assertTrue(verdict.qualified, verdict)
        endpoint = next(item for item in self.controller.settings.inference_endpoints if item.endpoint_id == ENDPOINT)
        self.assertEqual(OLD.get(self.config_tier, self.config_tier), endpoint.capability_tier)
        receipt = self.dispatch()
        self.assertEqual("QUALIFIED", self.row(receipt["attempt_id"])["status"])

    def test_the_stored_manifest_and_record_keep_the_spelling_they_were_written_with(self) -> None:
        manifest = self.activate({"expires": self.now + timedelta(days=30)})
        stored = json.loads(self.controller.db.query("SELECT payload_json FROM fleet_manifests WHERE payload_sha256=?", (manifest.digest,))[0]["payload_json"])
        self.assertEqual(self.fleet_tier, stored["endpoints"][0]["tier"])
        record = json.loads(self.controller.db.query("SELECT payload_json FROM qualification_records WHERE qualification_id='qualification-1'")[0]["payload_json"])
        self.assertEqual(self.record_tier, record["tier"])

    def test_nothing_displayed_names_a_legacy_tier(self) -> None:
        self.activate({"expires": self.now + timedelta(days=30)})
        data = QueryService(self.controller.db.path).project("fleet", limit=50, offset=0)["data"]
        shown = json.dumps(data)
        self.assertEqual([], LEGACY_WORD.findall(shown), shown)
        self.assertEqual("advanced", data["activation_head"]["endpoints"][0]["tier"])
        self.controller.refresh_capabilities()
        self.assertEqual("advanced", self.controller.db.query("SELECT capability_tier FROM worker_capabilities WHERE capability_id=?", (CAPABILITY,))[0]["capability_tier"])
        for command in (["capabilities"], ["status"], ["fleet", "status"], ["fleet", "list"]):
            output = io.StringIO()
            with redirect_stdout(output), patch.dict("os.environ", {"FORGECOMMAND_OUTPUT": "json"}):
                cli.main(["--root", str(self.root), *command])
            self.assertEqual([], LEGACY_WORD.findall(output.getvalue()), (command, output.getvalue()))
            if command == ["capabilities"]:
                self.assertIn("advanced", output.getvalue())


class LegacyFleetNewConfigTests(_SpellingCases, TierWorld):
    fleet_tier, record_tier, config_tier = "terra", "terra", "advanced"


class NewFleetLegacyConfigTests(_SpellingCases, TierWorld):
    fleet_tier, record_tier, config_tier = "advanced", "advanced", "terra"


class MixedFleetAndRecordTests(_SpellingCases, TierWorld):
    fleet_tier, record_tier, config_tier = "terra", "advanced", "advanced"


class NewEverywhereTests(_SpellingCases, TierWorld):
    fleet_tier, record_tier, config_tier = "advanced", "advanced", "advanced"


class DraftedManifestTests(TierWorld):
    config_tier = "terra"

    def test_a_drafted_manifest_and_a_qualification_run_write_the_new_name_even_from_an_old_configuration(self) -> None:
        from forgecommand import qualification_run as run
        envelope, _notes = run.draft_fleet_manifest(self.controller.settings, fleet_id="fleet-draft", deployment_profile_id="profile-draft", endpoint_ids=[ENDPOINT])
        self.assertEqual("advanced", envelope["payload"]["endpoints"][0]["tier"])
        self.assertEqual([], LEGACY_WORD.findall(json.dumps(envelope)))


class DoctorLegacyNoteTests(TierWorld):
    config_tier = "terra"

    def checks(self) -> dict:
        from forgecommand.doctor import run_doctor
        return {item["check_id"]: item for item in run_doctor(self.controller)["checks"]}

    def test_an_old_tier_in_controller_json_gets_a_plain_english_note_and_no_failure(self) -> None:
        item = self.checks()["config.tier_names"]
        self.assertEqual("HEALTHY", item["status"])
        self.assertIn(f"endpoint {ENDPOINT}: tier 'terra' is the old name for 'advanced'", item["reason"])
        self.assertIn("keep working", item["reason"])
        self.assertIn("basic, standard and advanced", item["reason"])
        self.assertIn("nothing needs requalifying", item["remediation"])
        self.assertIn(f"forgecommand --root {self.root} setup setting capability_tier --endpoint {ENDPOINT} --set advanced", item["remediation"])

    def test_current_names_get_no_note(self) -> None:
        body = json.loads((self.root / "config" / "controller.json").read_text(encoding="utf-8"))
        for endpoint in body["inference_endpoints"]["endpoints"]:
            endpoint["capability_tier"] = {"terra": "advanced", "sol": "standard", "luna": "basic"}.get(endpoint["capability_tier"], endpoint["capability_tier"])
        (self.root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
        self.build_controller_without_rewrite()
        self.assertNotIn("config.tier_names", self.checks())

    def build_controller_without_rewrite(self) -> None:
        from forgecommand.controller import Controller
        self.controller = Controller.from_root(self.root)


# ------------------------------------------------------------------------------------------------ migration 044
class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def seed(self, tiers: dict[str, str]) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            for index, (name, tier) in enumerate(tiers.items()):
                connection.execute(
                    "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,"
                    "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json,capability_tier,machine_id) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, "1.0", "omp-acp", "local/" + name, "[]", "AVAILABLE", 1, 2, "[]", "[]", "LOW", 0, index, "2026-10-08T10:00:00+00:00", "2026-10-08T10:05:00+00:00", "{}", tier, "local"))
            connection.commit()

    def downgrade_to_43(self) -> None:
        """Rebuild the registry as schema 43 had it (default 'terra', no CHECK) with the rows as they are, then mark the database schema 43."""
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='worker_capabilities'").fetchone()[0]
            old = sql.replace("DEFAULT 'advanced' CHECK(capability_tier IN ('basic','standard','advanced','luna','sol','terra'))", "DEFAULT 'terra'").replace("worker_capabilities", "worker_capabilities_old", 1)
            connection.execute(old)
            connection.execute("INSERT INTO worker_capabilities_old SELECT * FROM worker_capabilities")
            connection.execute("DROP TABLE worker_capabilities")
            connection.execute("ALTER TABLE worker_capabilities_old RENAME TO worker_capabilities")
            connection.execute("CREATE INDEX worker_capabilities_available_idx ON worker_capabilities(availability, dispatchable, stale_after)")
            drop_schema45_objects(connection)  # a schema-43 file has neither the requalification job record nor token scope grants
            connection.execute("PRAGMA user_version=43")
            connection.commit()
        reset_verification_cache()

    def rows(self) -> dict[str, tuple]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0]: tuple(row) for row in connection.execute("SELECT * FROM worker_capabilities ORDER BY capability_id")}

    def test_the_schema_version_and_pinned_digest_cover_migration_044(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 44)
        self.assertIn(44, database_module.MIGRATION_DIGESTS)
        self.assertIn(44, database_module.MIGRATION_STEPS)

    def test_an_old_database_is_upgraded_rows_are_renamed_everything_else_is_copied(self) -> None:
        self.seed({"cap-low": "luna", "cap-mid": "sol", "cap-high": "terra", "cap-new": "basic"})
        self.downgrade_to_43()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertIn("DEFAULT 'terra'", connection.execute("SELECT sql FROM sqlite_master WHERE name='worker_capabilities'").fetchone()[0])
        before = self.rows()
        Database(self.path).migrate()
        after = self.rows()
        self.assertEqual({"cap-low": "basic", "cap-mid": "standard", "cap-high": "advanced", "cap-new": "basic"}, {key: row[19] for key, row in after.items()})
        for key in before:  # every other column is byte-for-byte the same
            self.assertEqual(before[key][:19] + before[key][20:], after[key][:19] + after[key][20:], key)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
            column = next(row for row in connection.execute("PRAGMA table_info(worker_capabilities)") if row[1] == "capability_tier")
            self.assertEqual("'advanced'", column[4])
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(
                "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,"
                "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) VALUES('d','1.0','a','m','[]','AVAILABLE',1,1,'[]','[]','LOW',0,0,'t','t','{}')")
            self.assertEqual("advanced", connection.execute("SELECT capability_tier FROM worker_capabilities WHERE capability_id='d'").fetchone()[0])
            for accepted in ("basic", "standard", "advanced", "luna", "sol", "terra"):  # an older writer or restored backup is never refused
                connection.execute("UPDATE worker_capabilities SET capability_tier=? WHERE capability_id='d'", (accepted,))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE worker_capabilities SET capability_tier='platinum' WHERE capability_id='d'")
        again = Database(self.path)
        again.migrate()  # idempotent
        self.assertEqual({"cap-low": "basic", "cap-mid": "standard", "cap-high": "advanced", "cap-new": "basic"}, {key: row[19] for key, row in self.rows().items() if key != "d"})

    def test_references_to_the_registry_keep_resolving(self) -> None:
        self.seed({"cap-a": "terra"})
        with closing(sqlite3.connect(self.path)) as connection:
            for table in ("plan_nodes", "capability_claims"):
                self.assertIn("REFERENCES worker_capabilities(capability_id)", connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()[0])
        self.downgrade_to_43()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_a_failing_verifier_leaves_schema_43_and_the_original_table(self) -> None:
        self.seed({"cap-a": "luna"})
        self.downgrade_to_43()
        before = self.rows()
        with patch.object(Database, "_verify_neutral_capability_tiers_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-44 immutable ledger migration failed.*injected verifier failure"):
                Database(self.path).migrate()
        self.assertEqual(before, self.rows())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(43, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_an_unknown_tier_value_stops_the_upgrade_instead_of_being_guessed(self) -> None:
        self.seed({"cap-a": "luna"})
        self.downgrade_to_43()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("UPDATE worker_capabilities SET capability_tier='platinum'")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(43, connection.execute("PRAGMA user_version").fetchone()[0])


# ------------------------------------------------------------------------------------------------ health scoped to the active Fleet
class ActiveFleetHealthTests(TierWorld):
    fleet_tier = "advanced"
    record_tier = "advanced"

    def servers(self, **readiness: str) -> list[dict]:
        return [{"capability_id": name, "model_identity": "local/" + name, "readiness": state, "last_check": "2026-10-08T10:00:00+00:00"} for name, state in readiness.items()]

    def summary_row(self, servers: list[dict]) -> dict:
        from forgecommand.database import read_only_connection
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            data = status_summary(connection, self.controller.settings, host=host_facts(self.root), servers=servers, listener=None,
                                  controller={"version": "t", "schema": CURRENT_SCHEMA_VERSION, "rollout_mode": "SHADOW", "integrity": "ok"})
        return next(row for row in data["rows"] if row["area"] == "model_servers")

    def test_with_no_active_fleet_every_server_is_counted_and_the_row_says_so(self) -> None:
        row = self.summary_row(self.servers(**{"cap-a": "AVAILABLE", "cap-b": "UNAVAILABLE"}))
        self.assertEqual("DEGRADED", row["state"])
        self.assertIn("Only 1 of 2 model server(s) answered", row["sentence"])
        self.assertIn("There is no active Fleet", row["sentence"])
        self.assertIsNone(row["facts"]["active_fleet"])
        self.assertEqual([], row["facts"]["not_in_active_fleet"])
        self.assertEqual(2, len(row["facts"]["servers"]))
        empty = self.summary_row([])
        self.assertEqual("UNKNOWN", empty["state"])
        self.assertIn("There is no active Fleet", empty["sentence"])

    def test_only_the_active_fleets_endpoints_decide_the_level(self) -> None:
        self.activate({"expires": self.now + timedelta(days=30)})
        servers = self.servers(**{"capability-one": "AVAILABLE", "llama-extra": "UNAVAILABLE", "llama-other": "STALE"})
        row = self.summary_row(servers)
        self.assertEqual(("HEALTHY", "ok"), (row["state"], row["level"]))
        self.assertIn("1 of 1 model server(s) answered", row["sentence"])
        self.assertIn("active Fleet (fleet-one)", row["sentence"])
        self.assertIn("2 other configured model server(s) are not in the active Fleet", row["sentence"])
        self.assertEqual(["capability-one"], [item["capability_id"] for item in row["facts"]["servers"]])
        self.assertEqual(["llama-extra", "llama-other"], [item["capability_id"] for item in row["facts"]["not_in_active_fleet"]])
        self.assertEqual("fleet-one", row["facts"]["active_fleet"])
        # An unhealthy Fleet endpoint still counts, whatever the others do.
        down = self.summary_row(self.servers(**{"capability-one": "UNAVAILABLE", "llama-extra": "AVAILABLE"}))
        self.assertEqual("BLOCKED", down["state"])
        self.assertEqual(["llama-extra"], [item["capability_id"] for item in down["facts"]["not_in_active_fleet"]])

    def test_a_worker_capability_belongs_to_the_fleet_by_its_endpoint_id(self) -> None:
        """Production worker capabilities are ``adapter:endpoint`` while a drafted Fleet names the endpoint itself."""
        self.activate({"expires": self.now + timedelta(days=30)})
        servers = [{"capability_id": CAPABILITY, "endpoint_id": ENDPOINT, "model_identity": "local/a", "readiness": "AVAILABLE", "last_check": "t"},
                   {"capability_id": "omp-acp:qwen35-9b", "endpoint_id": "qwen35-9b", "model_identity": "local/b", "readiness": "UNAVAILABLE", "last_check": "t"}]
        row = self.summary_row(servers)
        self.assertEqual("HEALTHY", row["state"])
        self.assertEqual([CAPABILITY], [item["capability_id"] for item in row["facts"]["servers"]])
        self.assertEqual(["omp-acp:qwen35-9b"], [item["capability_id"] for item in row["facts"]["not_in_active_fleet"]])

    def test_the_route_hides_unconfigured_servers_and_scopes_the_rest(self) -> None:
        self.activate({"expires": self.now + timedelta(days=30)})
        prefix = "omp-acp" if self.controller.settings.omp_execution_transport == "acp" else PANE_ADAPTER_ID
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_capabilities SELECT 'omp-acp:gone',schema_version,runtime_adapter,model_identity,model_roles_json,'UNAVAILABLE',0,slot_count,context_capacity,"
                               "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier,machine_id "
                               "FROM worker_capabilities LIMIT 1")
        def provider():
            return self.controller.settings
        data = QueryService(self.controller.db.path, settings_provider=provider).project("health-summary", limit=50, offset=0)["data"]
        row = next(item for item in data["rows"] if item["area"] == "model_servers")
        shown = [item["capability_id"] for item in row["facts"]["servers"] + row["facts"]["not_in_active_fleet"]]
        self.assertNotIn("omp-acp:gone", shown)
        self.assertIn(f"{prefix}:{ENDPOINT}", shown)
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM worker_capabilities WHERE capability_id='omp-acp:gone'")))


    def test_a_fleet_with_no_recorded_check_is_unknown_even_if_others_are_healthy(self) -> None:
        self.activate({"expires": self.now + timedelta(days=30)})
        row = self.summary_row(self.servers(**{"llama-extra": "AVAILABLE"}))
        self.assertEqual("UNKNOWN", row["state"])
        self.assertIn("active Fleet (fleet-one)", row["sentence"])
        self.assertEqual(["llama-extra"], [item["capability_id"] for item in row["facts"]["not_in_active_fleet"]])


if __name__ == "__main__":
    unittest.main()
