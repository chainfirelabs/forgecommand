"""ECO-D-252: the pane runtime records a neutral adapter id; its former id still reads as an alias; pages and terminal lines name the endpoint only.

The former id is never spelled here: it is ``runtime.omp.LEGACY_ALIASES[0]`` (before the change, the only id the module had).
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from dataclasses import replace

from forgecommand import benchmark_harness, end_check, qualification_gate as gate
from forgecommand.capacity import CapacityRefusal
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.queries import QueryService
from forgecommand.runtime import acp, omp
from tests import test_controller
from tests.test_qualified_dispatch import CAPABILITY as _FIXTURE_CAPABILITY, ENDPOINT, QualifiedWorld, setUpModule  # noqa: F401 - the module's scratch databases

LEGACY = getattr(omp, "LEGACY_ALIASES", (omp.RUNTIME_ADAPTER_ID,))[0]
NEUTRAL = "pane-omp"
LEGACY_CAPABILITY = f"{LEGACY}:{ENDPOINT}"
NEUTRAL_CAPABILITY = f"{NEUTRAL}:{ENDPOINT}"


class HelperTests(unittest.TestCase):
    def test_the_neutral_id_is_recorded_and_the_legacy_id_reads_as_it(self) -> None:
        self.assertEqual(NEUTRAL, omp.RUNTIME_ADAPTER_ID)
        self.assertEqual("omp-acp", acp.RUNTIME_ADAPTER_ID)
        self.assertEqual(NEUTRAL, omp.canonical_adapter_id(LEGACY))
        self.assertTrue(omp.adapter_ids_equal(LEGACY, NEUTRAL))
        self.assertFalse(omp.adapter_ids_equal(LEGACY, acp.RUNTIME_ADAPTER_ID))
        self.assertEqual(NEUTRAL_CAPABILITY, omp.canonical_capability_id(LEGACY_CAPABILITY))
        self.assertEqual(ENDPOINT, omp.capability_label(LEGACY_CAPABILITY))
        self.assertEqual(f"{ENDPOINT}@machine-one", omp.capability_label(f"{NEUTRAL}:{ENDPOINT}@machine-one"))

    def test_active_slots_are_summed_under_every_spelling_of_one_capability(self) -> None:
        """ECO-D-326 B: the claim-time count dispatch and the environment saga share (a released claim and another runtime's claim do not count)."""
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE capability_claims(capability_id TEXT, slots INTEGER, state TEXT)")
        rows = [(LEGACY_CAPABILITY, 1, "ACTIVE"), (NEUTRAL_CAPABILITY, 2, "ACTIVE"), (LEGACY_CAPABILITY, 4, "RELEASED"), (f"{acp.RUNTIME_ADAPTER_ID}:{ENDPOINT}", 8, "ACTIVE")]
        connection.executemany("INSERT INTO capability_claims VALUES(?,?,?)", rows)
        self.assertEqual(3, omp.active_capability_slots(connection, NEUTRAL_CAPABILITY))
        self.assertEqual(3, omp.active_capability_slots(connection, LEGACY_CAPABILITY))
        self.assertEqual(8, omp.active_capability_slots(connection, f"{acp.RUNTIME_ADAPTER_ID}:{ENDPOINT}"))

    def test_end_check_reads_the_endpoint_from_old_and_new_capability_ids(self) -> None:
        for capability in (LEGACY_CAPABILITY, NEUTRAL_CAPABILITY, f"{acp.RUNTIME_ADAPTER_ID}:{ENDPOINT}"):
            found = end_check._CAPABILITY.fullmatch(capability)  # noqa: SLF001 - the parse rule has no public entry point
            self.assertIsNotNone(found, capability)
            self.assertEqual(ENDPOINT, found.group(1))


class BenchmarkBindingTests(unittest.TestCase):
    """A benchmark subject qualified under the neutral id still owns an attempt whose claim was recorded under the older id."""

    def binding(self, claimed: str, qualified: str) -> dict:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE capability_claims(attempt_id TEXT, capability_id TEXT, machine_id TEXT)")
        connection.execute("CREATE TABLE benchmark_subjects(subject_id TEXT, profile_type TEXT, assistant_adapter_id TEXT, runtime_adapter_id TEXT, machine_id TEXT)")
        connection.execute("CREATE TABLE runtime_adapter_profiles(runtime_adapter_id TEXT, payload_json TEXT)")
        connection.execute("INSERT INTO capability_claims VALUES('attempt-1',?,NULL)", (claimed,))
        connection.execute("INSERT INTO benchmark_subjects VALUES('subject-1','RUNTIME',NULL,'runtime-1',?)", (benchmark_harness.LOCAL_MACHINE_ID,))
        connection.execute("INSERT INTO runtime_adapter_profiles VALUES('runtime-1',?)", (json.dumps({"qualification_binding": {"capability_id": qualified}}),))
        return benchmark_harness.BenchmarkHarness._attempt_binding(connection, "attempt-1", "subject-1")  # noqa: SLF001 - the binding check is only reachable through a full trial

    def test_an_old_prefix_claim_binds_to_a_new_prefix_subject(self) -> None:
        self.assertEqual(LEGACY_CAPABILITY, self.binding(LEGACY_CAPABILITY, NEUTRAL_CAPABILITY)["attempt_capability_id"])
        self.assertEqual(NEUTRAL_CAPABILITY, self.binding(NEUTRAL_CAPABILITY, LEGACY_CAPABILITY)["attempt_capability_id"])

    def test_another_runtimes_claim_is_still_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "ran on capability"):
            self.binding(f"{acp.RUNTIME_ADAPTER_ID}:{ENDPOINT}", NEUTRAL_CAPABILITY)


class AliasWorldTests(QualifiedWorld):
    def test_a_new_install_records_the_neutral_capability_id(self) -> None:
        self.assertEqual(NEUTRAL_CAPABILITY, gate.dispatch_capability_id(self.controller.settings, ENDPOINT))
        acp_settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.assertEqual(f"{acp.RUNTIME_ADAPTER_ID}:{ENDPOINT}", gate.dispatch_capability_id(acp_settings, ENDPOINT))
        self.controller.refresh_capabilities()
        ids = {row["capability_id"]: row["runtime_adapter"] for row in self.controller.db.query("SELECT capability_id,runtime_adapter FROM worker_capabilities")}
        self.assertEqual(NEUTRAL, ids.get(NEUTRAL_CAPABILITY))
        self.assertNotIn(LEGACY_CAPABILITY, ids)

    def test_an_old_capability_id_still_qualifies_the_same(self) -> None:
        self.activate({})
        old, new = self.verdict(capability=LEGACY_CAPABILITY), self.verdict(capability=NEUTRAL_CAPABILITY)
        self.assertTrue(old.qualified, old.reason_code)
        self.assertEqual((old.qualified, old.reason_code, old.qualification_id), (new.qualified, new.reason_code, new.qualification_id))

    def test_an_old_local_capability_row_is_retired_by_the_next_refresh(self) -> None:
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            row = dict(connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (NEUTRAL_CAPABILITY,)).fetchone())
            row.update(capability_id=LEGACY_CAPABILITY, runtime_adapter=LEGACY)
            connection.execute(f"INSERT INTO worker_capabilities({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
        self.controller.refresh_capabilities()
        old = self.controller.db.query("SELECT availability,dispatchable FROM worker_capabilities WHERE capability_id=?", (LEGACY_CAPABILITY,))[0]
        self.assertEqual(("UNAVAILABLE", 0), (old["availability"], int(old["dispatchable"])))

    def test_no_refusal_reason_or_operator_line_shows_the_legacy_or_neutral_prefix(self) -> None:
        refusal = self.refused()
        recorded = self.controller.db.query("SELECT details_json,reason FROM audit_events WHERE task_id='D' AND event_type='DISPATCH_DEFERRED'")
        details = json.loads(recorded[0]["details_json"])
        texts = {"refusal": str(refusal), "short": refusal.short_reason(), "recorded": details["reason"], "audit reason": str(recorded[0]["reason"] or ""),
                 "task item": json.dumps(self.operator_item("task:D")), "health item": json.dumps(self.operator_item("health:qualification"))}
        for label, text in texts.items():
            self.assertNotIn(LEGACY, text, label)
            self.assertNotIn(f"{NEUTRAL}:", text, label)
        self.assertIn(ENDPOINT, texts["refusal"])
        self.assertIn(ENDPOINT, texts["recorded"])


class LegacyClaimSlotTests(QualifiedWorld):
    """ECO-D-326 B: work claimed under the former spelling before an upgrade counts against the neutral id's slot_count."""

    dispatch_run_owned = test_controller.ControllerTests.dispatch_run_owned   # a planned step, which claims a capability slot

    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["restricted_parallelism"] = False      # so only the capability's slot_count can refuse the second step

    def test_a_claim_stored_under_the_legacy_spelling_fills_the_neutral_ids_slots(self) -> None:
        self.activate({})
        first = self.dispatch_run_owned(task_id="claimed-before-upgrade", path="first.txt")
        self.assertIsNotNone(first["capacity_claim_id"], "a planned step claims a capability slot")
        with self.controller.db.transaction() as connection:      # the row the claim was made against before the upgrade, then the claim under that spelling
            row = dict(connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (NEUTRAL_CAPABILITY,)).fetchone())
            row.update(capability_id=LEGACY_CAPABILITY, runtime_adapter=LEGACY, availability="UNAVAILABLE", dispatchable=0)
            connection.execute(f"INSERT INTO worker_capabilities({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
            connection.execute("UPDATE capability_claims SET capability_id=? WHERE attempt_id=?", (LEGACY_CAPABILITY, first["attempt_id"]))
        slots = self.controller.db.query("SELECT slot_count FROM worker_capabilities WHERE capability_id=?", (NEUTRAL_CAPABILITY,))[0]["slot_count"]
        self.assertEqual(1, int(slots), "the fixture endpoint has one slot, which the legacy-spelled claim holds")
        with self.assertRaises(ConductorError) as caught:
            self.dispatch_run_owned(task_id="claimed-after-upgrade", path="second.txt")
        self.assertNotIsInstance(caught.exception, CapacityRefusal, str(caught.exception))      # the capability's own slots refused it, not a policy pool
        active = [row["capability_id"] for row in self.controller.db.query("SELECT capability_id FROM capability_claims WHERE state='ACTIVE'")]
        self.assertEqual([LEGACY_CAPABILITY], active)
        shown = {row["capability_id"]: row for row in QueryService(self.controller.db.path).project("dashboard")["data"]["capabilities"]}
        self.assertEqual(1, shown[NEUTRAL_CAPABILITY]["used_slots"], "the page shows the slot the legacy-spelled claim holds")


if __name__ == "__main__":
    unittest.main()
