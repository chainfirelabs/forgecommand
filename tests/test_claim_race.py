"""Claim-time capacity checks when a competing claim lands after selection (ECO-D-326 B).

Selection counts ACTIVE claims by the canonical capability id, but that count is only advice: the claim transaction counts again.
These tests let selection see a free slot, then place a competing ACTIVE claim before the claim transaction runs, under either
spelling of the pane runtime's id.  The former id is never spelled here: it is ``runtime.omp.LEGACY_ALIASES[0]``.
"""
from __future__ import annotations

import sqlite3
import unittest
from dataclasses import replace
from operator import attrgetter
from unittest import mock

from forgecommand.capacity import CapacityRefusal
from forgecommand.errors import ConductorError
from forgecommand.runtime import acp, omp
from tests import test_controller
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.test_qualified_dispatch import ENDPOINT, QualifiedWorld, setUpModule  # noqa: F401 - the module's scratch databases

LEGACY = omp.LEGACY_ALIASES[0]
NEUTRAL = omp.RUNTIME_ADAPTER_ID
ACP_CAPABILITY = f"{acp.RUNTIME_ADAPTER_ID}:endpoint-one"      # the environment fixture's one endpoint, on the runtime the environment step uses
WRITE_TABLES = ("attempts", "leases", "workers", "worktrees", "branches", "runtime_runs", "capability_claims", "environment_attempt_bindings")


def seam(test: unittest.TestCase, target: object, name: str, make_replacement) -> None:
    """Swap one method of ``target`` for the rest of the test; ``make_replacement`` gets the original method and returns the new one."""
    patcher = mock.patch.object(target, name, make_replacement(attrgetter(name)(target)))
    patcher.start()
    test.addCleanup(patcher.stop)


class DispatchClaimRaceTests(QualifiedWorld):
    """dispatch.py: the claim transaction refuses a slot that a competing claim took after selection."""

    dispatch_run_owned = test_controller.ControllerTests.dispatch_run_owned   # a planned step, which claims a capability slot

    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["restricted_parallelism"] = False      # so only the capability's slot_count can refuse the second step

    def race(self, spelling: str, *, released_at_selection: bool = True) -> list[tuple[str | None, int | None]]:
        neutral_capability = f"{NEUTRAL}:{ENDPOINT}"
        competing_capability = f"{spelling}:{ENDPOINT}"
        self.activate({})
        holder = self.dispatch_run_owned(task_id="competing-holder", path="first.txt")
        self.assertIsNotNone(holder["capacity_claim_id"], "a planned step claims a capability slot")
        with self.controller.db.transaction() as connection:
            if competing_capability != neutral_capability:      # the row the competing claim was made against before the upgrade
                row = dict(connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (neutral_capability,)).fetchone())
                row.update(capability_id=competing_capability, runtime_adapter=spelling, availability="UNAVAILABLE", dispatchable=0)
                connection.execute(f"INSERT INTO worker_capabilities({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
            # released for now (when racing), so selection sees the one slot free
            connection.execute("UPDATE capability_claims SET capability_id=?,state=? WHERE attempt_id=?",
                               (competing_capability, "RELEASED" if released_at_selection else "ACTIVE", holder["attempt_id"]))
        slots = self.controller.db.query("SELECT slot_count FROM worker_capabilities WHERE capability_id=?", (neutral_capability,))[0]["slot_count"]
        self.assertEqual(1, int(slots), "the fixture endpoint has one slot")

        selected_loads: list[tuple[str | None, int | None]] = []
        refused_attempts: list[str] = []

        def recording_select(select):
            def wrapped(task_id: str):
                chosen = select(task_id)
                selected_loads.append((chosen.capability_id, chosen.current_load) if chosen is not None else (None, None))
                return chosen
            return wrapped

        def competing_claim_lands_first(claim):
            def wrapped(**kwargs):
                refused_attempts.append(kwargs["attempt_id"])
                with self.controller.db.transaction() as connection:
                    connection.execute("UPDATE capability_claims SET state='ACTIVE',released_at=NULL WHERE attempt_id=?", (holder["attempt_id"],))
                return claim(**kwargs)
            return wrapped

        seam(self, self.controller, "_selected_capability_for_task", recording_select)      # the seam between selection and the claim
        seam(self, self.controller, "_acquire_capability_claim", competing_claim_lands_first)
        with self.assertRaises(ConductorError) as caught:
            self.dispatch_run_owned(task_id="loses-the-race", path="second.txt")
        active = [row["capability_id"] for row in self.controller.db.query("SELECT capability_id FROM capability_claims WHERE state='ACTIVE'")]
        self.assertEqual([competing_capability], active)
        if not released_at_selection:      # selection saw the slot taken and turned to another endpoint, which the fixture leaves unqualified
            self.assertNotIn(neutral_capability, [capability for capability, _load in selected_loads], "selection counted the slot the competing claim holds")
            self.assertEqual([], refused_attempts, "the step was refused before the claim")
            return selected_loads
        self.assertIn((neutral_capability, 0), selected_loads, "selection saw the slot free")
        self.assertNotIsInstance(caught.exception, CapacityRefusal, str(caught.exception))
        self.assertIn(f"capability capacity exhausted: {ENDPOINT} (1/1 slots active)", str(caught.exception))
        self.assertEqual(1, len(refused_attempts))
        refused = refused_attempts[0]
        self.assertEqual([], self.controller.db.query("SELECT * FROM capability_claims WHERE attempt_id=?", (refused,)))
        self.assertEqual([], self.controller.db.query("SELECT * FROM audit_events WHERE event_type='CAPABILITY_CAPACITY_ACQUIRED' AND attempt_id=?", (refused,)))
        active = [row["capability_id"] for row in self.controller.db.query("SELECT capability_id FROM capability_claims WHERE state='ACTIVE'")]
        self.assertEqual([competing_capability], active)
        return selected_loads

    def test_a_competing_claim_under_the_legacy_spelling_is_counted_at_claim_time(self) -> None:
        self.race(LEGACY)

    def test_selection_counts_a_claim_held_under_the_legacy_spelling(self) -> None:
        self.race(LEGACY, released_at_selection=False)

    def test_a_competing_claim_under_the_neutral_spelling_is_counted_at_claim_time(self) -> None:
        self.race(NEUTRAL)


class EnvironmentClaimCapacityTests(EnvironmentAdvanceFixture):
    """environment_saga.py: a full capability refuses the step and writes nothing; a free one is claimed."""

    def world(self, filler: str | None = None) -> str:
        """A queued execution with an eligible Fleet; ``filler`` is the capability id of an ACTIVE claim that fills the one slot."""
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        if filler is not None:
            # The filling claim's task and attempt are not part of this world, so it goes in on a second connection.
            connection = sqlite3.connect(self.controller.db.path)
            try:
                row = connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (ACP_CAPABILITY,)).fetchone()
                names = [item[0] for item in connection.execute("SELECT * FROM worker_capabilities LIMIT 0").description]
                values = dict(zip(names, row))
                if filler != ACP_CAPABILITY:      # the row a claim under another spelling was made against
                    values.update(capability_id=filler, runtime_adapter=filler.split(":", 1)[0], availability="UNAVAILABLE", dispatchable=0)
                    connection.execute(f"INSERT INTO worker_capabilities({','.join(values)}) VALUES({','.join('?' for _ in values)})", tuple(values.values()))
                connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id) "
                                   "VALUES('claim-filler',?,'task-filler','attempt-filler',1,'ACTIVE','2000-01-01T00:00:00+00:00',?)",
                                   (filler, values["machine_id"]))
                connection.commit()
            finally:
                connection.close()
        return execution_id

    def counts(self) -> dict[str, int]:
        return {table: len(self.controller.db.query(f"SELECT * FROM {table}")) for table in WRITE_TABLES}

    def advance_refused(self, execution_id: str) -> tuple[list, list[str]]:
        """Advance once with no runtime start allowed; returns the result and every ConductorError the root preparation raised."""
        raised: list[str] = []

        def recording_prepare(prepare):
            def wrapped(*args, **kwargs):
                try:
                    return prepare(*args, **kwargs)
                except ConductorError as exc:
                    raised.append(str(exc))
                    raise
            return wrapped

        seam(self, self.controller, "_prepare_environment_root", recording_prepare)
        seam(self, self.controller, "_start_acp_runtime", lambda _original: lambda **kwargs: self.fail("no runtime starts for a refused step"))
        before, refs = self.counts(), self._refs()
        result = self.controller.environment_advance(execution_id)
        self.assertEqual(before, self.counts())
        self.assertEqual(refs, self._refs())
        claims = [(row["claim_id"], row["state"]) for row in self.controller.db.query("SELECT claim_id,state FROM capability_claims")]
        self.assertEqual([("claim-filler", "ACTIVE")], claims)
        return result, raised

    def test_a_full_capability_refuses_the_step_and_writes_nothing(self) -> None:
        result, raised = self.advance_refused(self.world(filler=ACP_CAPABILITY))
        self.assertEqual(["environment capability capacity exhausted"], raised)
        self.assertEqual(["CAPABILITY_CAPACITY_EXHAUSTED"], result[0]["blocked"])

    def test_on_the_pane_runtime_the_step_is_refused_before_any_claim(self) -> None:
        """The environment step runs only on the ACP runtime, so a pane claim under the legacy spelling never reaches its claim-time count."""
        execution_id = self.world(filler=f"{LEGACY}:endpoint-one")
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
        with self.controller.db.transaction() as connection:      # the pane capability, refreshed under the neutral id after the upgrade
            connection.execute("UPDATE worker_capabilities SET capability_id=?,runtime_adapter=? WHERE capability_id=?", (f"{NEUTRAL}:endpoint-one", NEUTRAL, ACP_CAPABILITY))
        result, raised = self.advance_refused(execution_id)
        self.assertEqual([], raised)
        self.assertEqual(["AGENT_TOOL_ADAPTER_MISMATCH"], result[0]["blocked"])

    def test_a_capability_row_kept_only_under_the_legacy_spelling_never_reaches_the_live_check(self) -> None:
        """The live-check lookup before the claim reads worker_capabilities by the exact id, and that is safe.

        The environment step runs on the ACP runtime, whose capability id has no former spelling.  A pane capability kept
        only under the legacy spelling is refused earlier, by the eligibility read, which uses the same exact id: the step is
        blocked before preparation, so the live check is never skipped on a row it could not find.
        """
        self.assertEqual((ACP_CAPABILITY,), omp.capability_id_spellings(ACP_CAPABILITY), "the ACP id has one spelling")
        execution_id = self.world()
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="pane")
        with self.controller.db.transaction() as connection:      # the pane capability as an older install stored it
            connection.execute("UPDATE worker_capabilities SET capability_id=?,runtime_adapter=? WHERE capability_id=?", (f"{LEGACY}:endpoint-one", LEGACY, ACP_CAPABILITY))
        calls: list[str] = []

        def recording(name: str):
            def make(original):
                def wrapped(*args, **kwargs):
                    calls.append(name)
                    return original(*args, **kwargs)
                return wrapped
            return make

        seam(self, self.controller, "_prepare_environment_root", recording("prepare"))
        seam(self, self.controller, "_observe_before_claim", recording("observe"))
        seam(self, self.controller, "_start_acp_runtime", lambda _original: lambda **kwargs: self.fail("no runtime starts for a refused step"))
        before, refs = self.counts(), self._refs()
        result = self.controller.environment_advance(execution_id)
        self.assertEqual([], calls)
        self.assertEqual(["RUNTIME_HEALTH_EVIDENCE_MISSING_OR_STALE"], result[0]["blocked"])
        self.assertEqual(before, self.counts())
        self.assertEqual(refs, self._refs())

    def test_the_same_world_with_a_free_slot_claims_it(self) -> None:
        execution_id = self.world()
        seam(self, self.controller, "_start_acp_runtime", lambda _original: lambda **kwargs: ("fake-session", None))
        result = self.controller.environment_advance(execution_id)
        self.assertNotIn("blocked", result[0], result[0])
        claims = self.controller.db.query("SELECT capability_id,state,attempt_id FROM capability_claims")
        self.assertEqual([(ACP_CAPABILITY, "ACTIVE")], [(row["capability_id"], row["state"]) for row in claims])
        self.assertEqual(claims[0]["attempt_id"], result[0]["attempt_id"])


if __name__ == "__main__":
    unittest.main()
