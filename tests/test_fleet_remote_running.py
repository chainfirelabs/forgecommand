"""The Fleet read shows work running on a machine's own model server beside the work on the controller's own server.

* ``running`` keeps meaning the controller's own server (claims ``<adapter>:<endpoint>``); the four guards that read it do not move.
* ``running_on_machines`` counts ACTIVE claims ``<adapter>:<endpoint>@<machine>``, one each; a released claim counts in neither.
* The precondition digest and the prepare facts are the same with and without a remote claim.
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing

from forgecommand.endpoint_prepare import prepare_facts
from forgecommand.fleet_requalify import running_claims
from forgecommand.runtime.omp import LEGACY_ALIASES
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from tests.test_fc43_hold import ENDPOINT
from tests.test_fc43e_prepare_change import PrepareWorld


class RemoteRunningTests(PrepareWorld):
    def attempts(self, *tasks: str) -> list[str]:
        self.receipts = [self.dispatch(task)["attempt_id"] for task in tasks]
        self.controller.refresh_capabilities()
        return self.receipts

    def claim(self, attempt_id: str, claim_id: str, capability: str, machine: str, state: str = "ACTIVE") -> None:
        with closing(sqlite3.connect(self.controller.db.path)) as connection:      # a raw connection: no capability or machine row is needed for a neutral claim
            task_id = connection.execute("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()[0]
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id,dimension_vector_json,capacity_policy_digest) "
                               "VALUES(?,?,?,?,1,?,'2026-11-05T12:00:00+00:00',?,'{}',?)", (claim_id, capability, task_id, attempt_id, state, machine, "0" * 64))
            connection.commit()

    def test_a_machine_claim_is_counted_only_in_the_new_key(self) -> None:
        first, second = self.attempts("D", "E")
        before = self.endpoint_read()
        self.assertEqual((0, 0), (before["running"], before["running_on_machines"]))
        self.claim(first, "own", f"{PANE_ADAPTER_ID}:{ENDPOINT}", "local")
        self.claim(second, "remote", f"{PANE_ADAPTER_ID}:{ENDPOINT}@box-1", "box-1")
        read = self.endpoint_read()
        self.assertEqual((1, 1), (read["running"], read["running_on_machines"]))

    def test_a_legacy_spelled_claim_is_counted_by_the_existing_rules(self) -> None:
        first, second = self.attempts("D", "E")
        self.claim(first, "old-own", f"{LEGACY_ALIASES[0]}:{ENDPOINT}", "local")
        self.claim(second, "old-remote", f"{LEGACY_ALIASES[0]}:{ENDPOINT}@box-1", "box-1")
        read = self.endpoint_read()
        self.assertEqual((1, 1), (read["running"], read["running_on_machines"]))

    def test_one_claim_each_and_another_endpoint_is_left_out(self) -> None:
        first, second = self.attempts("D", "E")
        self.claim(first, "r1", f"{PANE_ADAPTER_ID}:{ENDPOINT}@box-1", "box-1")
        self.claim(second, "other", f"{PANE_ADAPTER_ID}:ep-a@box-1", "box-1")
        read = self.endpoint_read()
        self.assertEqual((0, 1), (read["running"], read["running_on_machines"]))

    def test_a_released_claim_is_counted_in_neither_key(self) -> None:
        first, second = self.attempts("D", "E")
        self.claim(first, "own", f"{PANE_ADAPTER_ID}:{ENDPOINT}", "local", "RELEASED")
        self.claim(second, "remote", f"{PANE_ADAPTER_ID}:{ENDPOINT}@box-1", "box-1", "RELEASED")
        read = self.endpoint_read()
        self.assertEqual((0, 0), (read["running"], read["running_on_machines"]))

    def test_the_four_guards_and_the_digest_do_not_move_for_a_machine_claim(self) -> None:
        (attempt,) = self.attempts("D")
        digest = self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"]
        facts = prepare_facts(self.controller.db, ENDPOINT)
        self.claim(attempt, "remote", f"{PANE_ADAPTER_ID}:{ENDPOINT}@box-1", "box-1")
        self.assertEqual(facts, prepare_facts(self.controller.db, ENDPOINT))
        self.assertEqual(digest, self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"])
        self.assertEqual(0, running_claims(self.controller.db, [ENDPOINT]))
        self.assertEqual(1, self.endpoint_read()["running_on_machines"])


if __name__ == "__main__":
    unittest.main()
