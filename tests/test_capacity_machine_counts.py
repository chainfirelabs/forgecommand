"""FC-31.6d1 (D-196): the capacity read counts the machines that are online, as counts only, and every reader may see the counts."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import visibility
from forgecommand.agent_map import DISCONNECTED_AFTER_SECONDS, machine_disconnected
from forgecommand.database import Database
from forgecommand.queries import QueryService

CAPABILITY = ("INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,tool_permissions_json,"
              "repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json,machine_id) VALUES(?,'1.0','example-adapter','example-model','[]','AVAILABLE',?,1,'[]','[]',"
              "'LOW',0,1,'2026-01-01T00:00:00+00:00','2099-01-01T00:00:00+00:00','{}',?)")


def ago(seconds: float) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


class CapacityMachineCountTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def machine(self, name: str, state: str, contact: str | None) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json,last_contact_at) VALUES(?,'SSH',?,?,?,?,?,?)",
                               (name, state, "PASSED" if state == "APPROVED" else "NONE", ago(9000), ago(9000), "{}" if state == "APPROVED" else None, contact))
            connection.commit()

    def local(self, dispatchable: int) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(CAPABILITY, ("cap-local", dispatchable, "local"))
            connection.commit()

    def counts(self) -> dict:
        return QueryService(self.path).project("capacity")["data"]["machines"]

    def test_no_machine_and_no_local_capability_is_zero_of_zero(self) -> None:
        self.assertEqual({"total": 0, "online": 0, "unknown": 0}, self.counts())

    def test_approved_machines_are_online_stale_or_unknown_by_the_one_contact_rule(self) -> None:
        self.machine("m-connected", "APPROVED", ago(5))
        self.machine("m-stale", "APPROVED", ago(DISCONNECTED_AFTER_SECONDS + 600))
        self.machine("m-nocontact", "APPROVED", None)
        self.machine("m-future", "APPROVED", (datetime.now(UTC) + timedelta(hours=2)).isoformat(timespec="seconds"))
        self.machine("m-garbled", "APPROVED", "not a time")
        self.assertEqual({"total": 5, "online": 1, "unknown": 3}, self.counts())

    def test_a_machine_that_is_not_approved_is_not_counted(self) -> None:
        self.machine("m-refused", "REFUSED", ago(5))
        self.machine("m-quarantined", "QUARANTINED", ago(5))
        self.assertEqual({"total": 0, "online": 0, "unknown": 0}, self.counts())

    def test_the_controllers_own_machine_counts_only_with_a_dispatchable_local_capability(self) -> None:
        self.local(0)
        self.assertEqual(0, self.counts()["total"])
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("UPDATE worker_capabilities SET dispatchable=1 WHERE capability_id='cap-local'")
            connection.commit()
        self.assertEqual({"total": 1, "online": 1, "unknown": 0}, self.counts())

    def test_the_shared_helper_is_the_map_rule(self) -> None:
        now = datetime.now(UTC)
        self.assertIsNone(machine_disconnected(None, "APPROVED", now))
        self.assertIsNone(machine_disconnected(now.isoformat(), "QUARANTINED", now))
        self.assertFalse(machine_disconnected((now - timedelta(seconds=DISCONNECTED_AFTER_SECONDS)).isoformat(), "APPROVED", now))
        self.assertTrue(machine_disconnected((now - timedelta(seconds=DISCONNECTED_AFTER_SECONDS + 1)).isoformat(), "APPROVED", now))

    def test_an_anonymised_reader_gets_the_counts_and_no_machine_id(self) -> None:
        self.machine("m-secret-id", "APPROVED", ago(5))
        data = QueryService(self.path).project("capacity")["data"]
        nothing = visibility.Reading(False, False, lambda task_id, repository_id: False, lambda repository_id: False)
        shown = visibility.anonymise("capacity", data, nothing)
        self.assertEqual({"total": 1, "online": 1, "unknown": 0}, shown["machines"])
        self.assertNotIn("m-secret-id", json.dumps(shown))


if __name__ == "__main__":
    unittest.main()
