"""P6-05: the heartbeats table is bounded: a row only when activity or source changes, a cap per lease, and a prune of ended leases' rows at controller start."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import leases as leases_module
from forgecommand.database import Database
from forgecommand.errors import ConductorError
from forgecommand.leases import LeaseManager, prune_ended_heartbeats
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HeartbeatRetentionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "controller.db"
        self.db = Database(self.path)
        self.db.migrate()
        self.manager = LeaseManager(self.db)

    def add_lease(self, lease_id: str, state: str = "ACTIVE") -> None:
        # Parent rows are not the subject here: write the lease with foreign keys off.
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                "INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
                (lease_id, "w", f"t-{lease_id}", f"a-{lease_id}", f"wt-{lease_id}", "2000-01-01T00:00:00+00:00", "2000-01-01T00:00:00+00:00", "2000-01-01T00:00:00+00:00", state),
            )
            connection.commit()

    def add_orphan_row(self, lease_id: str) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO heartbeats(lease_id,observed_at,activity,source,details_json) VALUES(?,?,?,?,?)", (lease_id, "x", "idle", "s", "{}"))
            connection.commit()

    def rows(self, lease_id: str) -> list[tuple[str, str]]:
        return [(r["activity"], r["source"]) for r in self.db.query("SELECT activity,source FROM heartbeats WHERE lease_id=? ORDER BY heartbeat_id", (lease_id,))]

    def test_steady_activity_keeps_one_row_and_still_renews_the_lease(self) -> None:
        self.add_lease("L1")
        for _ in range(25):
            self.manager.heartbeat("L1", "thinking", "runtime")
        self.assertEqual([("thinking", "runtime")], self.rows("L1"))
        lease = self.db.query("SELECT last_heartbeat,lease_expires FROM leases WHERE lease_id='L1'")[0]
        self.assertNotEqual("2000-01-01T00:00:00+00:00", lease["last_heartbeat"])
        self.assertNotEqual("2000-01-01T00:00:00+00:00", lease["lease_expires"])

    def test_a_change_of_activity_or_source_adds_a_row(self) -> None:
        self.add_lease("L1")
        self.manager.heartbeat("L1", "thinking", "runtime")
        self.manager.heartbeat("L1", "idle", "runtime")
        self.manager.heartbeat("L1", "idle", "other")
        self.manager.heartbeat("L1", "idle", "other")
        self.assertEqual([("thinking", "runtime"), ("idle", "runtime"), ("idle", "other")], self.rows("L1"))

    def test_the_cap_per_lease_holds_and_keeps_the_newest(self) -> None:
        self.add_lease("L1")
        self.add_lease("L2")
        self.manager.heartbeat("L2", "idle", "runtime")
        cap = leases_module.HEARTBEAT_ROWS_KEPT_PER_LEASE
        for index in range(cap + 20):
            self.manager.heartbeat("L1", "thinking" if index % 2 == 0 else "idle", "runtime")
        rows = self.rows("L1")
        self.assertEqual(cap, len(rows))
        self.assertEqual(("idle", "runtime"), rows[-1])      # index cap+19 is odd
        self.assertEqual(1, len(self.rows("L2")), "another lease's rows are untouched")

    def test_startup_prune_removes_ended_and_orphan_rows_and_keeps_live_ones(self) -> None:
        for lease_id, state in (("A", "ACTIVE"), ("S", "SUSPENDED"), ("R", "RELEASED"), ("X", "EXPIRED")):
            self.add_lease(lease_id, state)
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO heartbeats(lease_id,observed_at,activity,source,details_json) VALUES(?,?,?,?,?)", (lease_id, "x", "idle", "s", "{}"))
        self.add_orphan_row("GONE")
        with self.db.transaction() as connection:
            removed = prune_ended_heartbeats(connection)
        self.assertEqual(3, removed)
        self.assertEqual(1, len(self.rows("A")))
        self.assertEqual(1, len(self.rows("S")))
        self.assertEqual([], self.rows("R") + self.rows("X") + self.rows("GONE"))

    def test_heartbeat_on_a_non_active_lease_is_still_rejected(self) -> None:
        self.add_lease("R", "RELEASED")
        self.add_lease("S", "SUSPENDED")
        for lease_id in ("R", "S", "missing"):
            with self.assertRaises(ConductorError):
                self.manager.heartbeat(lease_id, "idle", "runtime")
        self.assertEqual([], self.rows("R") + self.rows("S"))


if __name__ == "__main__":
    unittest.main()
