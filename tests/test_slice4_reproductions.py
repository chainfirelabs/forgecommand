"""Regression reproductions for the Slice-4 controller-only ledger boundary."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, Database


class Slice4Reproductions(unittest.TestCase):
    def test_schema19_rejects_cross_fleet_predecessor_and_confirmation_mutation(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "ledger.sqlite3"
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({"fleet_confirmation_records", "fleet_confirmation_consumptions"} <= tables)
                triggers = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
                self.assertIn("fleet_activation_events_immutable_update", triggers)
                self.assertIn("fleet_confirmation_records_immutable_update", triggers)
                # The composite FK must carry the fleet id, rather than permit
                # an event from a different chain as a predecessor.
                definition = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='fleet_activation_events'").fetchone()[0]
                self.assertIn("FOREIGN KEY(fleet_id,predecessor_event_id,predecessor_event_digest)", definition)

    def test_schema20_keeps_legacy_rows_unscoped_and_task_events_composite(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "ledger.sqlite3"
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({"fleet_override_events", "task_override_requirement_snapshots", "task_override_events"} <= tables)
                definition = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='task_override_events'").fetchone()[0]
                self.assertIn("FOREIGN KEY(task_id,fleet_id,requested_capability_id,predecessor_event_id,predecessor_event_digest)", definition)
                triggers = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
                self.assertTrue({"task_override_requirement_snapshots_immutable_update", "task_override_events_immutable_update"} <= triggers)

    def test_schema_shape_corruption_fails_on_the_next_database_open(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "ledger.sqlite3"
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP TRIGGER task_override_events_immutable_update")
            with self.assertRaisesRegex(Exception, "immutable triggers"):
                Database(path).connect()

    def test_schema20_rejects_a_rightly_named_index_with_wrong_columns(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "ledger.sqlite3"
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP INDEX task_override_one_child_idx")
                connection.execute("CREATE UNIQUE INDEX task_override_one_child_idx ON task_override_events(task_id,event_id) WHERE predecessor_event_id IS NOT NULL")
            with self.assertRaisesRegex(Exception, "index columns, order, or predicate"):
                Database(path).connect()
