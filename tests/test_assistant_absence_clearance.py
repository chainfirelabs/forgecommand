from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.assistant_absence_clearance import AssistantAbsenceClearanceLedger
from forgecommand.assistant_lifecycle import (
    RestartIdentityRead,
    reconcile_terminal_unknown_absence,
)
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from tests.schema_downgrade import drop_schema31_objects
from forgecommand.errors import ConfigurationError
from tests.test_assistant_lifecycle_contract import LifecycleContractFixture
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AssistantAbsenceClearanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = LifecycleContractFixture()
        self.fixture.setUp()
        self.body, _request, _pending = self.fixture._run("absence-clearance")
        self.fixture.controller._restart_identity_reader = lambda _identity: RestartIdentityRead("UNREADABLE")
        self.fixture.controller.reconcile(
            actor="test", reason="create stop-unproven terminal", remaining_ms=7000,
        )
        row = self.fixture.db.query(
            "SELECT event_type,stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'",
            (self.body["invocation_id"],),
        )[0]
        self.assertEqual((row["event_type"], row["stop_proven"]), ("UNKNOWN", 0))

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def test_exact_absent_clearance_is_append_only_and_idempotent(self) -> None:
        clearance_id = "absence-one"
        self.assertTrue(reconcile_terminal_unknown_absence(
            self.fixture.db, self.body["invocation_id"], clearance_id=clearance_id,
            actor="test", reason="fresh absent proof",
            identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
        ))
        before = dict(self.fixture.db.query("SELECT * FROM assistant_absence_clearances")[0])
        self.assertTrue(reconcile_terminal_unknown_absence(
            self.fixture.db, self.body["invocation_id"], clearance_id=clearance_id,
            actor="other", reason="idempotent replay",
            identity_reader=lambda _identity: (_ for _ in ()).throw(AssertionError("replay reread identity")),
        ))
        self.assertEqual(dict(self.fixture.db.query("SELECT * FROM assistant_absence_clearances")[0]), before)
        self.assertEqual(self.fixture.db.query(
            "SELECT stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'",
            (self.body["invocation_id"],),
        )[0]["stop_proven"], 0)
        self.assertEqual(AssistantAbsenceClearanceLedger(self.fixture.db).replay(), {"assistant_absence_clearances": 1})
        with self.assertRaises(sqlite3.IntegrityError):
            with self.fixture.db.transaction() as connection:
                connection.execute("UPDATE assistant_absence_clearances SET reason='changed'")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.fixture.db.transaction() as connection:
                connection.execute("DELETE FROM assistant_absence_clearances")

    def test_non_absent_or_conflicting_identity_never_clears(self) -> None:
        binding = self.fixture.db.query(
            "SELECT pid,boot_id,process_start_ticks,process_group_id,executable_path,executable_digest FROM assistant_process_bindings WHERE invocation_id=?",
            (self.body["invocation_id"],),
        )[0]
        from forgecommand.assistant_lifecycle import RestartProcessIdentity
        identity = RestartProcessIdentity(*tuple(binding))
        for state, observed in (
            ("MATCH", RestartIdentityRead("MATCH", identity)),
            ("MISMATCH", RestartIdentityRead("MISMATCH")),
            ("UNREADABLE", RestartIdentityRead("UNREADABLE")),
        ):
            with self.subTest(state=state):
                self.assertFalse(reconcile_terminal_unknown_absence(
                    self.fixture.db, self.body["invocation_id"], clearance_id="absence-" + state.lower(),
                    actor="test", reason="must remain protected", identity_reader=lambda _identity, value=observed: value,
                ))
                self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_absence_clearances"), [])

    def test_clearance_rejects_wrong_bound_evidence(self) -> None:
        self.assertTrue(reconcile_terminal_unknown_absence(
            self.fixture.db, self.body["invocation_id"], clearance_id="absence-valid",
            actor="test", reason="fresh absent proof",
            identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
        ))
        row = self.fixture.db.query("SELECT payload_json FROM assistant_absence_clearances")[0]
        body = json.loads(row["payload_json"])
        for field in ("process_binding_digest", "cancellation_event_digest", "assistant_terminal_event_digest"):
            altered = dict(body); altered["clearance_id"] = "wrong-" + field.replace("_", "-")
            altered[field] = "f" * 64
            with self.subTest(field=field), self.fixture.db.transaction(immediate=False) as connection, self.assertRaises(ConfigurationError):
                AssistantAbsenceClearanceLedger._validate_against_ledger(connection, altered)

    def test_schema_28_migrates_atomically_to_29(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "controller.sqlite3"
            database = Database(path); database.migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP TABLE assistant_terminal_absence_clearances")
                connection.execute("DROP TABLE assistant_absence_clearances")
                drop_schema31_objects(connection)
                connection.execute("PRAGMA user_version=28")
            database.migrate()
            self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30)
            self.assertEqual(database.query("PRAGMA user_version")[0][0], CURRENT_SCHEMA_VERSION)
            self.assertEqual(database.query("PRAGMA integrity_check")[0][0], "ok")

    def test_schema_29_verifier_failure_rolls_back_to_28(self) -> None:
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "controller.sqlite3"
            database = Database(path); database.migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP TABLE assistant_terminal_absence_clearances")
                connection.execute("DROP TABLE assistant_absence_clearances")
                drop_schema31_objects(connection)
                connection.execute("PRAGMA user_version=28")
            with patch.object(
                Database, "_verify_assistant_absence_clearance_shape",
                side_effect=ConfigurationError("forced verifier failure"),
            ):
                with self.assertRaisesRegex(ConfigurationError, "schema-29 immutable ledger migration failed"):
                    database.migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 28)
                self.assertIsNone(connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assistant_absence_clearances'"
                ).fetchone())


if __name__ == "__main__":
    unittest.main()
