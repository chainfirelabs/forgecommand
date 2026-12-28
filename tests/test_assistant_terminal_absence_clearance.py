from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.assistant_lifecycle import RestartIdentityRead, reconcile_terminal_process_absence
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from tests.schema_downgrade import drop_schema31_objects
from forgecommand.errors import ConfigurationError
from tests.test_assistant_lifecycle_contract import LifecycleContractFixture
from tests.test_assistant_process_supervisor import _Process
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AssistantTerminalAbsenceClearanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = LifecycleContractFixture(); self.fixture.setUp()
        self.fixture.controller.supervisor._process_factory = lambda *_args, **_kwargs: _Process(b"not-json")
        self.body, _request, result = self.fixture._run("terminal-absence")
        self.assertEqual((result.event_type, result.failure_class), ("FAILED", "MALFORMED_RESULT"))

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def test_exact_absence_is_append_only_idempotent_and_preserves_failure(self) -> None:
        def call():
            return reconcile_terminal_process_absence(
                    self.fixture.db, self.body["invocation_id"], clearance_id="terminal-absence-one",
                    actor="test", reason="fresh terminal absence",
                    identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
                )
        self.assertTrue(call()); self.assertTrue(call())
        rows = self.fixture.db.query("SELECT * FROM assistant_terminal_absence_clearances")
        self.assertEqual(len(rows), 1)
        terminal = self.fixture.db.query(
            "SELECT event_type,failure_class FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id",
            (self.body["invocation_id"],),
        )[-1]
        self.assertEqual((terminal["event_type"], terminal["failure_class"]), ("FAILED", "MALFORMED_RESULT"))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.fixture.db.transaction() as connection:
                connection.execute("DELETE FROM assistant_terminal_absence_clearances")

    def test_non_absent_and_conflicting_clearance_fail_closed(self) -> None:
        for state in ("MATCH", "MISMATCH", "UNREADABLE"):
            with self.subTest(state=state):
                self.assertFalse(reconcile_terminal_process_absence(
                    self.fixture.db, self.body["invocation_id"], clearance_id="terminal-" + state.lower(),
                    actor="test", reason="not absent", identity_reader=lambda _identity, value=state: RestartIdentityRead(value),
                ))
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_terminal_absence_clearances"), [])
        self.assertTrue(reconcile_terminal_process_absence(
            self.fixture.db, self.body["invocation_id"], clearance_id="terminal-valid",
            actor="test", reason="absent", identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
        ))
        with self.assertRaisesRegex(ConfigurationError, "identity conflicts"):
            reconcile_terminal_process_absence(
                self.fixture.db, self.body["invocation_id"], clearance_id="terminal-other",
                actor="test", reason="conflict", identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
            )

    def test_schema_29_migrates_to_30(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "controller.sqlite3"
            database = Database(path); database.migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP TABLE assistant_terminal_absence_clearances")
                drop_schema31_objects(connection)
                connection.execute("PRAGMA user_version=29")
            database.migrate()
            self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30)
            self.assertEqual(database.query("PRAGMA user_version")[0][0], CURRENT_SCHEMA_VERSION)
            self.assertEqual(database.query("PRAGMA integrity_check")[0][0], "ok")


if __name__ == "__main__":
    unittest.main()
