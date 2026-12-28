"""FC-46b: the telemetry grants and challenges (schema 84).

* A fresh install and an upgrade from schema 83 end with the same objects, and the verifier accepts them.
* The verifier refuses a changed column, a missing trigger and a non-partial index.
* Every CHECK refuses its bad value; a machine has one open grant; ending a grant is the only update a grant accepts; a challenge is never updated.
Nothing here uses a table yet: the grant (46c) and the challenge (46a2) come later.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA84_NEW_KEYS, drop_schema84_objects

SCRIPT = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations" / "084_machine_telemetry_grants.sql"
MACHINE, OTHER = "machine-one", "machine-two"
T0, T1, T2 = "2026-11-06T10:00:00+00:00", "2026-11-07T10:00:00+00:00", "2026-12-06T10:00:00+00:00"
NONCE = "ab" * 32
GRANT_COLUMNS = "grant_id,machine_id,endpoint_id,granted_by,granted_at,expires_at,reason"
END = "ended_at=?,ended_by='admin',end_kind=?,end_reason='no longer needed'"


def objects(connection: sqlite3.Connection) -> dict:
    return {(row[0], row[1]): row[2] for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'machine_telemetry%'")}


class TelemetryGrantMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "c.db"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)
        self.connection.execute("PRAGMA foreign_keys=ON")
        for machine in (MACHINE, OTHER):
            self.enroll(machine)

    def enroll(self, machine: str) -> None:
        token = "tok" + machine[-3:].replace("-", "x")
        self.connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED',?,?,?,?)",
                                (token, machine, "a" * 64, "b" * 64, T0, "admin", T0, T0))
        self.connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,endpoints_json) VALUES(?,?,?,?,?,?,?,?,?)",
                                (machine, "QUARANTINED", "PENDING", token, T0, T0, "{}", "{}", "[]"))
        self.connection.commit()

    def grant(self, grant_id: str = "g1", machine: str = MACHINE, **over) -> None:
        row = {"grant_id": grant_id, "machine_id": machine, "endpoint_id": "ep", "granted_by": "admin", "granted_at": T0, "expires_at": T1, "reason": "why"} | over
        self.connection.execute(f"INSERT INTO machine_telemetry_grants({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))

    def end(self, grant_id: str = "g1", kind: str = "REVOKED") -> None:
        self.connection.execute(f"UPDATE machine_telemetry_grants SET {END} WHERE grant_id=?", (T1, kind, grant_id))

    def refused(self, statement: str, params: tuple = ()) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(statement, params)

    def test_the_script_is_registered_and_a_fresh_install_passes_the_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[84])
        self.assertTrue(MIGRATION_STEPS[84].atomic)
        self.assertEqual(("_verify_machine_telemetry_grants_shape",), MIGRATION_STEPS[84].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 84;"))
        self.assertEqual(99,self.connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual(SCHEMA84_NEW_KEYS, set(objects(self.connection)))
        Database._verify_machine_telemetry_grants_shape(self.connection)
        self.assertEqual([], list(self.connection.execute("PRAGMA foreign_key_check")))

    def test_an_upgrade_from_schema_83_adds_the_same_objects(self) -> None:
        fresh = objects(self.connection)
        self.connection.close()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema84_objects(connection)
            connection.execute("PRAGMA user_version=83")
            connection.commit()
            self.assertEqual({}, objects(connection))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(fresh, objects(connection))
            Database._verify_machine_telemetry_grants_shape(connection)
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)

    def test_the_verifier_refuses_a_damaged_shape(self) -> None:
        self.connection.close()
        pristine = self.path.read_bytes()
        for label, statements in (
                ("a trigger missing", ["DROP TRIGGER machine_telemetry_grants_end_only"]),
                ("the delete refusal missing", ["DROP TRIGGER machine_telemetry_grants_no_delete"]),
                ("the challenge update refusal missing", ["DROP TRIGGER machine_telemetry_challenges_no_update"]),
                ("a changed column", ["ALTER TABLE machine_telemetry_grants ADD COLUMN extra TEXT"]),
                ("a non-partial index", ["DROP INDEX machine_telemetry_grants_one_open", "CREATE UNIQUE INDEX machine_telemetry_grants_one_open ON machine_telemetry_grants(machine_id)"]),
                ("an index on another column", ["DROP INDEX machine_telemetry_challenges_idx", "CREATE INDEX machine_telemetry_challenges_idx ON machine_telemetry_challenges(issued_at, machine_id)"]),
                ("a weaker end trigger", ["DROP TRIGGER machine_telemetry_grants_end_only",
                                          "CREATE TRIGGER machine_telemetry_grants_end_only BEFORE UPDATE ON machine_telemetry_grants WHEN NEW.grant_id<>OLD.grant_id "
                                          "BEGIN SELECT RAISE(ABORT,'immutable ledger row: a telemetry grant is only ended, once'); END"]),
                ("a table missing", ["DROP TABLE machine_telemetry_challenges"]),
                ("a changed column definition", ["DROP TABLE machine_telemetry_challenges",
                                                 "CREATE TABLE machine_telemetry_challenges(nonce TEXT PRIMARY KEY, machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id), issued_at TEXT NOT NULL)"])):
            self.path.write_bytes(pristine)
            with self.subTest(label=label), closing(sqlite3.connect(self.path)) as connection:
                for statement in statements:
                    connection.execute(statement)
                with self.assertRaises(ConfigurationError):
                    Database._verify_machine_telemetry_grants_shape(connection)
        self.path.write_bytes(pristine)
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)

    def test_every_check_refuses_its_bad_value(self) -> None:
        for label, over in (
                ("an empty grant id", {"grant_id": ""}), ("a long grant id", {"grant_id": "g" * 129}), ("an empty machine", {"machine_id": ""}), ("an empty endpoint", {"endpoint_id": ""}),
                ("a long endpoint", {"endpoint_id": "e" * 129}), ("an empty granter", {"granted_by": ""}), ("a long granter", {"granted_by": "a" * 201}), ("a short date", {"granted_at": "2026-11-0"}),
                ("a long date", {"expires_at": "2" * 41}), ("an empty reason", {"reason": ""}), ("a long reason", {"reason": "r" * 1001}),
                ("expiry equal to the grant", {"expires_at": T0}), ("expiry before the grant", {"expires_at": "2026-11-05T10:00:00+00:00"}),
                ("an end time alone", {"ended_at": T1}), ("an ender alone", {"ended_by": "admin"}), ("a kind alone", {"end_kind": "REVOKED"}), ("a reason alone", {"end_reason": "x"}),
                ("three end columns of four", {"ended_at": T1, "ended_by": "admin", "end_kind": "REVOKED"}),
                ("a bad end kind", {"ended_at": T1, "ended_by": "admin", "end_kind": "DELETED", "end_reason": "x"}),
                ("an empty end reason", {"ended_at": T1, "ended_by": "admin", "end_kind": "REVOKED", "end_reason": ""}),
                ("an empty ender", {"ended_at": T1, "ended_by": "", "end_kind": "REVOKED", "end_reason": "x"}),
                ("a short end time", {"ended_at": "short", "ended_by": "admin", "end_kind": "REVOKED", "end_reason": "x"})):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.grant(**over)
        self.assertEqual(0, self.connection.execute("SELECT COUNT(*) FROM machine_telemetry_grants").fetchone()[0])
        for kind in ("REVOKED", "EXPIRED", "MACHINE_ENDED"):
            self.grant(f"closed-{kind}", ended_at=T1, ended_by="admin", end_kind=kind, end_reason="x")
        self.assertEqual(3, self.connection.execute("SELECT COUNT(*) FROM machine_telemetry_grants").fetchone()[0])

    def test_every_check_refuses_a_bad_nonce(self) -> None:
        for label, nonce, machine, issued in (("an upper-case nonce", "AB" * 32, MACHINE, T0), ("a non-hex nonce", "zz" * 32, MACHINE, T0), ("a short nonce", "ab" * 31, MACHINE, T0),
                                              ("a long nonce", "ab" * 33, MACHINE, T0), ("an empty machine", NONCE, "", T0), ("a short issue time", NONCE, MACHINE, "short"),
                                              ("a long issue time", NONCE, MACHINE, "2" * 41)):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute("INSERT INTO machine_telemetry_challenges(nonce,machine_id,issued_at) VALUES(?,?,?)", (nonce, machine, issued))

    def test_a_machine_has_one_open_grant_and_may_be_granted_again_after_one_ends(self) -> None:
        self.grant("g1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.grant("g2")
        self.grant("g-other", machine=OTHER)      # (another machine is not affected)
        self.end("g1")
        self.grant("g2", granted_at=T1, expires_at=T2)      # (the revoke and regrant case: a new grant id)
        with self.assertRaises(sqlite3.IntegrityError):
            self.grant("g3")
        self.end("g2", "EXPIRED")
        self.assertEqual([("g1", "REVOKED"), ("g2", "EXPIRED")], list(self.connection.execute("SELECT grant_id,end_kind FROM machine_telemetry_grants WHERE machine_id=? ORDER BY grant_id", (MACHINE,))))
        with self.assertRaises(sqlite3.IntegrityError):
            self.grant("g1")      # (a grant id is never reused)

    def test_ending_an_open_grant_works_once_and_nothing_else_changes_a_grant(self) -> None:
        self.grant("g1")
        self.end("g1", "MACHINE_ENDED")
        row = self.connection.execute("SELECT ended_at,ended_by,end_kind,end_reason,expires_at FROM machine_telemetry_grants WHERE grant_id='g1'").fetchone()
        self.assertEqual((T1, "admin", "MACHINE_ENDED", "no longer needed", T1), row)
        self.refused(f"UPDATE machine_telemetry_grants SET {END} WHERE grant_id='g1'", (T2, "REVOKED"))      # (re-ending)
        self.refused("UPDATE machine_telemetry_grants SET end_reason='changed' WHERE grant_id='g1'")
        self.grant("g2", machine=OTHER)
        for label, assignment in (("the grant id", "grant_id='g9'"), ("the endpoint", "endpoint_id='other'"), ("the expiry", f"expires_at='{T2}'"), ("the machine", f"machine_id='{MACHINE}'"),
                                  ("the granter", "granted_by='someone'"), ("the grant time", "granted_at='2026-11-06T09:00:00+00:00'"), ("the reason", "reason='else'")):
            with self.subTest(label=f"changing {label} while ending"), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE machine_telemetry_grants SET {END},{assignment} WHERE grant_id='g2'", (T1, "REVOKED"))
        for label, assignment in (("the expiry alone", f"expires_at='{T2}'"), ("the reason alone", "reason='else'"), ("the grant id alone", "grant_id='g9'"), ("an end time alone", f"ended_at='{T1}'"),
                                  ("a part of the end", f"ended_at='{T1}',ended_by='admin',end_kind='REVOKED'")):
            with self.subTest(label=f"changing {label} of an open grant"), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE machine_telemetry_grants SET {assignment} WHERE grant_id='g2'")
        self.assertEqual((None, "ep", T1), self.connection.execute("SELECT ended_at,endpoint_id,expires_at FROM machine_telemetry_grants WHERE grant_id='g2'").fetchone())
        for grant_id in ("g1", "g2"):
            with self.subTest(label=f"deleting {grant_id}"), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute("DELETE FROM machine_telemetry_grants WHERE grant_id=?", (grant_id,))

    def test_a_challenge_is_never_updated_but_may_be_deleted(self) -> None:
        self.connection.execute("INSERT INTO machine_telemetry_challenges(nonce,machine_id,issued_at) VALUES(?,?,?)", (NONCE, MACHINE, T0))
        for assignment in ("issued_at='2026-11-07T10:00:00+00:00'", f"machine_id='{OTHER}'", f"nonce='{'cd' * 32}'"):
            with self.subTest(label=assignment), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE machine_telemetry_challenges SET {assignment}")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("INSERT INTO machine_telemetry_challenges(nonce,machine_id,issued_at) VALUES(?,?,?)", (NONCE, OTHER, T0))      # (the nonce is the key)
        self.connection.execute("DELETE FROM machine_telemetry_challenges WHERE nonce=?", (NONCE,))
        self.assertEqual(0, self.connection.execute("SELECT COUNT(*) FROM machine_telemetry_challenges").fetchone()[0])

    def test_an_unknown_machine_is_refused(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.grant("g1", machine="no-such-machine")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("INSERT INTO machine_telemetry_challenges(nonce,machine_id,issued_at) VALUES(?,?,?)", (NONCE, "no-such-machine", T0))


if __name__ == "__main__":
    unittest.main()
