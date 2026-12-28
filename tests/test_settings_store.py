"""Stage 17a.3 (D-027, D-028): the controller's stored settings are versioned, refuse stale and invalid changes, and fail closed.

Cloud connections default to off on a fresh install; the air-gapped lock forces them off and is removed only where the contract says.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.database import Database
from forgecommand.settings_store import (
    CONNECTIONS, DEFAULTS, EXPORT_KIND, LOCK, LockRefused, SettingsError, SettingsInvalid, SettingsOutdated, SettingsStore, digest_of_values, parse_value,
)
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.store = SettingsStore(self.db)

    def change(self, updates: dict, *, remove_lock: bool = False, actor: str = "Alex", reason: str = "test") -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor=actor, reason=reason, may_remove_lock=remove_lock)

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def test_a_fresh_install_has_cloud_off_and_no_lock_and_version_zero(self) -> None:
        record = self.store.current()
        self.assertEqual((0, True, "off", False, dict(DEFAULTS)), (record.version, record.readable, record.state, record.locked, record.values))
        self.assertFalse(record.cloud_connections_on)
        self.assertEqual([], self.store.history())

    def test_every_change_is_a_new_version_with_history_and_an_audit_row(self) -> None:
        first = self.change({CONNECTIONS: "on"}, reason="the window turns it on")
        self.assertEqual((1, 0, ["cloud.connections"], False), (first["version"], first["was_version"], first["changed"], first["unchanged"]))
        second = self.change({CONNECTIONS: "off"})
        self.assertEqual(2, second["version"])
        record = self.store.current()
        self.assertEqual((2, "Alex", "test", "off"), (record.version, record.changed_by, record.reason, record.state))
        history = self.store.history()
        self.assertEqual([2, 1], [item["version"] for item in history])
        self.assertEqual(["cloud.connections: on → off"], history[0]["changes"])
        self.assertEqual(["cloud.connections: off → on"], history[1]["changes"])
        self.assertEqual("the window turns it on", history[1]["reason"])
        rows = self.audit("CLOUD_SETTINGS_CHANGED")
        self.assertEqual(2, len(rows))
        self.assertEqual({"version": 1, "was_version": 0, "changes": {"cloud.connections": {"was": "off", "now": "on"}}}, json.loads(rows[0]["details_json"]))

    def test_a_change_to_the_same_value_adds_no_version(self) -> None:
        self.change({CONNECTIONS: "on"})
        again = self.change({CONNECTIONS: "on"})
        self.assertEqual((True, 1, []), (again["unchanged"], again["version"], again["changed"]))
        self.assertEqual(1, self.store.current().version)
        self.assertEqual(1, len(self.audit("CLOUD_SETTINGS_CHANGED")))

    def test_a_change_based_on_an_outdated_version_is_refused_in_plain_words(self) -> None:
        self.change({CONNECTIONS: "on"})
        with self.assertRaisesRegex(SettingsOutdated, "These settings changed since you looked; review them again."):
            self.store.change({CONNECTIONS: "off"}, based_on=0, actor="Alex", reason="stale", may_remove_lock=False)
        self.assertEqual("on", self.store.current().values[CONNECTIONS])
        with self.assertRaises(SettingsInvalid):
            self.store.change({CONNECTIONS: "off"}, based_on=None, actor="Alex", reason="no version", may_remove_lock=False)   # type: ignore[arg-type]

    def test_unknown_keys_and_invalid_values_are_refused_and_change_nothing(self) -> None:
        for updates, words in (({"cloud.something": "on"}, "not a setting"), ({CONNECTIONS: "maybe"}, "either on or off"), ({CONNECTIONS: True}, "either on or off"),
                               ({LOCK: "perhaps"}, "either true or false"), ({LOCK: 1}, "either true or false"), ({}, "nothing to change")):
            with self.subTest(updates), self.assertRaisesRegex(SettingsInvalid, words):
                self.change(updates)
        self.assertEqual(0, self.store.current().version)
        self.assertEqual("on", parse_value(CONNECTIONS, " ON "))
        self.assertIs(True, parse_value(LOCK, "true"))

    def test_the_lock_forces_cloud_off_and_cannot_be_combined_with_turning_it_on(self) -> None:
        self.change({CONNECTIONS: "on"})
        done = self.change({LOCK: True})
        self.assertEqual({**DEFAULTS, CONNECTIONS: "off", LOCK: True}, done["settings"])      # the lock turned cloud connections off in the same version
        record = self.store.current()
        self.assertEqual(("locked", True, False), (record.state, record.locked, record.cloud_connections_on))
        with self.assertRaisesRegex(SettingsError, "air-gapped lock is on"):
            self.change({CONNECTIONS: "on"})
        self.assertEqual("off", self.store.current().values[CONNECTIONS])

    def test_setting_the_lock_and_connections_on_together_is_refused_on_an_unlocked_controller(self) -> None:
        with self.assertRaisesRegex(SettingsError, "cannot be set and cloud connections turned on together"):
            self.change({CONNECTIONS: "on", LOCK: True})
        self.assertEqual(0, self.store.current().version)

    def test_the_lock_is_removed_only_when_the_caller_may_and_never_turns_cloud_back_on(self) -> None:
        self.change({LOCK: True})
        with self.assertRaisesRegex(LockRefused, "only at the workstation command line or by the emergency administrator, not from an admin device"):
            self.change({LOCK: False})
        self.assertTrue(self.store.current().locked)
        done = self.change({LOCK: False}, remove_lock=True)
        self.assertEqual({**DEFAULTS, CONNECTIONS: "off", LOCK: False}, done["settings"])
        self.assertEqual("off", self.store.current().state)

    def test_an_unreadable_record_means_no_cloud_and_blocks_changes(self) -> None:
        self.change({CONNECTIONS: "on"})
        good = {CONNECTIONS: "on", LOCK: False}
        bad_rows = (("digest mismatch", json.dumps(good, sort_keys=True, separators=(",", ":")), "0" * 64),
                    ("unknown key", json.dumps({**good, "x": 1}, sort_keys=True, separators=(",", ":")), digest_of_values({**good, "x": 1})),
                    ("not json", "{not json", "1" * 64),
                    ("bad value", json.dumps({CONNECTIONS: "sure", LOCK: False}, sort_keys=True, separators=(",", ":")), digest_of_values({CONNECTIONS: "sure", LOCK: False})))
        for label, document, digest in bad_rows:
            with self.subTest(label), closing(sqlite3.connect(self.path)) as connection:
                version = connection.execute("SELECT MAX(version) FROM controller_settings_versions").fetchone()[0] + 1
                connection.execute("INSERT INTO controller_settings_versions VALUES(?,?,?,?,?,?,?)", (version, document, digest, version - 1, "t", "tamper", "x"))
                connection.commit()
                record = self.store.current()
                self.assertFalse(record.readable, label)
                self.assertFalse(record.cloud_connections_on, label)
                self.assertEqual("unreadable", record.state)
                with self.assertRaisesRegex(SettingsError, "cannot be read safely"):
                    self.store.change({CONNECTIONS: "off"}, based_on=record.version, actor="Alex", reason="x", may_remove_lock=True)
                with self.assertRaisesRegex(SettingsError, "cannot be read safely"):
                    self.store.export()

    def test_a_database_that_cannot_be_read_is_unreadable_not_an_error(self) -> None:
        class Broken:
            def query(self, *args, **kwargs):
                raise sqlite3.OperationalError("disk I/O error")

        record = SettingsStore(Broken()).current()
        self.assertEqual(("unreadable", False), (record.state, record.cloud_connections_on))

    def test_the_stored_history_is_immutable(self) -> None:
        self.change({CONNECTIONS: "on"})
        with closing(sqlite3.connect(self.path)) as connection:
            for statement in ("UPDATE controller_settings_versions SET changed_by='x'", "DELETE FROM controller_settings_versions"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_export_holds_the_version_and_values_and_no_secret_and_import_round_trips(self) -> None:
        self.change({CONNECTIONS: "on"})
        document = self.store.export()
        self.assertEqual({"schema_version", "kind", "version", "digest", "settings"}, set(document))
        self.assertEqual((EXPORT_KIND, 1, {**DEFAULTS, CONNECTIONS: "on", LOCK: False}), (document["kind"], document["version"], document["settings"]))
        text = json.dumps(document).lower()
        for word in ("token", "passphrase", "secret", "password", "key"):
            self.assertNotIn(word, text.replace("kind", "").replace("keys.admin_entry", "").replace("keys.openbao", ""))      # (the setting names contain "key"; no value does)
        document["settings"][CONNECTIONS] = "off"
        plan, updates = self.store.import_plan(document)
        self.assertEqual((("cloud.connections",), 1, None), (plan.changed, plan.based_on, plan.blocked))
        self.assertIn("Cloud connections (agent command-line tools and hosted APIs): on → off", plan.lines[0])
        done = self.store.import_document(document, actor="Alex", reason="imported from settings.json")
        self.assertEqual((2, ["cloud.connections"]), (done["version"], done["changed"]))
        self.assertEqual("off", self.store.current().state)

    def test_an_import_based_on_an_outdated_version_or_with_unknown_fields_is_refused(self) -> None:
        document = self.store.export()
        self.change({CONNECTIONS: "on"})
        with self.assertRaisesRegex(SettingsOutdated, "based on settings version 0, but the controller is at version 1"):
            self.store.import_plan(document)
        current = self.store.export()
        for label, broken, words in (("wrong kind", {**current, "kind": "other"}, "not a ForgeCommand settings export"), ("extra field", {**current, "note": "x"}, "unsupported field"),
                                     ("unknown setting", {**current, "settings": {"cloud.x": "on"}}, "not a setting"), ("bad value", {**current, "settings": {CONNECTIONS: "yes please"}}, "either on or off"),
                                     ("no version", {k: v for k, v in current.items() if k != "version"}, "does not say which version"), ("not an object", ["x"], "not a ForgeCommand settings export"),
                                     ("empty", {**current, "settings": {}}, "no settings in it")):
            with self.subTest(label), self.assertRaisesRegex(SettingsError, words):
                self.store.import_plan(broken)
        self.assertEqual(1, self.store.current().version)

    def test_an_import_may_not_remove_the_lock_for_a_caller_who_may_not(self) -> None:
        self.change({LOCK: True})
        document = self.store.export()
        document["settings"][LOCK] = False
        with self.assertRaises(LockRefused):
            self.store.import_document(document, actor="Alex", reason="x", may_remove_lock=False)
        with self.assertRaises(LockRefused):      # the default cannot remove the lock either: the caller must say it may
            self.store.import_document(document, actor="Alex", reason="x")
        self.assertTrue(self.store.current().locked)
        done = self.store.import_document(document, actor="Alex", reason="from the workstation", may_remove_lock=True)
        self.assertFalse(done["settings"][LOCK])

    def test_a_second_writer_taking_the_same_version_gets_the_plain_outdated_message(self) -> None:
        self.change({CONNECTIONS: "on"})
        stale = SettingsStore(self.db)
        real = stale.current
        before = self.store.current()
        self.change({CONNECTIONS: "off"})                      # the other writer got version 2 first
        stale.current = lambda connection=None: before if connection is not None else real()    # type: ignore[method-assign]  # this writer still sees version 1 inside its transaction
        with self.assertRaisesRegex(SettingsOutdated, "These settings changed since you looked; review them again."):
            stale.change({CONNECTIONS: "off"}, based_on=1, actor="Alex", reason="late", may_remove_lock=False)
        self.assertEqual(2, self.store.current().version)


if __name__ == "__main__":
    unittest.main()
