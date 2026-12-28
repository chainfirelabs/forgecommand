"""FC-22.4 (D-067): the setting ``work.stop_unconfirmed_after_seconds``.

How long a stop request may stand before the Agent Map says "Unable to confirm the stop".  An integer from 30 to 3,600, 120 by default.  It only changes what is shown.  It follows the plumbing of the
other settings: a built-in default, a plain refusal with an example, words in the history and the preview, an audit row for each change, the command-line allowlist, and older settings documents that do not
have it keep their digest.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import settings_store as settings_module
from forgecommand.database import Database
from forgecommand.settings_store import (CONNECTIONS, DEFAULTS, STOP_UNCONFIRMED, SettingsInvalid, SettingsStore, digest_of_values, parse_value, value_words)
from tests import fast_fixtures
from tests.test_settings_cli import SettingsCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TheSetting(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "controller.sqlite3")
        self.db.migrate()
        self.store = SettingsStore(self.db)

    def change(self, updates: dict, reason: str = "test") -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason=reason, may_remove_lock=False)

    def test_the_name_and_the_default(self) -> None:
        self.assertEqual("work.stop_unconfirmed_after_seconds", STOP_UNCONFIRMED)
        self.assertEqual(120, DEFAULTS[STOP_UNCONFIRMED])
        self.assertEqual((120, 30, 3_600), (settings_module.STOP_UNCONFIRMED_DEFAULT, settings_module.STOP_UNCONFIRMED_MIN, settings_module.STOP_UNCONFIRMED_MAX))
        record = self.store.current()
        self.assertEqual(120, record.stop_unconfirmed_after_seconds)
        self.assertIn(STOP_UNCONFIRMED, settings_module.SETTING_WORDS)

    def test_the_bounds_are_accepted(self) -> None:
        for value in (30, 31, 120, 3_599, 3_600):
            self.assertEqual(value, parse_value(STOP_UNCONFIRMED, value))

    def test_29_3601_text_and_booleans_are_refused_in_plain_words_with_an_example(self) -> None:
        for value in (29, 3_601, 0, -1, "120", "soon", "", None, True, False, 120.0, 90.5, [120], {"seconds": 120}):
            with self.subTest(value=value), self.assertRaises(SettingsInvalid) as caught:
                parse_value(STOP_UNCONFIRMED, value)
            message = str(caught.exception)
            self.assertIn("whole number of seconds from 30 to 3,600", message)
            self.assertIn("Nothing was changed.", message)
            self.assertIn("Example: forgecommand settings set work.stop_unconfirmed_after_seconds 120", message)

    def test_a_change_is_a_new_version_with_words_a_note_and_an_audit_row(self) -> None:
        plan = self.store.plan({STOP_UNCONFIRMED: 600})
        self.assertEqual((STOP_UNCONFIRMED,), plan.changed)
        self.assertTrue(any("600 seconds" in line for line in plan.lines), plan.lines)
        self.assertTrue(any("only what is shown" in note for note in plan.notes), plan.notes)
        done = self.change({STOP_UNCONFIRMED: 600}, "slow machines")
        self.assertEqual(1, done["version"])
        record = self.store.current()
        self.assertEqual(600, record.stop_unconfirmed_after_seconds)
        rows = self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id")
        self.assertEqual(1, len(rows))
        self.assertEqual({"version": 1, "was_version": 0, "changes": {STOP_UNCONFIRMED: {"was": 120, "now": 600}}}, json.loads(rows[0]["details_json"]))
        self.assertIn("120 seconds", self.store.history()[0]["changes"][0])

    def test_the_same_value_changes_nothing(self) -> None:
        self.assertEqual(0, self.store.plan({STOP_UNCONFIRMED: 120}).changed.__len__())
        self.change({CONNECTIONS: "on"})
        self.assertEqual((), self.store.plan({STOP_UNCONFIRMED: 120}).changed)

    def test_an_older_document_without_the_key_keeps_its_digest_and_reads_the_default(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (STOP_UNCONFIRMED, settings_module.COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}      # (FC-23.1, FC-24 and FC-27.1 added newer keys after this one)
        self.assertEqual(settings_module.PRE_STOP_KEYS, frozenset(before))
        document = {**before, CONNECTIONS: "on"}
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')", (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
            connection.commit()
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual(digest_of_values(document), record.digest)                          # (the digest of the document as it was stored)
        self.assertEqual(120, record.stop_unconfirmed_after_seconds)
        self.change({STOP_UNCONFIRMED: 45})                                                    # (the first change after the upgrade stores the new key and keeps the old values)
        stored = json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0])
        self.assertEqual(set(DEFAULTS), set(stored))
        self.assertEqual(("on", 45), (stored[CONNECTIONS], stored[STOP_UNCONFIRMED]))

    def test_a_stored_value_that_is_not_in_range_makes_the_record_unreadable_not_a_new_deadline(self) -> None:
        for bad in (10, 4_000, "120", True):
            document = {**DEFAULTS, STOP_UNCONFIRMED: bad}
            record = SettingsStore._record({"document_json": json.dumps(document), "document_digest": digest_of_values(document), "version": 9, "changed_at": "t", "changed_by": "x", "reason": "r"})
            self.assertFalse(record.readable, bad)
            self.assertEqual(120, record.stop_unconfirmed_after_seconds, bad)                  # (an unreadable record falls back to the default, never to "no deadline")

    def test_export_and_import_round_trip_the_value(self) -> None:
        self.change({STOP_UNCONFIRMED: 900})
        exported = self.store.export()
        self.assertEqual(900, exported["settings"][STOP_UNCONFIRMED])
        self.assertEqual(900, self.store.current().values[STOP_UNCONFIRMED])

    def test_the_words(self) -> None:
        self.assertIn("300 seconds", value_words(STOP_UNCONFIRMED, 300))
        self.assertIn("unable to confirm the stop", value_words(STOP_UNCONFIRMED, 300))


class OnTheCommandLine(SettingsCliWorld):
    def test_it_can_be_set_with_a_number_and_is_audited(self) -> None:
        code, out, err = self.cli("settings", "set", STOP_UNCONFIRMED, "300", "--yes", "--reason", "slow machines")
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", 300), (result["status"], result["settings"][STOP_UNCONFIRMED]))
        self.assertEqual(300, self.store().current().stop_unconfirmed_after_seconds)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")))

    def test_numbers_out_of_range_and_text_are_refused_in_plain_words_and_nothing_changes(self) -> None:
        for value in ("29", "3601", "soon", "1.5", "true", "-30"):
            with self.subTest(value=value):
                code, out, _err = self.cli("settings", "set", STOP_UNCONFIRMED, value, "--yes")
                self.assertEqual(1, code, out)
                self.assertIn("whole number of seconds from 30 to 3,600", out)
        self.assertEqual(0, self.store().current().version)

    def test_the_bounds_are_accepted_on_the_command_line(self) -> None:
        for value in ("30", "3600"):
            code, out, err = self.cli("settings", "set", STOP_UNCONFIRMED, value, "--yes")
            self.assertEqual(0, code, out + err)
            self.assertEqual(int(value), self.store().current().stop_unconfirmed_after_seconds)

    def test_the_unknown_setting_message_names_it(self) -> None:
        code, out, _err = self.cli("settings", "set", "work.nope", "5", "--yes")
        self.assertEqual(1, code)
        self.assertIn(STOP_UNCONFIRMED, out)


if __name__ == "__main__":
    unittest.main()
