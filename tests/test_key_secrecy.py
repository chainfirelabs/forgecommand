"""Stage 17b.2 (D-027, D-040): a key's value never appears anywhere but its source.

A value is seeded into a test, the whole key lifecycle is run (add, list, show, connect a hosted API, test it, use it for a job, have the provider refuse it, rotate it, fail a rotation,
remove nothing), and then everything the test produced is searched: every captured output, every log record, the command line's own result log, every text column of every table of the
controller database (other than the ciphertext columns of the encrypted source), the database file itself, the whole controller directory, and a backup.  The value is looked for as typed,
as hex, as base64 and as a URL-encoded string.  A key's value in the ciphertext columns is not text: those hold ciphertext, which does not contain it.
"""
from __future__ import annotations

import base64
import json
import logging
import shutil
import sqlite3
import tempfile
import unittest
import urllib.parse
from contextlib import closing
from pathlib import Path

from forgecommand import backups
from forgecommand.answer_model import AnswerModel, CallHandle
from forgecommand.job_routes import JobRoutes
from tests import fast_fixtures
from tests.job_world import assign, qualify
from tests.keys_world import SEEDED, SEEDED_NEW
from tests.test_key_cli import KeysCliWorld

OTHER = "sk-test-NEVER-ACCEPTED-0f1e2d3c"
CIPHERTEXT_COLUMNS = {("api_key_versions", "ciphertext_hex"), ("api_key_versions", "nonce_hex"), ("api_key_versions", "tag_hex")}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def forms(value: str) -> set[str]:
    raw = value.encode("utf-8")
    return {value, raw.hex(), base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("="), urllib.parse.quote(value, safe=""), value[::-1]}


class Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.text: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.text.append(record.getMessage() + " " + " ".join(str(item) for item in (record.args or ())))


class SeededValueNeverAppearsTests(KeysCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.outputs: list[str] = []
        self.captured = Capture()
        logging.getLogger().addHandler(self.captured)
        self.addCleanup(logging.getLogger().removeHandler, self.captured)

    def cli(self, *args, **kwargs):          # every command's whole output is kept for the search
        code, out, err = super().cli(*args, **kwargs)
        self.outputs.extend([out, err])
        return code, out, err

    def scenario(self) -> None:
        provider = self.provider(models=("model-one",))
        provider.accepted = [SEEDED_NEW]
        provider.reply = lambda system, user: "An answer. " + SEEDED        # a hostile model that repeats the key in its words is a model's text, but the key must not come from the controller
        self.assertEqual(0, self.run_cli("secrets", "add", "hosted-one", "--source", "encrypted", "--host", "localhost", "--yes", value=SEEDED)[0])
        self.cloud_on()
        self.assertEqual(0, self.cli("repo", "cloud", "grant", "example/forgecommand", "--yes")[0])
        self.add_connection(provider)
        for args in (("secrets", "list"), ("secrets", "show", "hosted-one"), ("models", "list"), ("models", "test", "hosted-a"), ("secrets", "test", "hosted-one"), ("jobs", "show")):
            self.assertEqual(0, self.cli(*args, json_output=args == ("secrets", "list"))[0], args)
        # a job call through the hosted entry
        routes = JobRoutes(lambda: self.controller)
        connection = self.store().current().connections[0]
        qualify(routes, connection, "answerer")
        assign(self.db, [connection], {"answerer": ["hosted-a"]})
        AnswerModel(lambda: self.controller, jobs=routes).answer("Why?", CallHandle(), repository_id="example/forgecommand")
        # the provider refuses the key (its error body repeats the key), then the key is replaced
        provider.queue = [(401, {})]
        self.cli("secrets", "test", "hosted-one")
        self.cli("secrets", "list", json_output=False)
        self.cli("jobs", "show", json_output=False)
        self.assertEqual(0, self.run_cli("secrets", "rotate", "hosted-one", "--yes", value=SEEDED_NEW)[0])
        provider.key = SEEDED_NEW
        # a rotation that fails its proof
        self.assertEqual(1, self.run_cli("secrets", "rotate", "hosted-one", "--yes", value=OTHER, json_output=False)[0])
        self.cli("secrets", "show", "hosted-one", json_output=False)

    def searchable(self) -> dict[str, str]:
        found: dict[str, str] = {"outputs": "\n".join(self.outputs), "logs": "\n".join(self.captured.text)}
        with closing(sqlite3.connect(self.db.path)) as connection:
            for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
                columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
                for row in connection.execute(f"SELECT * FROM {table}"):
                    for column, value in zip(columns, row):
                        if (table, column) in CIPHERTEXT_COLUMNS:
                            continue
                        found[f"{table}.{column}"] = found.get(f"{table}.{column}", "") + "\n" + (value.decode("latin-1") if isinstance(value, bytes) else str(value))
        return found

    def files(self, *roots: Path) -> dict[str, bytes]:
        return {str(path): path.read_bytes() for root in roots for path in root.rglob("*") if path.is_file() and not path.is_symlink()}

    def assert_never(self, haystacks: dict[str, str | bytes], values: tuple[str, ...]) -> None:
        for value in values:
            for variant in forms(value):
                for where, text in haystacks.items():
                    needle: str | bytes = variant if isinstance(text, str) else variant.encode()
                    self.assertNotIn(needle, text, f"{variant[:14]}... was found in {where}")

    def test_the_seeded_values_appear_nowhere_the_test_produced(self) -> None:
        self.scenario()
        self.assert_never(self.searchable(), (SEEDED, SEEDED_NEW, OTHER))
        self.assertIn("api_key_versions.version_id", self.searchable())
        self.assertIn("job_route_evidence.key_name", self.searchable())
        # the database file and the whole controller directory (the ciphertext is not the value; the controller key file is a different secret)
        self.assert_never({**self.files(self.root), **self.files(Path(self.db.path).parent)}, (SEEDED, SEEDED_NEW, OTHER))
        # a backup of the database and the configuration
        destination = Path(tempfile.mkdtemp(prefix="fc-backup-"))
        self.addCleanup(shutil.rmtree, destination, True)
        done = backups.create_backup(self.controller.settings, dest_dir=destination, include_config=True)
        self.assertIn("hosted-one", done["excluded_secret_refs"])                       # the backup lists the key's name, never its value
        files = self.files(destination)
        self.assertTrue(files)
        self.assert_never(files, (SEEDED, SEEDED_NEW, OTHER))
        self.assertFalse([path for path in files if path.endswith("credential-key")], "the controller key is never in a backup")

    def test_the_search_itself_would_find_a_leak_in_any_of_its_forms(self) -> None:
        for leak in (SEEDED, SEEDED.encode().hex(), base64.b64encode(SEEDED.encode()).decode(), urllib.parse.quote(SEEDED, safe=""), SEEDED[::-1]):
            with self.assertRaises(AssertionError):
                self.assert_never({"somewhere": "prefix " + leak + " suffix"}, (SEEDED,))
            with self.assertRaises(AssertionError):
                self.assert_never({"a file": ("prefix " + leak).encode()}, (SEEDED,))
        self.assert_never({"clean": "nothing to see"}, (SEEDED,))

    def test_the_route_evidence_and_the_audit_trail_hold_the_key_name_and_version_and_nothing_more(self) -> None:
        self.scenario()
        rows = [dict(row) for row in self.db.query("SELECT key_name,key_version FROM job_route_evidence WHERE key_name IS NOT NULL")]
        self.assertTrue(rows)
        self.assertEqual({"hosted-one"}, {row["key_name"] for row in rows})
        self.assertTrue(all(1 <= len(row["key_version"]) <= 40 for row in rows))
        events = {row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'API_KEY%'")}
        self.assertLessEqual({"API_KEY_ADDED", "API_KEY_ROTATED", "API_KEY_REFUSED_BY_PROVIDER", "API_KEY_VERSION_DISCARDED"}, events)

    def test_the_command_line_result_log_is_redacted_and_holds_no_value(self) -> None:
        self.scenario()
        logs = list((self.root / ".runtime" / "logs" / "cli").glob("*.jsonl"))
        self.assertTrue(logs)
        text = "\n".join(path.read_text() for path in logs)
        self.assertIn("hosted-one", text)
        for entry in text.splitlines():
            json.loads(entry)
        self.assert_never({"cli log": text}, (SEEDED, SEEDED_NEW, OTHER))


if __name__ == "__main__":
    unittest.main()
