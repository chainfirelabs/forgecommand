import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand.adapter_contracts import AssistantAdapterProfile
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.environment_contracts import payload_sha256

D = "a" * 64


def profile(kind="codex-cli"):
    payload = {"adapter_id":"codex-default-v1","adapter_kind":kind,"adapter_protocol":"herdr-structured-assistant-v1","executable":"/opt/codex","endpoint_binding":None,"provider":"openai","model":"model","build":"build","harness_digest":D,"configuration_digest":D,"roles":["planner"],"capabilities":{"structured_output":True,"tools_disabled":True,"read_only":True,"cancellation":True,"offline":False,"usage_reporting":False},"limits":{"timeout_seconds":1,"input_bytes":1,"output_bytes":1,"stderr_bytes":1,"max_concurrency":1},"network_policy":"PROVIDER_REQUIRED","credential_profile_id":"opaque-profile","qualification_binding":None}
    return {"schema_version":"1.0","object_id":"codex-default-v1","payload":payload,"payload_sha256":payload_sha256(payload)}


class AdapterCliTests(unittest.TestCase):
    def call(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(list(argv))
        return code, json.loads(output.getvalue())

    def test_parser_and_help_expose_only_read_only_surface(self):
        parser = cli.build_parser()
        self.assertEqual(parser.parse_args(["assistant-adapter","validate","x.json"]).adapter_command, "validate")
        self.assertIn("assistant-adapter", parser.format_help())
        self.assertNotIn("conformance", parser.format_help())

    def test_validate_is_pure_and_resolves_compiled_implementation(self):
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "profile.json"; source.write_text(json.dumps(profile()))
            with patch.object(cli, "_runtime_components", side_effect=AssertionError("controller")):
                code, body = self.call("assistant-adapter", "validate", str(source))
            self.assertEqual(code, 0); self.assertEqual(body["implementation_id"], "codex-cli-v1")
            self.assertFalse((Path(root) / "profile.json-wal").exists())

    def test_validate_rejects_malformed_and_uncompiled_profile(self):
        with tempfile.TemporaryDirectory() as root:
            bad = Path(root) / "bad.json"; bad.write_text("{}")
            self.assertEqual(self.call("assistant-adapter", "validate", str(bad))[0], 1)
            unsupported = profile("claude-code-cli"); path = Path(root) / "unsupported.json"; path.write_text(json.dumps(unsupported))
            self.assertEqual(self.call("assistant-adapter", "validate", str(path))[0], 1)

    def test_list_show_are_existing_database_uri_read_only_and_bounded(self):
        with tempfile.TemporaryDirectory() as root:
            db_path = Path(root) / "ledger.db"; db = Database(db_path); db.migrate()
            item = AssistantAdapterProfile.from_object(profile())
            from forgecommand.adapter_ledger import AdapterEvidenceLedger
            AdapterEvidenceLedger(db).append_assistant_profile(item, actor="op", reason="test")
            # The CLI deliberately refuses live WAL sidecars; make this
            # fixture a clean closed database rather than a live writer.
            import sqlite3
            with sqlite3.connect(db_path) as connection:
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            for suffix in ("-wal", "-shm"):
                Path(str(db_path) + suffix).unlink(missing_ok=True)
            with patch.object(cli, "_runtime_components", side_effect=AssertionError("controller")), patch.object(Database, "migrate", side_effect=AssertionError("migrate")):
                code, rows = self.call("assistant-adapter", "list", "--database", str(db_path))
                shown, detail = self.call("assistant-adapter", "show", "codex-default-v1", "--database", str(db_path))
            self.assertEqual(code, 0); self.assertEqual(len(rows["items"]), 1); self.assertTrue(rows["schema_version"]); self.assertEqual(shown, 0)
            self.assertEqual(detail["profile"]["object_id"], "codex-default-v1")
            self.assertNotIn("secret", json.dumps(detail).lower())

    def test_missing_and_future_database_fail_without_creation(self):
        with tempfile.TemporaryDirectory() as root:
            missing = Path(root) / "missing.db"
            self.assertEqual(self.call("runtime-adapter", "list", "--database", str(missing))[0], 1)
            self.assertFalse(missing.exists())
            future = Path(root) / "future.db"; future.touch()
            import sqlite3
            with sqlite3.connect(future) as connection: connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION + 1}")
            self.assertEqual(self.call("runtime-adapter", "list", "--database", str(future))[0], 1)
