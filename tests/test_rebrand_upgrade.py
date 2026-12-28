"""Stage 7 rebrand: identity, alias, and pre-rebrand upgrade guarantees."""
from __future__ import annotations

import tests  # noqa: F401  (defaults FORGECOMMAND_OUTPUT=json: these tests parse CLI stdout)
import gc
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import forgecommand
from forgecommand.cli import main
from tests import fast_fixtures
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.runtime.omp import LEGACY_ALIASES

REPOSITORY = Path(__file__).resolve().parents[1]
LEGACY_REPOSITORY_ID = "example-owner/herdr-conductor"
LEGACY_INTEGRATION_BRANCH = "herdr-integration/example-owner-herdr-conductor/T-OLD/attempt-1"
LEGACY_SOCKET = "/tmp/herdr-acp-0123456789abcdef/runner-attempt-old/control.sock"
# A pre-rebrand controller.json, frozen verbatim: it carries the upstream-Herdr
# session key that the renamed code must keep reading.
LEGACY_CONTROLLER_JSON = {
    "schema_version": "1.0", "rollout_mode": "SHADOW", "herdr_session": "dev-agents",
    # FR-31: the OMP paths have no built-in default; a pre-rebrand workstation root already names them explicitly.
    "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
    "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1,
                      "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"},
}


def _tables(path: Path) -> dict[str, str]:
    with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        return {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name} ORDER BY rowid")], sort_keys=True, default=str) for name in names}


class PreRebrandRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "legacy-root"
        # Pre-rebrand configuration: the repository's own (unrenamed) registry,
        # policy, retry policy and a frozen controller.json.
        fast_fixtures.copy_config(REPOSITORY / "config", self.root / "config")
        (self.root / "config" / "controller.json").write_text(json.dumps(LEGACY_CONTROLLER_JSON))
        registry = json.loads((self.root / "config" / "repositories.json").read_text())
        # The shipped registry now uses the current id (D-015); the pre-rebrand
        # root keeps the id its registry, tasks and ledgers were written with.
        registry["repositories"][LEGACY_REPOSITORY_ID] = registry["repositories"].pop("example/forgecommand")
        self.assertIn(LEGACY_REPOSITORY_ID, registry["repositories"])
        checkout = Path(self.temp.name) / "checkout"
        subprocess.run(["git", "init", "-q", "-b", "main", str(checkout)], check=True)
        subprocess.run(["git", "-C", str(checkout), "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "base"], check=True)
        registry["repositories"][LEGACY_REPOSITORY_ID]["local_checkout"] = str(checkout)
        (self.root / "config" / "repositories.json").write_text(json.dumps(registry))
        # Schema 30 produced by the existing migration path (Controller start
        # migrates and syncs the registry), then legacy persisted identifiers
        # written exactly as pre-rebrand code stored them.
        self.database_path = Settings.from_root(self.root).database
        seed = Controller.from_root(self.root)
        seed.add_task(task_id="T-OLD", repository_id=LEGACY_REPOSITORY_ID, objective="pre-rebrand task", risk_class="LOW")
        del seed
        gc.collect()
        connection = sqlite3.connect(self.database_path)
        with connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('attempt-old','T-OLD',1,'dispatch-old',?,'/nonexistent/result.json','{}','0.1.0','p','1.1','VERIFIED')", ("b" * 40,))
            connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,herdr_workspace_id,herdr_pane_id,created_at) VALUES('w-old',?,'m','{}','IDLE','ws-1','pane-1','2026-01-01T00:00:00+00:00')", (LEGACY_ALIASES[0],))
            connection.execute(
                "INSERT INTO integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at,branch_name,worktree_path) "
                "VALUES('integration-old',?,'T-OLD','attempt-old',?,?,'SIMULATED','2026-01-01T00:00:00+00:00',?,'/nonexistent/worktree')",
                (LEGACY_REPOSITORY_ID, "a" * 40, "b" * 40, LEGACY_INTEGRATION_BRANCH),
            )
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,control_socket_path,token_digest,started_at,evidence_json) "
                "VALUES('runner-attempt-old','T-OLD','attempt-old','dispatch-old','omp-acp',1,?,'EXITED',?,?,'2026-01-01T00:00:00+00:00','{}')",
                ("c" * 64, LEGACY_SOCKET, "d" * 64),
            )
        # Settle the fixture before taking the baseline: close every fixture
        # connection and fold the WAL into the main file, so a later implicit
        # close/checkpoint cannot be mistaken for a write by the code under test.
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.close()
        gc.collect()
        self.before_tables = _tables(self.database_path)
        self.before_bytes = self.database_path.read_bytes()
        wal = self.database_path.with_name(self.database_path.name + "-wal")
        self.before_wal = wal.read_bytes() if wal.exists() else b""
        self.before_config = {p.name: p.read_bytes() for p in (self.root / "config").glob("*.json")}

    def test_fixture_is_schema_30_with_legacy_identifiers(self) -> None:
        with sqlite3.connect(self.database_path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30)
        self.assertIn(LEGACY_INTEGRATION_BRANCH, self.before_tables["integration_jobs"])

    def test_settings_load_the_unchanged_legacy_configuration(self) -> None:
        settings = Settings.from_root(self.root)
        self.assertEqual("dev-agents", settings.herdr_session)  # upstream Herdr session name is preserved
        self.assertEqual(self.before_config, {p.name: p.read_bytes() for p in (self.root / "config").glob("*.json")})

    def test_read_only_status_opens_the_legacy_database_without_touching_it(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            status = main(["--root", str(self.root), "status"])
        self.assertEqual(0, status)
        body = json.loads(output.getvalue())
        self.assertTrue(body["read_only"])
        self.assertEqual(CURRENT_SCHEMA_VERSION, body["database_schema_version"])
        self.assertEqual("ok", body["database_integrity"])
        self.assertEqual(self.before_bytes, self.database_path.read_bytes())
        self.assertEqual(self.before_tables, _tables(self.database_path))
        wal = self.database_path.with_name(self.database_path.name + "-wal")
        self.assertEqual(self.before_wal, wal.read_bytes() if wal.exists() else b"")

    def test_controller_construction_keeps_every_persisted_identifier(self) -> None:
        controller = Controller.from_root(self.root)
        self.assertEqual("dev-agents", controller.settings.herdr_session)
        after = _tables(self.database_path)
        for name, rows in self.before_tables.items():
            if name == "audit_events":
                continue  # construction may append audit evidence; existing rows must remain a prefix
            self.assertEqual(rows, after[name], f"{name} was rewritten")
        before_audit = json.loads(self.before_tables["audit_events"])
        self.assertEqual(before_audit, json.loads(after["audit_events"])[: len(before_audit)])
        for needle in (LEGACY_REPOSITORY_ID, LEGACY_INTEGRATION_BRANCH, LEGACY_SOCKET):
            self.assertIn(needle, "".join(after.values()))
        self.assertEqual(self.before_config, {p.name: p.read_bytes() for p in (self.root / "config").glob("*.json")})
        with sqlite3.connect(self.database_path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])


class IdentityTests(unittest.TestCase):
    def test_version_prints_product_name_and_exits_zero(self) -> None:
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as stopped:
            main(["--version"])
        self.assertEqual(0, stopped.exception.code)
        self.assertEqual(f"ForgeCommand {forgecommand.__version__}\n", output.getvalue())

    def test_forgecommand_wrapper_runs_in_a_source_checkout(self) -> None:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        env.pop("PYTHONPATH", None)
        run = subprocess.run([str(REPOSITORY / "bin" / "forgecommand"), "--version"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, run.returncode)
        self.assertEqual(f"ForgeCommand {forgecommand.__version__}\n", run.stdout)
        self.assertEqual("", run.stderr)

    def test_legacy_command_name_is_not_shipped(self) -> None:
        # BREAK (operator decision): the pre-rebrand herdr-conductor command
        # was never deployed beyond the operator's workstation, so no alias.
        self.assertFalse((REPOSITORY / "bin" / "herdr-conductor").exists())
        import forgecommand.cli as cli
        self.assertFalse(hasattr(cli, "legacy_main"))

    def test_old_import_path_is_gone(self) -> None:
        self.assertFalse((REPOSITORY / "src" / "herdr_conductor").exists())
        result = subprocess.run([sys.executable, "-B", "-c", "import herdr_conductor"], capture_output=True, text=True,
                                env={**os.environ, "PYTHONPATH": str(REPOSITORY / "src")}, timeout=60)
        self.assertNotEqual(0, result.returncode)

    def test_package_metadata_identity(self) -> None:
        import tomllib
        project = tomllib.loads((REPOSITORY / "pyproject.toml").read_text())["project"]
        self.assertEqual("forgecommand", project["name"])
        self.assertEqual([{"name": "ChainFire Labs"}], project["authors"])
        self.assertTrue(project["description"].startswith("ForgeCommand"))
        # FC-37.4 (D-107): the same two commands, now declared as entry points instead of script-files.
        document = tomllib.loads((REPOSITORY / "pyproject.toml").read_text())
        self.assertEqual({"forgecommand": "forgecommand.entry:cli", "forgecommand-worker": "forgecommand.entry:worker"}, document["project"]["scripts"])
        self.assertNotIn("script-files", document["tool"]["setuptools"])

    def test_acp_socket_prefix_fits_the_unix_socket_limit_in_the_worst_case(self) -> None:
        namespace = hashlib.sha256(b"/any/root").hexdigest()[:16]
        runner_id = "runner-attempt-" + "0" * 36
        path = f"/tmp/forgecommand-acp-{namespace}/{runner_id}/control.sock"
        self.assertLess(len(path.encode()), 108)

    def test_service_identity_strings(self) -> None:
        import logging
        from forgecommand import desktop_notifications, service
        self.assertEqual("forgecommand", service.LOG.name)
        self.assertEqual("forgecommand", desktop_notifications._LOG.name)
        self.assertTrue((REPOSITORY / "systemd" / "forgecommand.service").is_file())
        self.assertFalse((REPOSITORY / "systemd" / "herdr-conductor.service").exists())
        unit = (REPOSITORY / "systemd" / "forgecommand.service").read_text()
        self.assertIn("Description=ForgeCommand", unit)
        self.assertIn("bin/forgecommand serve", unit)
        self.assertIsInstance(logging.getLogger("forgecommand"), logging.Logger)


if __name__ == "__main__":
    unittest.main()
