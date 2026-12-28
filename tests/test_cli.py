import unittest
import json
import copy
import shutil
import subprocess
import tempfile
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests.agent_tool_seam import make_dispatch_grade
from forgecommand.cli import _watch_objective, build_parser, main
from forgecommand.database import Database
from forgecommand.environment_contracts import FleetManifest, payload_sha256
from tests.test_environment_contracts import fleet_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CLITests(unittest.TestCase):
    def test_benchmark_run_preflight_rejects_before_database_or_root_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "not-created"
            plan = Path(directory) / "plan.json"
            plan.write_text(json.dumps({"plan_id":"run-one", "target_id":"target-one", "target_digest":"bogus", "pack":{}, "pack_digest":"bogus", "confirmation":"forged"}))
            before = {path.relative_to(directory): path.read_bytes() for path in Path(directory).rglob("*") if path.is_file()}
            output = StringIO()
            with patch("forgecommand.database.Database", side_effect=AssertionError("writer constructed")), redirect_stdout(output):
                status = main(["--root", str(root), "benchmark", "run", "--plan", str(plan), "--confirm", "forged", "--actor", "operator", "--reason", "run"])
            self.assertEqual(status, 1)
            self.assertFalse(root.exists())
            self.assertEqual(before, {path.relative_to(directory): path.read_bytes() for path in Path(directory).rglob("*") if path.is_file()})

    def test_benchmark_cli_changes_only_benchmark_tables_and_never_loads_controller(self):
        from forgecommand.benchmarks import BenchmarkTarget
        from forgecommand.config import Settings
        from forgecommand.database import Database
        from forgecommand.endpoints import EndpointCatalog
        from forgecommand.environment_contracts import EndpointManifest
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            database = Database(Settings.from_root(root).database); database.migrate()
            manifest_payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [{"endpoint_id": "local", "target": "http://127.0.0.1:11434/v1", "adapter": "openai-compatible-v1"}]}
            manifest = EndpointManifest.from_object({"schema_version": "1.0", "object_id": "endpoint-set", "payload": manifest_payload, "payload_sha256": payload_sha256(manifest_payload)})
            catalog = EndpointCatalog(database); catalog.import_manifest(manifest, actor="operator", reason="catalog")
            catalog.probe("endpoint-set", "local", actor="operator", reason="probe", observation_id="catalog-one", fetch=lambda *_: b'{"data":[{"id":"model-a"}]}')
            observed = database.query("SELECT payload_sha256 FROM endpoint_catalog_observations WHERE observation_id='catalog-one'")[0]["payload_sha256"]
            zero = "0" * 64
            target_payload = {"kind":"BenchmarkTarget","target_id":"target-one","manifest_id":"endpoint-set","manifest_digest":manifest.digest,"endpoint_id":"local","target_sha256":hashlib.sha256(b"http://127.0.0.1:11434/v1").hexdigest(),"catalog_observation_id":"catalog-one","catalog_observation_digest":observed,"model_id":"model-a","runtime_family":"openai-compatible","build_digest":None,"artifact_digest":zero,"harness_digest":zero,"config_digest":None,"hardware_digest":None,"resource_digest":None,"provenance":{"build":"UNKNOWN","artifact":"ATTESTED","harness":"OBSERVED","config":"UNKNOWN","hardware":"UNKNOWN","resource":"UNKNOWN"},"context_tokens":4096,"max_output_tokens":512,"parallelism":1,"runtime_instance_ids":["one"],"isolation":"process-isolated-v1"}
            target = {"schema_version":"1.0","object_id":"target-one","payload":target_payload,"payload_sha256":payload_sha256(target_payload)}
            target_path = root / "target.json"; target_path.write_text(json.dumps(target))
            with database.connect() as connection:
                names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
                before = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True) for name in names}
            config_before = {path.relative_to(root): path.read_bytes() for path in (root / "config").rglob("*") if path.is_file()}
            def response(_url, model, case):
                raw = json.dumps({"case": case["case_id"]}).encode()
                return {"content": case["fixture"]["required_output"], "model_id": model, "response_sha256": hashlib.sha256(raw).hexdigest()}
            output = StringIO()
            with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("controller")), patch("forgecommand.service.serve", side_effect=AssertionError("service")), patch("forgecommand.benchmarks.supervised_post", side_effect=response), redirect_stdout(output):
                self.assertEqual(main(["--root", str(root), "benchmark", "target", "import", "--input", str(target_path), "--actor", "operator", "--reason", "target"]), 0)
                output.seek(0); output.truncate(0)
                self.assertEqual(main(["--root", str(root), "benchmark", "plan", "--target-id", "target-one", "--run-id", "run-one"]), 0)
                plan = json.loads(output.getvalue()); plan_path = root / "plan.json"; plan_path.write_text(json.dumps(plan))
                output.seek(0); output.truncate(0)
                self.assertEqual(main(["--root", str(root), "benchmark", "run", "--plan", str(plan_path), "--confirm", plan["confirmation"], "--actor", "operator", "--reason", "run"]), 0)
            with database.connect() as connection:
                after = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True) for name in names}
            self.assertEqual({name for name in names if before[name] != after[name]}, {"benchmark_targets", "benchmark_runs", "benchmark_case_observations", "benchmark_outcomes", "role_recommendations"})
            self.assertEqual(config_before, {path.relative_to(root): path.read_bytes() for path in (root / "config").rglob("*") if path.is_file()})

    def test_endpoint_validate_is_pure_and_does_not_load_controller(self):
        payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [
            {"endpoint_id": "local-model", "target": "http://127.0.0.1:11434/v1", "adapter": "openai-compatible-v1"},
        ]}
        document = {"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "endpoint.json"; path.write_text(json.dumps(document))
            output = StringIO()
            with patch("forgecommand.cli._runtime_components", side_effect=AssertionError("controller loaded")), redirect_stdout(output):
                status = main(["endpoint", "validate", "--manifest", str(path)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "VALID")

    def test_endpoint_list_is_read_only_and_does_not_construct_database(self):
        from forgecommand.database import Database
        from forgecommand.config import Settings
        from forgecommand.endpoints import EndpointCatalog
        from forgecommand.environment_contracts import EndpointManifest
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            database = Database(Settings.from_root(root).database); database.migrate()
            payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [{"endpoint_id": "local-model", "target": "http://127.0.0.1:11434/v1", "adapter": "openai-compatible-v1"}]}
            item = EndpointManifest.from_object({"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)})
            EndpointCatalog(database).import_manifest(item, actor="operator", reason="catalog")
            output = StringIO()
            with patch("forgecommand.database.Database", side_effect=AssertionError("writer constructed")), redirect_stdout(output):
                status = main(["--root", str(root), "endpoint", "list"])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())[0]["manifest_id"], "endpoint-set")

    def test_endpoint_import_rejects_unauthorized_target_before_database_construction(self):
        payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [{"endpoint_id": "private-model", "target": "http://10.33.0.4:8000", "adapter": "openai-compatible-v1"}]}
        document = {"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "endpoint.json"; path.write_text(json.dumps(document)); output = StringIO()
            with patch("forgecommand.database.Database", side_effect=AssertionError("writer constructed")), redirect_stdout(output):
                status = main(["--root", directory, "endpoint", "import", "--manifest", str(path), "--actor", "operator", "--reason", "catalog"])
        self.assertEqual(status, 1)

    def test_environment_publication_commands_reach_controller_boundary(self):
        directory_holder = tempfile.TemporaryDirectory()
        self.addCleanup(directory_holder.cleanup)
        root = Path(directory_holder.name)
        # approve-local is a lock-owning command (FR-04c), so the root needs real settings to name its state directory.
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        intent_database = Database(root / "state" / "controller.sqlite3")
        intent_database.migrate()

        class FakeController:
            instance = None

            def __init__(self):
                self.calls = []
                # The write path now goes through the intent service, which needs the controller's database and state directory.
                self.settings = SimpleNamespace(root=root, database=str(root / "state" / "controller.sqlite3"))
                self.db = intent_database

            @classmethod
            def from_root(cls, _root):
                cls.instance = cls()
                return cls.instance

            def environment_publication_plan(self, execution_id, node_id, **kwargs):
                self.calls.append(("plan", execution_id, node_id, kwargs))
                return {"schema_version": "1.0", "payload_sha256": "a" * 64}

            def approve_environment_publication_local(self, plan, **kwargs):
                self.calls.append(("approve", plan, kwargs))
                return {"intent_id": "intent-one"}

        runtime = (Mock(), FakeController, Mock(), Mock(), Mock(), Mock(), Mock(), Mock())
        with tempfile.TemporaryDirectory() as directory:
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps({"schema_version": "1.0", "plan_digest": "a" * 64}))
            output = StringIO()
            with patch("forgecommand.cli._runtime_components", return_value=runtime), redirect_stdout(output):
                status = main([
                    "--root", str(root), "environment", "publication-plan", "execution-one", "node-one",
                    "--remote", "fixture", "--ref", "refs/heads/fixture",
                    "--expected-ref-sha", "ABSENT", "--actor", "operator",
                ])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue())["payload_sha256"], "a" * 64)
            self.assertEqual(FakeController.instance.calls[0][0], "plan")

            output = StringIO()
            with patch("forgecommand.cli._runtime_components", return_value=runtime), redirect_stdout(output):
                status = main([
                    "--root", str(root), "environment", "approve-local", "--plan", str(plan_path),
                    "--confirm", "a" * 64, "--actor", "operator", "--reason", "approved",
                ])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue()), {"intent_id": "intent-one", "reauthenticated_by": "local", "step_up_id": None})
            self.assertEqual(FakeController.instance.calls[0][0], "approve")

    def test_events_uses_pure_read_only_path_before_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config").mkdir()
            (root / "config" / "controller.json").write_text(json.dumps({
                "rollout_mode": "SHADOW", "runtime_dir": ".runtime",
                "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
                "omp_execution": {
                    "schema_version": "1.0", "transport": "acp", "protocol_version": 1,
                    "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1",
                },
            }))
            projected = {"schema_version": "1.0", "data": [], "meta": {}}
            with patch("forgecommand.queries.QueryService.project", return_value=projected), \
                 patch("forgecommand.cli._runtime_components", side_effect=AssertionError("controller loaded")):
                from contextlib import redirect_stdout
                from io import StringIO
                output = StringIO()
                with redirect_stdout(output):
                    status = main(["--root", str(root), "events", "--limit", "5", "--after", "2"])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue()), projected)
    def _status_root(self, directory, *, user_version=None):
        import hashlib
        import sqlite3
        from forgecommand.config import Settings
        from forgecommand.database import Database
        root = Path(directory)
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        database_path = Settings.from_root(root).database
        Database(database_path).migrate()
        connection = sqlite3.connect(database_path)
        if user_version is not None:
            connection.execute(f"PRAGMA user_version={int(user_version)}")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.close()
        for suffix in ("-wal", "-shm"):
            Path(f"{database_path}{suffix}").unlink(missing_ok=True)
        return root, database_path, lambda: hashlib.sha256(Path(database_path).read_bytes()).hexdigest()

    def _run_status(self, root):
        output = StringIO()
        with patch("forgecommand.cli._runtime_components", side_effect=AssertionError("controller loaded")), \
             patch("forgecommand.database.Database.migrate", side_effect=AssertionError("migrated")), \
             redirect_stdout(output):
            status = main(["--root", str(root), "status"])
        return status, json.loads(output.getvalue())

    def test_status_never_migrates_a_lower_schema_database_and_reports_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root, database_path, digest = self._status_root(directory, user_version=29)
            before = digest()
            status, payload = self._run_status(root)
            self.assertEqual(status, 1)
            self.assertEqual(payload["error"]["code"], "SCHEMA_MISMATCH")
            self.assertIn("never upgrades", payload["error"]["message"])
            self.assertIn("29", payload["error"]["message"])
            self.assertEqual(digest(), before)
            self.assertFalse(Path(f"{database_path}-wal").exists())
            self.assertFalse(Path(f"{database_path}-shm").exists())

    def test_status_reads_a_current_schema_database_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, digest = self._status_root(directory)
            before = digest()
            status, payload = self._run_status(root)
            self.assertEqual(status, 0)
            self.assertEqual(payload["tasks"], {})
            self.assertTrue(payload["read_only"])
            self.assertEqual(payload["rollout_mode"], "SHADOW")
            self.assertIs(payload["paused"], False)
            self.assertEqual(digest(), before)

    def test_status_integrity_comes_from_quick_check_and_fails_closed(self):
        import sqlite3 as real
        with tempfile.TemporaryDirectory() as directory:
            root, _, digest = self._status_root(directory)
            before = digest()
            from forgecommand import database as db_module
            original = db_module.read_only_connection

            def damaged(*args, **kwargs):
                from contextlib import contextmanager

                @contextmanager
                def wrapper():
                    with original(*args, **kwargs) as connection:
                        class Proxy:
                            def execute(self, sql, *a):
                                if sql == "PRAGMA quick_check":
                                    return iter([("row 3 missing from index x",)])
                                return connection.execute(sql, *a)
                        yield Proxy()
                return wrapper()

            with patch("forgecommand.database.read_only_connection", damaged):
                status, payload = self._run_status(root)
            self.assertEqual(status, 1)
            self.assertEqual(payload["error"]["code"], "INTEGRITY_FAILED")
            self.assertIn("row 3 missing", payload["error"]["message"])
            self.assertEqual(digest(), before)
            status, payload = self._run_status(root)
            self.assertEqual((status, payload["database_integrity"]), (0, "ok"))

    def test_status_reports_missing_database_without_creating_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            status, payload = self._run_status(root)
            self.assertEqual(status, 1)
            self.assertEqual(payload["error"]["code"], "DATABASE_MISSING")
            self.assertFalse((root / ".runtime").exists())

    def test_task_add_accepts_repeatable_dependencies(self):
        args = build_parser().parse_args([
            "task", "add", "--brief", "/tmp/brief.json",
            "--depends-on", "A", "--depends-on", "A2",
        ])

        self.assertEqual(args.depends_on, ["A", "A2"])

    def test_setup_profile_is_read_only_canonical_output(self):
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with redirect_stdout(output):
            status = main(["setup", "profile"])
        self.assertEqual(status, 0)
        profile = json.loads(output.getvalue())
        self.assertEqual(profile["object_id"], "forgecommand-workstation")
        self.assertEqual(profile["payload"]["rollout_mode"], "SHADOW")

    def test_serve_notification_flags_are_explicit_and_preserve_absolute_root(self):
        args = build_parser().parse_args([
            "serve", "--desktop-notifications", "--desktop-state-root", "/var/lib/forgecommand/state",
        ])
        self.assertTrue(args.desktop_notifications)
        self.assertEqual(args.desktop_state_root, "/var/lib/forgecommand/state")

    def test_fleet_confirm_activation_has_only_plan_bound_authority(self):
        args = build_parser().parse_args([
            "fleet", "confirm-activation", "--confirmation-id", "confirm-1",
            "--confirmation-type", "FLEET_ACTIVATION", "--plan", "/tmp/plan.json",
            "--expires-at", "2099-01-01T00:00:00+00:00", "--actor", "operator",
            "--reason", "approved",
        ])
        self.assertEqual(args.confirmation_type, "FLEET_ACTIVATION")
        self.assertFalse(hasattr(args, "fleet_id"))
        with self.assertRaises(SystemExit):
            build_parser().parse_args([
                "fleet", "confirm-activation", "--confirmation-id", "confirm-1",
                "--confirmation-type", "FLEET_ACTIVATION", "--plan", "/tmp/plan.json",
                "--expires-at", "2099-01-01T00:00:00+00:00", "--actor", "operator",
                "--reason", "approved", "--plan-digest", "forged",
            ])

    def test_public_fleet_cli_plan_confirmation_and_activation_are_plan_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "controller"
            source = Path(__file__).resolve().parents[1]
            fast_fixtures.copy_config(source / "config", root / "config")
            repository = base / "repo"
            subprocess.run(["git", "init", "-q", "-b", "main", str(repository)], check=True)
            subprocess.run(["git", "-C", str(repository), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repository), "config", "user.email", "test@example.invalid"], check=True)
            (repository / "README.md").write_text("fixture\n")
            subprocess.run(["git", "-C", str(repository), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "-qm", "base"], check=True)
            registry_path = root / "config" / "repositories.json"
            registry = json.loads(registry_path.read_text())
            registry["repositories"]["example/forgecommand"]["local_checkout"] = str(repository)
            registry_path.write_text(json.dumps(registry))

            fleet_value = fleet_body()
            fleet = FleetManifest.from_object(fleet_value)
            qualification = copy.deepcopy(qualification_body(fleet.digest))
            qualification["payload"]["observed_at"] = datetime.now(UTC).isoformat()
            qualification["payload"]["expires_at"] = "2099-01-01T00:00:00+00:00"
            make_dispatch_grade(root, qualification["payload"])   # FC-48f1: activation accepts only a dispatch-grade record
            qualification["payload_sha256"] = payload_sha256(qualification["payload"])
            fleet_path = base / "fleet.json"
            qualification_path = base / "qualification.json"
            fleet_path.write_text(json.dumps(fleet_value))
            qualification_path.write_text(json.dumps(qualification))

            def invoke(arguments):
                output = StringIO()
                with redirect_stdout(output):
                    status = main(["--root", str(root), *arguments])
                return status, json.loads(output.getvalue())

            self.assertEqual(invoke(["fleet", "import", "--manifest", str(fleet_path), "--actor", "release", "--reason", "fixture"])[0], 0)
            qualification_result = invoke(["qualification", "record", "--record", str(qualification_path), "--actor", "operator-one", "--reason", "fixture"])
            self.assertEqual(qualification_result[0], 0, qualification_result)
            status, plan = invoke([
                "fleet", "plan-activate", "--fleet-id", "fleet-one",
                "--manifest-digest", fleet.digest, "--confirm-id", "confirm-release",
            ])
            self.assertEqual(status, 0)
            plan_path = base / "plan.json"
            plan_path.write_text(json.dumps(plan))

            stale = copy.deepcopy(plan)
            stale["plan_digest"] = "0" * 64
            stale_path = base / "stale-plan.json"
            stale_path.write_text(json.dumps(stale))
            self.assertNotEqual(invoke([
                "fleet", "confirm-activation", "--confirmation-id", "confirm-release",
                "--confirmation-type", "FLEET_ACTIVATION", "--plan", str(stale_path),
                "--expires-at", "2099-01-01T00:00:00+00:00", "--actor", "release",
                "--reason", "stale",
            ])[0], 0)

            confirmation = [
                "fleet", "confirm-activation", "--confirmation-id", "confirm-release",
                "--confirmation-type", "FLEET_ACTIVATION", "--plan", str(plan_path),
                "--expires-at", "2099-01-01T00:00:00+00:00", "--actor", "release",
                "--reason", "approve",
            ]
            self.assertEqual(invoke(confirmation)[0], 0)
            self.assertEqual(invoke(confirmation)[0], 0)
            activation = [
                "fleet", "activate", "--event-id", "activation-release",
                "--plan", str(plan_path), "--confirm", plan["plan_digest"],
                "--actor", "release", "--reason", "activate",
            ]
            self.assertEqual(invoke(activation)[0], 0)
            replay_status, replay = invoke(activation)
            self.assertEqual(replay_status, 0)
            self.assertTrue(replay["idempotent"])

    def test_served_guides_have_copyable_release_boundaries(self):
        guides = Path(__file__).resolve().parents[1] / "docs" / "guides"
        for name, markers in (("setup-wizard.md", ("setup inspect", "setup plan", "setup apply", "setup rollback")),
                              ("fleet-qualification.md", ("fleet confirm-activation",)),
                              ("install.md", ("127.0.0.1",)),
                              ("review-page.md", ("complete locally; not published", "ForgeCommand never runs `git push`"))):
            text = (guides / name).read_text()
            for marker in markers:
                self.assertIn(marker, text, name)

    def test_task_add_accepts_execution_controls(self):
        args = build_parser().parse_args([
            "task", "add", "--brief", "/tmp/brief.json",
            "--documentation-policy", "none",
            "--check", "python -m unittest",
            "--check", "python -m compileall -q src",
            "--priority", "7",
            "--attempt-limit", "1",
        ])

        self.assertEqual(args.documentation_policy, "none")
        self.assertEqual(args.check, ["python -m unittest", "python -m compileall -q src"])
        self.assertEqual(args.priority, 7)
        self.assertEqual(args.attempt_limit, 1)

    def test_dispatch_docs_accepts_job_id(self):
        args = build_parser().parse_args(["dispatch-docs", "docs-attempt-1"])

        self.assertEqual(args.documentation_job_id, "docs-attempt-1")

    def test_task_add_accepts_structured_brief_without_legacy_positionals(self):
        args = build_parser().parse_args(["task", "add", "--brief", "/tmp/brief.json"])

        self.assertEqual(args.brief, "/tmp/brief.json")
        self.assertIsNone(args.task_id)

    def test_objective_submit_accepts_brief_and_execution_policy(self):
        args = build_parser().parse_args([
            "objective", "submit", "--brief", "/tmp/brief.json",
            "--plan", "/tmp/plan.json", "--risk", "HIGH", "--attempt-limit", "1",
        ])

        self.assertEqual(args.objective_command, "submit")
        self.assertEqual(args.plan, "/tmp/plan.json")
        self.assertEqual(args.risk, "HIGH")
        self.assertEqual(args.attempt_limit, 1)

    def test_read_only_objective_commands_accept_their_contract_inputs(self):
        planning = build_parser().parse_args([
            "objective", "planning-bundle", "--brief", "/tmp/brief.json",
        ])
        validation = build_parser().parse_args([
            "objective", "validate-plan", "--brief", "/tmp/brief.json", "--plan", "/tmp/plan.json",
        ])
        review = build_parser().parse_args(["objective", "review-bundle", "plan-1"])

        self.assertEqual(planning.objective_command, "planning-bundle")
        self.assertEqual(validation.plan, "/tmp/plan.json")
        self.assertEqual(review.plan_id, "plan-1")

    def test_doctor_supports_structured_output(self):
        args = build_parser().parse_args(["doctor", "--json"])

        self.assertTrue(args.json)

    def test_emergency_stop_clear_requires_an_audited_reason(self):
        args = build_parser().parse_args([
            "clear-emergency-stop", "--reason", "state reconciled and backup verified",
        ])

        self.assertEqual(args.reason, "state reconciled and backup verified")

    def test_top_level_help_explains_operator_commands(self):
        help_text = build_parser().format_help()

        self.assertIn("run read-only readiness checks", help_text)
        self.assertIn(
            "run the controller loop and the dashboard",
            " ".join(help_text.split()),
        )
        self.assertIn("submit and inspect high-level objectives", help_text)

    def test_environment_help_documents_inspect_preview_edit_confirm_show(self):
        result = subprocess.run([str(Path(__file__).parents[1] / "bin" / "forgecommand"), "environment", "--help"], check=True, text=True, capture_output=True)
        text = " ".join(result.stdout.split())
        for command in ("inspect", "preview", "edit", "confirm", "show"):
            self.assertIn(command, text)
        self.assertIn("read-only editable", text)

    def test_environment_plain_json_failure_is_needs_clarification(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-a-preview.json"
            path.write_text(json.dumps({"schema_version": "2.0"}))
            from contextlib import redirect_stdout
            from io import StringIO
            output = StringIO()
            with redirect_stdout(output):
                status = main(["environment", "show", "--preview", str(path)])
            self.assertEqual(status, 1)
            body = json.loads(output.getvalue())
            self.assertEqual(body["schema_version"], "1.0")
            self.assertEqual(body["error"]["code"], "NEEDS_CLARIFICATION")

    def test_watch_stops_on_terminal_with_failure(self):
        controller = Mock()
        controller.objective_summary.return_value = {"status": "TERMINAL_WITH_FAILURE", "tasks": [{"state": "FAILED"}]}
        watched = _watch_objective(controller, "plan-failed", polls=3)
        self.assertFalse(watched["bounded"])
        self.assertEqual(len(watched["snapshots"]), 1)

    def test_task_override_cli_accepts_only_controller_bound_identifiers(self):
        args = build_parser().parse_args([
            "override", "plan", "--task-id", "task-1", "--fleet-id", "fleet-1",
            "--requested-capability-id", "requested", "--selected-capability-id", "selected",
        ])
        self.assertEqual(args.task_id, "task-1")
        with self.assertRaises(SystemExit):
            build_parser().parse_args([
                "override", "plan", "--task-id", "task-1", "--fleet-id", "fleet-1",
                "--requested-capability-id", "requested", "--selected-capability-id", "selected",
                "--requirement", "/tmp/untrusted.json",
            ])

    def test_environment_eligibility_accepts_only_execution_and_node_identity(self):
        args = build_parser().parse_args(["environment", "eligibility", "execution-one", "node-one"])
        self.assertEqual((args.execution_id, args.node_id), ("execution-one", "node-one"))
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["environment", "eligibility", "execution-one", "node-one", "--fleet-id", "caller-choice"])


if __name__ == "__main__":
    unittest.main()
