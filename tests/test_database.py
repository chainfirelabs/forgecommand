import tempfile
import unittest
import sqlite3
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import drop_schema37_objects


class DatabaseTests(unittest.TestCase):
    def test_schema_twenty_four_migrates_additively_to_benchmark_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-four.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 24:
                        connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 24)
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                self.assertTrue({"benchmark_targets", "benchmark_runs", "benchmark_case_observations", "benchmark_outcomes", "role_recommendations"} <= {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")})
                self.assertTrue(connection.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='endpoint_catalog_observation_digest_ref_idx'").fetchone())

    def test_schema_twenty_three_migrates_additively_to_endpoint_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-three.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 23:
                        connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 23)
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                self.assertTrue({"endpoint_manifest_imports", "endpoint_manifest_entries", "endpoint_catalog_observations"} <= {
                    row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
                })

    def test_schema_twenty_two_migrates_additively_to_publication_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-two.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 22:
                        connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 22)

            Database(path).migrate()

            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                self.assertTrue({
                    "environment_publication_intents",
                    "environment_publication_observations",
                } <= tables)
            self.assertEqual(Database(path).integrity_check(), "ok")

    def test_migration_wal_integrity_and_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite3"
            database = Database(path)
            database.migrate()
            with database.connect() as connection:
                self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({
                    "tasks", "attempts", "leases", "audit_events", "remote_operations",
                    "task_briefs", "repository_contexts", "objective_plans", "plan_nodes", "plan_specs",
                    "capability_claims", "retry_decisions", "operation_approvals", "runtime_runs",
                    "terminal_operations", "candidate_finalizations", "structured_invocations", "automated_reviews", "run_intents",
                    "environment_specs", "environment_host_bindings", "fleet_manifests", "qualification_records",
                    "qualification_events", "manual_publication_records",
                    "environment_publication_intents", "environment_publication_observations",
                    "endpoint_manifest_imports", "endpoint_catalog_observations",
                    "endpoint_manifest_entries",
                } <= tables)
                publication_intent_columns = {row[1] for row in connection.execute("PRAGMA table_info(environment_publication_intents)")}
                self.assertTrue({"plan_id", "integration_status", "root_receipt_state", "review_invocation_digest"} <= publication_intent_columns)
                observation_columns = {row[1] for row in connection.execute("PRAGMA table_info(environment_publication_observations)")}
                self.assertTrue({"intent_id", "environment_id", "repository_id", "predecessor_publication_id"} <= observation_columns)
                capability_columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(worker_capabilities)")
                }
                invocation_columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(structured_invocations)")
                }
                self.assertIn("capability_tier", capability_columns)
                self.assertTrue({
                    "planner_identity", "model_identity", "mode", "request_digest", "output_digest",
                    "fallback_from", "failure_class", "resulting_plan_id",
                } <= invocation_columns)
                self.assertFalse({"prompt", "request_json", "output_json"} & invocation_columns)
                intent_columns = {row[1] for row in connection.execute("PRAGMA table_info(run_intents)")}
                self.assertTrue({"intent_digest", "context_digest", "plan_id"} <= intent_columns)
                self.assertFalse({"prompt", "context_json", "answers_json"} & intent_columns)
            self.assertEqual(database.integrity_check(), "ok")
            backup = database.backup(Path(directory) / "backup.sqlite3")
            self.assertTrue(backup.exists())
            self.assertEqual(Database(backup).integrity_check(), "ok")

    def test_transaction_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "state.sqlite3")
            database.migrate()
            with self.assertRaises(RuntimeError):
                with database.transaction() as connection:
                    connection.execute("INSERT INTO controller_metadata VALUES('x','y','z')")
                    raise RuntimeError("crash")
            self.assertEqual(database.query("SELECT * FROM controller_metadata WHERE key='x'"), [])

    def test_schema_seventeen_migrates_additively_and_future_schema_is_no_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prior.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 17:
                        connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 17)
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION + 1}")
            before_tables = {row[0] for row in sqlite3.connect(path).execute("SELECT name FROM sqlite_master")}
            with self.assertRaisesRegex(Exception, "newer"):
                Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION + 1)
                self.assertEqual({row[0] for row in connection.execute("SELECT name FROM sqlite_master")}, before_tables)

    def test_schema_sixteen_migrates_to_current_schema_and_second_start_is_noop(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-sixteen.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 16:
                        connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 16)
            database = Database(path)
            database.migrate()
            first = database.integrity_check()
            database.migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='environment_specs'").fetchone()[0], 1)
            self.assertEqual(first, "ok")

    def test_schema_eighteen_and_nineteen_migrate_to_exact_schema_twenty(self):
        migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
        for prior in (18, 19):
            with self.subTest(prior=prior), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / f"schema-{prior}.sqlite3"
                with sqlite3.connect(path) as connection:
                    for script in sorted(migration_root.glob("*.sql")):
                        if int(script.name.split("_", 1)[0]) <= prior:
                            connection.executescript(script.read_text(encoding="utf-8"))
                    self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], prior)
                Database(path).migrate()
                with sqlite3.connect(path) as connection:
                    self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                    snapshots = {row[1] for row in connection.execute("PRAGMA table_info(task_override_requirement_snapshots)")}
                    events = {row[1] for row in connection.execute("PRAGMA table_info(task_override_events)")}
                self.assertIn("schema_version", snapshots)
                self.assertIn("schema_version", events)

    def test_unpublished_schema20_repairs_single_confirmation_per_activation_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty.sqlite3"
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("DROP TRIGGER fleet_confirmation_consumptions_immutable_update")
                connection.execute("DROP TRIGGER fleet_confirmation_consumptions_immutable_delete")
                connection.execute("DROP TABLE fleet_confirmation_consumptions")
                connection.execute("""CREATE TABLE fleet_confirmation_consumptions (
                    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    confirmation_id TEXT NOT NULL UNIQUE REFERENCES fleet_confirmation_records(confirmation_id),
                    activation_event_id TEXT NOT NULL UNIQUE REFERENCES fleet_activation_events(event_id),
                    plan_digest TEXT NOT NULL, consumed_at TEXT NOT NULL, consumed_by TEXT NOT NULL
                )""")
                connection.execute("CREATE TRIGGER fleet_confirmation_consumptions_immutable_update BEFORE UPDATE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
                connection.execute("CREATE TRIGGER fleet_confirmation_consumptions_immutable_delete BEFORE DELETE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                definition = "".join(connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='fleet_confirmation_consumptions'").fetchone()[0].lower().split())
            self.assertNotIn("activation_event_idtextnotnullunique", definition)
            self.assertIn("unique(activation_event_id,confirmation_id)", definition)

    def test_schema20_empty_historical_host_bindings_repair_to_current_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-host.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 20:
                        connection.executescript(script.read_text())
                connection.executescript("""
                    DROP TRIGGER environment_host_bindings_immutable_update;
                    DROP TRIGGER environment_host_bindings_immutable_delete;
                    DROP INDEX environment_host_binding_one_root_idx;
                    DROP INDEX environment_host_binding_one_child_idx;
                    DROP TABLE environment_host_bindings;
                    CREATE TABLE environment_host_bindings (
                      binding_id TEXT PRIMARY KEY,
                      environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id),
                      host_path TEXT NOT NULL CHECK(substr(host_path,1,1)='/'),
                      predecessor_binding_id TEXT REFERENCES environment_host_bindings(binding_id),
                      sequence_id INTEGER UNIQUE NOT NULL,
                      recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
                      UNIQUE(environment_id, predecessor_binding_id)
                    );
                    INSERT INTO policy_profiles VALUES('preserve','1.0','v','{}','now');
                """)
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                self.assertIn("member_id", {row[1] for row in connection.execute("PRAGMA table_info(environment_host_bindings)")})
                self.assertEqual("preserve", connection.execute("SELECT policy_id FROM policy_profiles").fetchone()[0])
            Database(path).migrate()

    def test_schema20_nonempty_or_altered_host_binding_shape_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad-host.sqlite3"; db = Database(path); db.migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.executescript("""
                    DROP TRIGGER environment_host_bindings_immutable_update; DROP TRIGGER environment_host_bindings_immutable_delete;
                    DROP INDEX environment_host_binding_one_root_idx; DROP INDEX environment_host_binding_one_child_idx;
                    DROP TABLE environment_host_bindings;
                    CREATE TABLE environment_host_bindings(sequence_id INTEGER PRIMARY KEY,binding_id TEXT,environment_id TEXT,host_path TEXT,predecessor_binding_id TEXT,recorded_at TEXT,recorded_by TEXT,reason TEXT);
                    INSERT INTO environment_host_bindings VALUES(1,'binding','env','/tmp',NULL,'now','operator','evidence');
                    PRAGMA user_version=20;
                """)
            before = path.read_bytes()
            with self.assertRaisesRegex(ConfigurationError, "schema-21 immutable ledger migration failed"):
                db.migrate()
            self.assertEqual(before, path.read_bytes())

    def test_schema20_empty_historical_manual_publications_repair_to_current_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-publications.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("*.sql")):
                    if int(script.name.split("_", 1)[0]) <= 20:
                        connection.executescript(script.read_text())
                connection.executescript("""
                    DROP TRIGGER manual_publication_records_immutable_update;
                    DROP TRIGGER manual_publication_records_immutable_delete;
                    DROP INDEX manual_publication_one_child_idx;
                    DROP TABLE manual_publication_records;
                    CREATE TABLE manual_publication_records (
                      publication_id TEXT PRIMARY KEY,
                      payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 GLOB '[0-9a-f]*' AND length(payload_sha256)=64),
                      schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL,
                      environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), repository_id TEXT NOT NULL,
                      receipt_state TEXT NOT NULL CHECK(receipt_state IN ('PENDING','RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
                      observed_at TEXT NOT NULL, predecessor_publication_id TEXT REFERENCES manual_publication_records(publication_id),
                      sequence_id INTEGER UNIQUE NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
                      CHECK(predecessor_publication_id IS NULL OR predecessor_publication_id<>publication_id),
                      UNIQUE(environment_id, repository_id, predecessor_publication_id)
                    );
                """)
            Database(path).migrate()

    def test_schema23_historical_manual_drift_with_second_defect_fails_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-twenty-three-publications.sqlite3"; db = Database(path); db.migrate()
            with sqlite3.connect(path) as connection:
                connection.executescript("""
                    DROP TRIGGER manual_publication_records_immutable_update;
                    DROP TRIGGER manual_publication_records_immutable_delete;
                    DROP INDEX manual_publication_one_child_idx;
                    DROP TABLE manual_publication_records;
                    CREATE TABLE manual_publication_records (
                      publication_id TEXT PRIMARY KEY,
                      payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 GLOB '[0-9a-f]*' AND length(payload_sha256)=64),
                      schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL,
                      environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), repository_id TEXT NOT NULL,
                      receipt_state TEXT NOT NULL CHECK(receipt_state IN ('PENDING','RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
                      observed_at TEXT NOT NULL, predecessor_publication_id TEXT REFERENCES manual_publication_records(publication_id),
                      sequence_id INTEGER UNIQUE NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
                      CHECK(predecessor_publication_id IS NULL OR predecessor_publication_id<>publication_id),
                      UNIQUE(environment_id, repository_id, predecessor_publication_id)
                    );
                    DROP TRIGGER qualification_events_immutable_update;
                """)
            def logical_snapshot() -> tuple[object, ...]:
                with sqlite3.connect(path) as snapshot:
                    objects = tuple(snapshot.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
                    tables = [str(row[0]) for row in snapshot.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
                    rows = []
                    for table in tables:
                        quoted = '"' + table.replace('"', '""') + '"'
                        rows.append((table, tuple(snapshot.execute("SELECT * FROM " + quoted))))
                    return (snapshot.execute("PRAGMA user_version").fetchone()[0], objects, tuple(rows))
            before = logical_snapshot()
            with self.assertRaisesRegex(ConfigurationError, "immutable ledger"):
                db.migrate()
            self.assertEqual(before, logical_snapshot())

    def test_schema23_nonempty_or_altered_manual_publications_fail_closed(self):
        historical = """
            CREATE TABLE manual_publication_records (
              publication_id TEXT PRIMARY KEY,
              payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 GLOB '[0-9a-f]*' AND length(payload_sha256)=64),
              schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL,
              environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), repository_id TEXT NOT NULL,
              receipt_state TEXT NOT NULL CHECK(receipt_state IN ('PENDING','RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
              observed_at TEXT NOT NULL, predecessor_publication_id TEXT REFERENCES manual_publication_records(publication_id),
              sequence_id INTEGER UNIQUE NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
              CHECK(predecessor_publication_id IS NULL OR predecessor_publication_id<>publication_id),
              UNIQUE(environment_id, repository_id, predecessor_publication_id)
            );
        """
        for kind in ("nonempty", "altered"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad-publications.sqlite3"; db = Database(path); db.migrate()
                with sqlite3.connect(path) as connection:
                    connection.execute("PRAGMA foreign_keys=OFF")
                    connection.executescript("DROP TRIGGER manual_publication_records_immutable_update; DROP TRIGGER manual_publication_records_immutable_delete; DROP INDEX manual_publication_one_child_idx; DROP TABLE manual_publication_records;" + historical)
                    if kind == "nonempty":
                        connection.execute("INSERT INTO manual_publication_records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", ("receipt", "a" * 64, "1.0", "{}", "env", "repo", "PENDING", "now", None, 1, "now", "operator", "evidence"))
                    else:
                        connection.execute("ALTER TABLE manual_publication_records ADD COLUMN forged TEXT")
                before = path.read_bytes()
                with self.assertRaisesRegex(ConfigurationError, "immutable ledger"):
                    db.migrate()
                self.assertEqual(before, path.read_bytes())

    def test_current_database_migrates_from_version_two(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prior.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                connection.executescript((migration_root / "001_initial.sql").read_text(encoding="utf-8"))
                connection.executescript((migration_root / "002_integration_evidence.sql").read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 2)

            database = Database(path)
            database.migrate()

            with database.connect() as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                columns = {row[1] for row in connection.execute("PRAGMA table_info(tasks)")}
            self.assertTrue({"brief_id", "brief_digest", "preferred_capability_id"} <= columns)

    def test_version_three_database_adds_capacity_claims(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prior.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for name in ("001_initial.sql", "002_integration_evidence.sql", "003_orchestration_foundations.sql"):
                    connection.executescript((migration_root / name).read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 3)

            Database(path).migrate()

            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("capability_claims", tables)

    def test_version_five_database_adds_multi_node_plan_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prior.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for name in (
                    "001_initial.sql", "002_integration_evidence.sql",
                    "003_orchestration_foundations.sql", "004_capability_claims.sql",
                    "005_retry_decisions.sql",
                ):
                    connection.executescript((migration_root / name).read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 5)

            Database(path).migrate()

            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                plan_columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(objective_plans)")
                }
                node_columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(plan_nodes)")
                }
            self.assertTrue({"plan_spec_id", "plan_spec_digest"} <= plan_columns)
            self.assertTrue({
                "task_type", "title", "read_scope_json", "required_inputs_json", "outputs_json",
                "execution_profile_id",
            } <= node_columns)

    def test_schema_eight_migrates_additively_to_acp_runtime_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema-eight.sqlite3"
            migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
            with sqlite3.connect(path) as connection:
                for script in sorted(migration_root.glob("00[1-8]_*.sql")):
                    connection.executescript(script.read_text(encoding="utf-8"))
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 8)
                before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            Database(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                approval_columns = {row[1] for row in connection.execute("PRAGMA table_info(operation_approvals)")}
            self.assertTrue(before <= after)
            self.assertTrue({"runtime_runs", "terminal_operations", "candidate_finalizations"} <= after)
            self.assertTrue({"runner_id", "acp_session_id", "request_digest", "consumed_at"} <= approval_columns)
            runtime_columns = {row[1] for row in connection.execute("PRAGMA table_info(runtime_runs)")}
            self.assertIn("cancellation_evidence_json", runtime_columns)
            finalization_columns = {row[1] for row in connection.execute("PRAGMA table_info(candidate_finalizations)")}
            self.assertIn("expected_tree_sha", finalization_columns)

    def test_schema_eleven_legacy_terminal_table_receives_request_digest_and_restarts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-terminal.sqlite3"
            database = Database(path)
            database.migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute("INSERT INTO policy_profiles VALUES(?,?,?,?,?)", ("p", "1", "p1", "{}", "now"))
                connection.execute(
                    """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,
                       authoritative_remote,local_checkout,default_branch,visibility,network_requirement,
                       credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    ("repo", "1", "github", "owner", "none", "none", directory, "main", "private", "none",
                     "none", "p", "change_request", "[]", "now", "now"),
                )
                connection.execute(
                    """INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,
                       allowed_write_scope_json,required_checks_json,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    ("task", "repo", "RUNNING", "legacy", "LOW", "none", "[]", "[]", "now", "now"),
                )
                connection.execute(
                    """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,
                       task_packet_json,controller_version,policy_version,task_template_version,status)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    ("attempt", "task", 1, "dispatch", "a" * 40, str(path.parent / "result.json"), "{}", "v", "p1", "1", "RUNNING"),
                )
                connection.execute(
                    """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,
                       protocol_version,configuration_digest,state,token_digest,started_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    ("legacy-runner", "task", "attempt", "dispatch", "omp-acp", 1, "c" * 64,
                     "EXITED", "t" * 64, "now"),
                )
                connection.execute("DROP TABLE terminal_operations")
                connection.execute(
                    """CREATE TABLE terminal_operations (
                       terminal_operation_id TEXT PRIMARY KEY,
                       runner_id TEXT NOT NULL,
                       attempt_id TEXT NOT NULL,
                       dispatch_id TEXT NOT NULL,
                       session_id TEXT NOT NULL,
                       approval_id TEXT,
                       tool_call_id TEXT,
                       command_policy_version TEXT NOT NULL,
                       executable TEXT,
                       arguments_digest TEXT NOT NULL,
                       working_directory_digest TEXT NOT NULL,
                       environment_names_json TEXT NOT NULL,
                       operation_digest TEXT NOT NULL,
                       decision TEXT NOT NULL,
                       reason TEXT NOT NULL,
                       state TEXT NOT NULL,
                       started_at TEXT NOT NULL,
                       completed_at TEXT,
                       exit_code INTEGER,
                       termination_reason TEXT,
                       output_digest TEXT,
                       output_artifact_path TEXT,
                       output_truncated INTEGER NOT NULL DEFAULT 0
                    )"""
                )
                connection.execute(
                    """INSERT INTO terminal_operations (
                       terminal_operation_id, runner_id, attempt_id, dispatch_id,
                       session_id, command_policy_version, arguments_digest,
                       working_directory_digest, environment_names_json,
                       operation_digest, decision, reason, state, started_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "legacy-terminal-operation",
                        "legacy-runner",
                        "attempt",
                        "dispatch",
                        "legacy-session",
                        "legacy-policy",
                        "legacy-arguments",
                        "legacy-working-directory",
                        "[]",
                        "legacy-operation",
                        "ALLOW_ONCE",
                        "historical evidence",
                        "EXITED",
                        "2026-09-21T00:00:00+00:00",
                    ),
                )
                drop_schema37_objects(connection)
                # This fixture deliberately models an actual schema-11 file;
                # remove newer additive ledger tables before lowering its user
                # version so schema 18 is not asked to overwrite a foreign
                # pre-existing shape.
                for trigger in (
                    "environment_specs_immutable_update", "environment_specs_immutable_delete",
                    "environment_host_bindings_immutable_update", "environment_host_bindings_immutable_delete",
                    "fleet_manifests_immutable_update", "fleet_manifests_immutable_delete",
                    "qualification_records_immutable_update", "qualification_records_immutable_delete",
                    "qualification_events_immutable_update", "qualification_events_immutable_delete",
                    "manual_publication_records_immutable_update", "manual_publication_records_immutable_delete",
                    "fleet_activation_events_immutable_update", "fleet_activation_events_immutable_delete",
                    "fleet_override_events_immutable_update", "fleet_override_events_immutable_delete",
                    "endpoint_manifest_imports_immutable_update", "endpoint_manifest_imports_immutable_delete",
                    "endpoint_manifest_entries_immutable_update", "endpoint_manifest_entries_immutable_delete",
                    "endpoint_catalog_observations_immutable_update", "endpoint_catalog_observations_immutable_delete",
                    "benchmark_targets_immutable_update", "benchmark_targets_immutable_delete", "benchmark_runs_immutable_update", "benchmark_runs_immutable_delete", "benchmark_case_observations_immutable_update", "benchmark_case_observations_immutable_delete", "benchmark_outcomes_immutable_update", "benchmark_outcomes_immutable_delete", "role_recommendations_immutable_update", "role_recommendations_immutable_delete",
                    "assistant_adapter_profiles_immutable_update", "assistant_adapter_profiles_immutable_delete", "runtime_adapter_profiles_immutable_update", "runtime_adapter_profiles_immutable_delete", "assistant_invocation_intents_immutable_update", "assistant_invocation_intents_immutable_delete", "assistant_invocation_events_immutable_update", "assistant_invocation_events_immutable_delete", "runtime_adapter_bindings_immutable_update", "runtime_adapter_bindings_immutable_delete", "adapter_usage_observations_immutable_update", "adapter_usage_observations_immutable_delete", "adapter_conformance_intents_immutable_update", "adapter_conformance_intents_immutable_delete", "adapter_conformance_events_immutable_update", "adapter_conformance_events_immutable_delete", "adapter_conformance_events_chain_insert",
                    "assistant_process_bindings_immutable_update", "assistant_process_bindings_immutable_delete", "assistant_process_bindings_insert_validate", "assistant_cancellation_events_immutable_update", "assistant_cancellation_events_immutable_delete", "assistant_cancellation_events_chain_insert",
                    "assistant_absence_clearances_immutable_update", "assistant_absence_clearances_immutable_delete", "assistant_absence_clearances_insert_validate",
                    "assistant_terminal_absence_clearances_immutable_update", "assistant_terminal_absence_clearances_immutable_delete", "assistant_terminal_absence_clearances_insert_validate",
                    "benchmark_annotations_immutable_update", "benchmark_annotations_immutable_delete", "benchmark_trials_immutable_update", "benchmark_trials_immutable_delete", "benchmark_task_sets_immutable_update", "benchmark_task_sets_immutable_delete", "benchmark_subjects_immutable_update", "benchmark_subjects_immutable_delete", "review_decisions_immutable_update", "review_decisions_immutable_delete", "adapter_enablement_events_immutable_update", "adapter_enablement_events_immutable_delete", "adapter_enablement_events_gate_insert", "machine_manifest_imports_immutable_update", "machine_manifest_imports_immutable_delete", "machine_readiness_observations_immutable_update", "machine_readiness_observations_immutable_delete",
                ):
                    connection.execute(f"DROP TRIGGER IF EXISTS {trigger}")
                for table in ("benchmark_annotations", "benchmark_trials", "benchmark_task_sets", "benchmark_subjects", "review_decisions", "adapter_enablement_events", "capacity_policy_activations", "result_transfer_events", "result_transfers", "machine_readiness_observations", "machine_manifest_imports", "assistant_terminal_absence_clearances", "assistant_absence_clearances", "assistant_cancellation_events", "assistant_process_bindings", "adapter_conformance_events", "adapter_conformance_intents", "adapter_usage_observations", "runtime_adapter_bindings", "assistant_invocation_events", "assistant_invocation_intents", "runtime_adapter_profiles", "assistant_adapter_profiles", "role_recommendations", "benchmark_outcomes", "benchmark_case_observations", "benchmark_runs", "benchmark_targets", "endpoint_catalog_observations", "endpoint_manifest_entries", "endpoint_manifest_imports", "fleet_override_events", "fleet_activation_events", "qualification_events", "manual_publication_records", "qualification_records", "environment_host_bindings", "fleet_manifests", "environment_specs"):
                    connection.execute(f"DROP TABLE IF EXISTS {table}")
                # Schema 31 added machine identity columns; a genuine schema-11
                # file has neither them nor their indexes.
                for column in ("dimension_vector_json", "capacity_policy_digest"):
                    if any(row[1] == column for row in connection.execute("PRAGMA table_info(capability_claims)")):
                        connection.execute(f"ALTER TABLE capability_claims DROP COLUMN {column}")
                for index in ("leases_one_live_per_task_idx", "runtime_runs_machine_session_idx", "capability_claims_machine_idx", "leases_machine_state_idx"):
                    connection.execute(f"DROP INDEX IF EXISTS {index}")
                for table in ("worker_capabilities", "capability_claims", "workers", "leases", "runtime_runs"):
                    if any(row[1] == "machine_id" for row in connection.execute(f"PRAGMA table_info({table})")):
                        connection.execute(f"ALTER TABLE {table} DROP COLUMN machine_id")
                for index in ("benchmark_trials_subject_idx", "benchmark_trials_task_set_idx", "benchmark_annotations_trial_idx", "review_decisions_task_idx", "adapter_enablement_adapter_idx", "adapter_conformance_assistant_profile_ref_idx", "adapter_conformance_runtime_profile_ref_idx", "adapter_conformance_intent_ref_idx", "adapter_conformance_intent_plan_ref_idx", "adapter_conformance_event_ref_idx", "adapter_conformance_event_chain_idx", "adapter_conformance_event_root_idx", "adapter_conformance_event_predecessor_idx", "runtime_runs_runner_attempt_ref_idx", "assistant_adapter_profile_ref_idx", "runtime_adapter_profile_ref_idx", "assistant_invocation_ref_idx", "assistant_invocation_session_instance_ref_idx", "assistant_invocation_event_ref_idx", "assistant_invocation_event_chain_idx", "runtime_adapter_binding_runner_attempt_ref_idx", "runtime_adapter_binding_ref_idx", "adapter_usage_observation_ref_idx", "adapter_usage_invocation_ref_idx", "adapter_usage_runner_ref_idx"):
                    connection.execute(f"DROP INDEX IF EXISTS {index}")
                connection.execute("PRAGMA user_version = 11")

            # The first startup repairs the old physical table. A second
            # startup proves restart idempotence without rewriting it.
            database.migrate()
            database.migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                columns = {row[1] for row in connection.execute("PRAGMA table_info(terminal_operations)")}
                historical_digest = connection.execute(
                    "SELECT request_digest FROM terminal_operations WHERE terminal_operation_id = ?",
                    ("legacy-terminal-operation",),
                ).fetchone()[0]
                definition = connection.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='terminal_operations'"
                ).fetchone()[0]
                connection.execute(
                    "UPDATE terminal_operations SET decision='POLICY_VALIDATED' WHERE terminal_operation_id=?",
                    ("legacy-terminal-operation",),
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(
                        "UPDATE terminal_operations SET decision='UNKNOWN' WHERE terminal_operation_id=?",
                        ("legacy-terminal-operation",),
                    )
            self.assertIn("request_digest", columns)
            self.assertIsNone(historical_digest)
            self.assertIn("POLICY_VALIDATED", definition)
            self.assertIn("UNIQUE(runner_id, tool_call_id)", definition)


if __name__ == "__main__":
    unittest.main()
