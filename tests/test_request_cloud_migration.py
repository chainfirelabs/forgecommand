"""Schemas68–69 (and the callback tables of 70 that follow them) upgrade genuine older files without inventing cloud permission or losing runtime questions."""
import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, MIGRATION_DIGESTS, MIGRATION_STEPS
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA71_72_TABLES, SCHEMA75_CHANGED_KEYS, SCHEMA90_NEW_KEYS, drop_schema68_objects, drop_schema69_objects
from tests.test_schema_upgrade_equivalence import _migrate_to as _scripts_to, _snapshot

CALLBACK_TABLES = {'job_callback_registrations', 'job_callback_secrets', 'job_callbacks', 'job_callback_deliveries', *SCHEMA71_72_TABLES}      # (schema 70, FC-28, and schema 71, FC-30: dropped with the schema-69 objects, which they follow)
NEW_TABLES = {'runtime_questions', 'request_cloud_events', 'plan_cloud_origins'} | CALLBACK_TABLES


def historical(path, version):
    with patch.object(Database, '_migrate_unlocked', fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _scripts_to(path, version)


def rows(path):
    with closing(sqlite3.connect(path)) as connection:
        names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        def columns(name):      # (schema 78 gave tasks a name column of its own; the rows older schemas hold are compared without it)
            return ','.join(row[1] for row in connection.execute(f'PRAGMA table_info({name})') if row[1] != 'display_name')
        return {name: connection.execute(f'SELECT {columns(name)} FROM {name}').fetchall() for name in names}


class RequestCloudMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / 'controller.sqlite3'

    def test_new_steps_are_pinned_atomic_and_verified(self):
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        for version in (68, 69):
            script, = (Path(database_module.__file__).parent / 'migrations').glob(f'{version:03d}_*.sql')
            self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[version])
            self.assertTrue(MIGRATION_STEPS[version].atomic)
            self.assertTrue(MIGRATION_STEPS[version].verifiers)

    def test_upgrade_from67_preserves_every_existing_row_and_adds_only_empty_ledgers(self):
        historical(self.path, 67)
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('preserved','1.0','1','{}','now')")
        before = rows(self.path)
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual(NEW_TABLES, set(after) - set(before))
        self.assertTrue(all(not after[name] for name in NEW_TABLES))
        backup, = self.root.glob('controller.sqlite3.pre-v67-*.sqlite')
        self.assertEqual(before, rows(backup))
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(99,connection.execute('PRAGMA user_version').fetchone()[0])
            self.assertEqual([], connection.execute('PRAGMA foreign_key_check').fetchall())

    def test_upgrade_from68_keeps_a_pending_question_exactly_and_creates_no_consent(self):
        historical(self.path, 68)
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('p','1.0','1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('r','1.0','github','test','u','origin','/tmp/repo','main','private','c','p','now','now')")
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES('t','r','RUNNING','work','LOW','none','[]','[]','now','now')")
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('a','t',1,'d',?,'/tmp/result','{}','v','p','1','RUNNING')", ('a'*40,))
            connection.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,session_id,token_digest,started_at) VALUES('runner','t','a','d','omp-acp',1,?,'RUNNING','session',?,'now')", ('c'*64,'t'*64))
            connection.execute("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q','runner','t','a','d','session','callback','Which color?','PENDING','now','later')")
        before = rows(self.path)
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual([], after['request_cloud_events'])
        self.assertEqual([], after['plan_cloud_origins'])

    def test_upgrade_from68_leaves_an_unclassified_in_flight_plan_without_cloud_permission(self):
        """A-4: a plan that existed before schema 69 has no origin row, so even a granted repository is not used for it: it fails closed as REQUEST_UNPROVEN."""
        from forgecommand.cloud_access import CloudAccess
        from forgecommand.settings_store import CONNECTIONS, SettingsStore
        historical(self.path, 68)
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('p','1.0','1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('r','1.0','github','test','u','origin','/tmp/repo','main','private','c','p','now','now')")
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES('t','r','RUNNING','work','LOW','none','[]','[]','now','now')")
            connection.execute("INSERT INTO task_briefs(brief_id,schema_version,repository_id,canonical_json,digest,submitter_identity,created_at) VALUES('b','1.0','r','{}',?,'x','now')", ('d' * 64,))
            connection.execute("INSERT INTO repository_contexts(context_id,schema_version,repository_id,base_sha,digest,summary_json,created_at,stale_after) VALUES('c','1.0','r',?,?,'{}','now','later')", ('a' * 40, 'd' * 64))
            connection.execute("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at) VALUES('plan-1','1.0','b',?,'r','c',?,'planner','ACTIVE','now')", ('d' * 64, 'd' * 64))
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES('plan-1','n','t',0,'[]','{}','PLANNED')")
        database = Database(self.path)
        database.migrate()
        store = SettingsStore(database)
        store.change({CONNECTIONS: 'on'}, based_on=store.current().version, actor='test', reason='test setup', may_remove_lock=True)
        access = CloudAccess(database, settings=store)
        access.grant(['r'], actor='admin')
        self.assertTrue(access.decision('r').allowed)                              # the legacy repository grant is unchanged ...
        decision = access.decision('r', task_id='t')
        self.assertEqual((False, 'REQUEST_UNPROVEN'), (decision.allowed, decision.code))   # ... but no unclassified plan borrows it

    def test_downgrade_helpers_remove_exact_new_objects_and_real_upgrade_restores_fresh_shape(self):
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with sqlite3.connect(self.path) as connection:
            drop_schema68_objects(connection)
            connection.execute('PRAGMA user_version=67')
        gone = _snapshot(self.path)
        self.assertEqual(NEW_TABLES, {table for (kind, name), (table, _sql) in fresh.items() if (kind, name) not in gone and kind == 'table'})
        self.assertEqual({key: value for key, value in fresh.items() if value[0] not in NEW_TABLES and key not in SCHEMA75_CHANGED_KEYS | SCHEMA90_NEW_KEYS}, {key: value for key, value in gone.items() if key not in SCHEMA75_CHANGED_KEYS})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_current_schema_rejects_missing_or_weakened_consent_immutability(self):
        for table, trigger in [('request_cloud_events', 'request_cloud_events_no_update'), ('plan_cloud_origins', 'plan_cloud_origins_no_delete')]:
            with self.subTest(table=table):
                path = self.root / (table + '.sqlite3')
                Database(path).migrate()
                with sqlite3.connect(path) as connection:
                    connection.execute(f'DROP TRIGGER {trigger}')
                    connection.execute(f'CREATE TRIGGER {trigger} BEFORE UPDATE ON {table} BEGIN SELECT 1; END')
                with self.assertRaises(ConfigurationError):
                    Database(path).connect()

    def tampered(self, name, old, new):
        """A current database whose stored definition of ``name`` has ``old`` replaced by ``new`` (as a hand edit or a bad restore could leave it)."""
        path = self.root / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + '.sqlite3')
        Database(path).migrate()
        with sqlite3.connect(path) as connection:
            self.assertIn(old, connection.execute('SELECT sql FROM sqlite_master WHERE name=?', (name,)).fetchone()[0])
            connection.execute('PRAGMA writable_schema=ON')
            connection.execute('UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?', (old, new, name))
            connection.execute('PRAGMA writable_schema=OFF')
        return path

    def test_current_schema_rejects_a_weakened_definition_of_the_consent_ledgers(self):
        """A-8: every CHECK, the index and each trigger's timing and body are verified, not only the columns and the word ABORT."""
        for name, old, new in (
                ('request_cloud_events', "'ALLOW','LOCAL','REVOKED'", "'ALLOW','LOCAL','REVOKED','OTHER'"),
                ('request_cloud_events', "length(request_id)=19 AND request_id GLOB 'rq-*'", 'length(request_id)>=1'),
                ('request_cloud_events', "json_type(group_json)='object'", "json_type(group_json)='array'"),
                ('request_cloud_events', 'length(actor) BETWEEN 1 AND 200', 'length(actor)>=0'),
                ('plan_cloud_origins', "(origin='WORK' AND request_id IS NOT NULL)", "(origin='WORK')"),
                ('plan_cloud_origins', "origin IN ('WORK','STANDALONE')", "origin IN ('WORK','STANDALONE','OTHER')"),
                ('request_cloud_events_request', '(request_id,event_id)', '(event_id)'),
                ('request_cloud_events_no_delete', 'BEFORE DELETE', 'AFTER DELETE'),
                ('request_cloud_events_no_update', "RAISE(ABORT,'request cloud events are immutable')", "RAISE(ABORT,'nothing')"),
                ('plan_cloud_origins_no_update', "RAISE(ABORT,'plan cloud origins are immutable')", 'RAISE(IGNORE)')):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()

    def test_current_schema_rejects_a_weakened_definition_of_the_question_ledger(self):
        """B-5: the session_id CHECK and the unique, partial pending index are verified too."""
        for name, old, new in (
                ('runtime_questions', 'length(session_id) BETWEEN 1 AND 255', 'length(session_id)>=0'),
                ('runtime_questions_pending_idx', 'UNIQUE INDEX', 'INDEX'),
                ('runtime_questions_pending_idx', "WHERE state IN ('PENDING','ANSWERED')", "WHERE state IN ('PENDING')"),
                ('runtime_questions_task_idx', '(task_id,created_at)', '(task_id)')):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()

    def test_schema69_objects_are_removed_without_touching_schema68_question_shape(self):
        Database(self.path).migrate()
        before = _snapshot(self.path)
        with sqlite3.connect(self.path) as connection:
            drop_schema69_objects(connection)
            connection.execute('PRAGMA user_version=68')
        remaining = _snapshot(self.path)
        self.assertEqual({key: value for key, value in before.items() if value[0] not in {'request_cloud_events','plan_cloud_origins'} | CALLBACK_TABLES and key not in SCHEMA75_CHANGED_KEYS | SCHEMA90_NEW_KEYS},
                         {key: value for key, value in remaining.items() if key not in SCHEMA75_CHANGED_KEYS})
        Database(self.path).migrate()
        self.assertEqual(before, _snapshot(self.path))
