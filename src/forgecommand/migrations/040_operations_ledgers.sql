-- Schema 40: append-only operations ledgers.  upgrade_records keeps one row per applied
-- explicit upgrade (plan digest, versions, application backup, outcome).  backup_records keeps
-- one row per backup the controller created (digests only, never contents).  cleanup_ledger
-- keeps one row per garbage-collection decision that deleted, or tried to delete, something.
-- All three are immutable: no row can be changed or removed.
CREATE TABLE upgrade_records (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    upgrade_id TEXT NOT NULL UNIQUE CHECK(length(upgrade_id) BETWEEN 8 AND 128),
    from_version INTEGER NOT NULL CHECK(from_version >= 0),
    to_version INTEGER NOT NULL CHECK(to_version >= from_version),
    plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'),
    controller_version TEXT NOT NULL CHECK(length(controller_version) BETWEEN 1 AND 64),
    backup_name TEXT CHECK(backup_name IS NULL OR length(backup_name) BETWEEN 1 AND 256),
    backup_database_sha256 TEXT CHECK(backup_database_sha256 IS NULL OR (length(backup_database_sha256)=64 AND backup_database_sha256 NOT GLOB '*[^0-9a-f]*')),
    outcome TEXT NOT NULL CHECK(outcome IN ('APPLIED','NOOP')),
    recorded_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL CHECK(length(recorded_by) BETWEEN 1 AND 128),
    details_json TEXT NOT NULL CHECK(json_valid(details_json) AND length(details_json)<=8192)
);
CREATE TABLE backup_records (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_name TEXT NOT NULL UNIQUE CHECK(length(backup_name) BETWEEN 1 AND 256),
    kind TEXT NOT NULL CHECK(kind IN ('MANUAL','PRE_UPGRADE','SCHEDULED')),
    schema_version INTEGER NOT NULL CHECK(schema_version >= 1),
    database_sha256 TEXT NOT NULL CHECK(length(database_sha256)=64 AND database_sha256 NOT GLOB '*[^0-9a-f]*'),
    manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    config_included INTEGER NOT NULL CHECK(config_included IN (0,1)),
    recorded_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL CHECK(length(recorded_by) BETWEEN 1 AND 128)
);
CREATE TABLE cleanup_ledger (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    cleanup_id TEXT NOT NULL UNIQUE CHECK(length(cleanup_id) BETWEEN 8 AND 128),
    plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'),
    class TEXT NOT NULL CHECK(class IN ('worktrees','quarantine_refs','result_transfers','backups')),
    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 512),
    subject_digest TEXT NOT NULL CHECK(length(subject_digest)=64 AND subject_digest NOT GLOB '*[^0-9a-f]*'),
    task_id TEXT,
    outcome TEXT NOT NULL CHECK(outcome IN ('DELETED','FAILED','SKIPPED')),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
    recorded_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL CHECK(length(recorded_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER upgrade_records_immutable_update BEFORE UPDATE ON upgrade_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER upgrade_records_immutable_delete BEFORE DELETE ON upgrade_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER backup_records_immutable_update BEFORE UPDATE ON backup_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER backup_records_immutable_delete BEFORE DELETE ON backup_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER cleanup_ledger_immutable_update BEFORE UPDATE ON cleanup_ledger BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER cleanup_ledger_immutable_delete BEFORE DELETE ON cleanup_ledger BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=40;
