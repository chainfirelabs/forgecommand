-- Schema 48 (D-027, D-028, Stage 17a.3) adds the controller's stored settings and the per-repository cloud access ledger.
--
-- controller_settings_versions: the controller's settings, versioned.  Every change appends one row holding the whole settings document (a canonical JSON
-- object of the setting names and their values), its SHA-256 digest, who changed it, when and why, and the version it was based on.  The current settings are
-- the row with the highest version; with no row at all the built-in defaults apply (cloud connections off, air-gapped lock off), on a fresh install and on an
-- upgrade alike: nothing is inferred from any existing configuration.  A row is never edited or deleted, so the history is complete.  No row holds a secret.
--
-- repository_cloud_events: whether a repository may use cloud connections.  Every repository is local-only until granted.  A grant and a revocation are
-- each one appended row; the repository's current access is its newest row (only registered repositories are granted, but, like project_grants, a row keeps
-- its repository id as plain text, so the registry stays free to change).  A row is never edited or deleted.  Every change is also an audit row.
--
-- Neither table holds a key, a token, a passphrase or a session.
CREATE TABLE controller_settings_versions (
    version INTEGER PRIMARY KEY CHECK(version >= 1),
    document_json TEXT NOT NULL CHECK(length(document_json) BETWEEN 2 AND 4096),
    document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)
);
CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER controller_settings_versions_immutable_delete BEFORE DELETE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE repository_cloud_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    action TEXT NOT NULL CHECK(action IN ('GRANTED','REVOKED')),
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128)
);
CREATE INDEX repository_cloud_events_repository_idx ON repository_cloud_events(repository_id, event_id);
CREATE TRIGGER repository_cloud_events_immutable_update BEFORE UPDATE ON repository_cloud_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER repository_cloud_events_immutable_delete BEFORE DELETE ON repository_cloud_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=48;
