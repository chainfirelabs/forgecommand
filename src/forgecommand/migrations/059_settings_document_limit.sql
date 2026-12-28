-- Schema 59 (D-053, FC-20.3a) raises the limit on one stored settings document from 32,768 to 262,144 characters (256 KiB), so that the count limits of the skill registry (200), the tool-server
-- connections (200) and the assignments (400) are reached before the size limit is.  Nothing else about a setting changes: no value is inferred, nothing is turned on, and a fresh install and an
-- upgrade both end with the same stored settings as before.
--
-- controller_settings_versions: rebuilt only to raise that one length check.  Every column, every other check and the two immutable-row triggers are exactly as schema 52 left them.  Every row is
-- copied in version order and unchanged (version, document, digest, based_on, time, actor and reason); the migration verifies that no row was lost, gained or altered, that the versions have no
-- gap and that every digest is unchanged.  No other table refers to it.  Every settings version is still kept, so the history grows with each change by about the size of the
-- document.  The upgrade writes the verified pre-upgrade backup first; rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE controller_settings_versions_v59 (
    version INTEGER PRIMARY KEY CHECK(version >= 1),
    document_json TEXT NOT NULL CHECK(length(document_json) BETWEEN 2 AND 262144),
    document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)
);
INSERT INTO controller_settings_versions_v59(version,document_json,document_digest,based_on,changed_at,changed_by,reason)
  SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version;
DROP TABLE controller_settings_versions;
ALTER TABLE controller_settings_versions_v59 RENAME TO controller_settings_versions;
CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER controller_settings_versions_immutable_delete BEFORE DELETE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=59;
