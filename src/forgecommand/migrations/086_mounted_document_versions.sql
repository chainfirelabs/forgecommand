-- Schema 86 (FC-40.1e4): a version of a mounted document says so.  Until now a version a mounted folder made was stored with via shipped (and the actor mounted), because the check on via had no mounted.  Now via may also be mounted, and the check on disk_uid
-- (none for a version that did not come from a file on disk the controller read as a person) reads via NOT IN ('upload','shipped','mounted') OR disk_uid IS NULL.
--
-- user_document_versions is rebuilt, because SQLite cannot change a CHECK in place: every column, every other check, the unique pair, the automatic numbering (the sequence is put back exactly as it was), the delete refusal and the prune-only refusal are exactly
-- as schema 85 made them.  The rows are copied in their order with their version_id.  The only change to any row: a version whose via is shipped and whose actor is mounted, and whose document's origin is mounted, becomes via mounted.  Nothing else about
-- any row changes; a verifier compares the copy with a snapshot taken before the rebuild and refuses to open if a row was lost, gained or changed in any other way.  A shipped document's versions keep via shipped.
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know.  A fresh install and an upgrade both end with the same objects.
CREATE TEMP TABLE _schema86_sequence AS SELECT seq FROM sqlite_sequence WHERE name='user_document_versions';
CREATE TABLE user_document_versions_v86 (
    version_id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id TEXT NOT NULL REFERENCES user_documents(document_id),
    version INTEGER NOT NULL CHECK(version >= 1),
    kind TEXT NOT NULL CHECK(kind IN ('content','withdrawn')),
    digest TEXT CHECK(digest IS NULL OR (length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')),
    size INTEGER CHECK(size IS NULL OR size BETWEEN 0 AND 524288),
    body TEXT CHECK(body IS NULL OR length(CAST(body AS BLOB)) <= 524288),
    body_pruned_at TEXT CHECK(body_pruned_at IS NULL OR length(body_pruned_at) BETWEEN 10 AND 40),
    disk_uid INTEGER CHECK(disk_uid IS NULL OR disk_uid >= 0),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    via TEXT NOT NULL CHECK(via IN ('sync','upload','shipped','remove','mounted')),
    lint_version INTEGER NOT NULL CHECK(lint_version >= 0),
    findings_json TEXT NOT NULL CHECK(json_valid(findings_json) AND length(CAST(findings_json AS BLOB)) <= 1048576),
    accepted INTEGER NOT NULL CHECK(accepted IN (0,1)),
    run_id TEXT CHECK(run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(document_id, version),
    CHECK((kind='content' AND digest IS NOT NULL AND size IS NOT NULL AND (body IS NULL)=(body_pruned_at IS NOT NULL))
          OR (kind='withdrawn' AND digest IS NULL AND size IS NULL AND body IS NULL AND body_pruned_at IS NULL AND accepted=1)),
    CHECK(via NOT IN ('upload','shipped','mounted') OR disk_uid IS NULL)
);
INSERT INTO user_document_versions_v86(version_id,document_id,version,kind,digest,size,body,body_pruned_at,disk_uid,actor,via,lint_version,findings_json,accepted,run_id,created_at)
  SELECT v.version_id,v.document_id,v.version,v.kind,v.digest,v.size,v.body,v.body_pruned_at,v.disk_uid,v.actor,CASE WHEN v.via='shipped' AND v.actor='mounted' AND d.origin='mounted' THEN 'mounted' ELSE v.via END,v.lint_version,v.findings_json,v.accepted,v.run_id,v.created_at
  FROM user_document_versions v LEFT JOIN user_documents d ON d.document_id=v.document_id ORDER BY v.version_id;
DROP TABLE user_document_versions;
ALTER TABLE user_document_versions_v86 RENAME TO user_document_versions;
DELETE FROM sqlite_sequence WHERE name='user_document_versions';
INSERT INTO sqlite_sequence(name,seq) SELECT 'user_document_versions',seq FROM temp._schema86_sequence;
DROP TABLE temp._schema86_sequence;
CREATE TRIGGER user_document_versions_no_delete BEFORE DELETE ON user_document_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER user_document_versions_prune_only BEFORE UPDATE ON user_document_versions
WHEN OLD.kind<>'content' OR OLD.body IS NULL OR OLD.body_pruned_at IS NOT NULL
  OR NEW.body IS NOT NULL OR NEW.body_pruned_at IS NULL
  OR NEW.version_id<>OLD.version_id OR NEW.document_id<>OLD.document_id OR NEW.version<>OLD.version OR NEW.kind<>OLD.kind
  OR NEW.digest IS NOT OLD.digest OR NEW.size IS NOT OLD.size OR NEW.disk_uid IS NOT OLD.disk_uid OR NEW.actor<>OLD.actor OR NEW.via<>OLD.via
  OR NEW.lint_version<>OLD.lint_version OR NEW.findings_json<>OLD.findings_json OR NEW.accepted<>OLD.accepted OR NEW.run_id IS NOT OLD.run_id OR NEW.created_at<>OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a version only loses its body, once'); END;
PRAGMA user_version = 86;
