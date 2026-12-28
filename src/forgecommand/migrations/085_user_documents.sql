-- Schema 85 (FC-40.1c1) is the record of the documents a person puts in the controller's documents folder (the sync that fills it, the command, the intent and the page come in later slices; this only adds the places they are recorded).
--
-- user_documents: one row per document, ever.  document_id is the id the documents API serves (1 to 200 characters of letters, digits, dot, underscore, slash and hyphen) and path is where the document lives under the documents folder (relative: 1 to 400
-- characters, never starting with a slash; no two documents share a path).  origin is where the document first came from (shipped with the product, synced from the folder, uploaded on the page or mounted by the operator), author is the principal who first
-- added it (or the words shipped or mounted).  A row is never updated and never deleted: a document that is taken away is a new withdrawn version, and its id and path stay claimed.
--
-- user_document_versions: one row per version of a document, numbered from 1 and unique for the document.  kind is content (a text that was read; digest is the SHA-256 of it, size its length in bytes, 0 to 524288, and body the text itself, at most
-- 524288 bytes) or withdrawn (the document was taken away; the digest, size and body are NULL).  A content row keeps its body until it is pruned: pruning sets body to NULL and body_pruned_at together, once, on an accepted or a refused content row, and
-- changes nothing else (the digest, the size and the findings keep what was read).  disk_uid is the owner of the file on disk (NULL for an upload and for a shipped document), actor who made the version, via how (sync, upload, shipped or remove),
-- lint_version which rules judged the text, findings_json what they found (valid JSON, at most 1 MiB), accepted 1 if the text was taken and 0 if it was refused (a withdrawn row is accepted 1), and run_id the sync run that made it (text with no foreign key:
-- the runs are pruned, the versions are not; NULL for a shipped version).  A row is never deleted and never updated, except for the one prune above.
--
-- docs_sync_runs: the log of one sync, upload or remove: who ran it, when it started and finished (finished is not before started), how many documents it loaded, refused, withdrew and found unchanged, and its log (valid JSON, at most 1 MiB).  intent_id names
-- the intent it ran under when it had one.  A row is never updated; it may be deleted (the controller keeps a bounded number of runs; the versions keep their run_id as plain text).
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these tables.  A fresh install and an upgrade both end with the same objects.
CREATE TABLE user_documents (
    document_id TEXT PRIMARY KEY CHECK(length(document_id) BETWEEN 1 AND 200 AND document_id NOT GLOB '*[^A-Za-z0-9._/-]*'),
    path TEXT NOT NULL UNIQUE CHECK(length(path) BETWEEN 1 AND 400 AND substr(path,1,1)<>'/'),
    origin TEXT NOT NULL CHECK(origin IN ('shipped','synced','uploaded','mounted')),
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 200),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX user_documents_author_idx ON user_documents(author);
CREATE TRIGGER user_documents_no_update BEFORE UPDATE ON user_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER user_documents_no_delete BEFORE DELETE ON user_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE user_document_versions (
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
    via TEXT NOT NULL CHECK(via IN ('sync','upload','shipped','remove')),
    lint_version INTEGER NOT NULL CHECK(lint_version >= 0),
    findings_json TEXT NOT NULL CHECK(json_valid(findings_json) AND length(CAST(findings_json AS BLOB)) <= 1048576),
    accepted INTEGER NOT NULL CHECK(accepted IN (0,1)),
    run_id TEXT CHECK(run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(document_id, version),
    CHECK((kind='content' AND digest IS NOT NULL AND size IS NOT NULL AND (body IS NULL)=(body_pruned_at IS NOT NULL))
          OR (kind='withdrawn' AND digest IS NULL AND size IS NULL AND body IS NULL AND body_pruned_at IS NULL AND accepted=1)),
    CHECK(via NOT IN ('upload','shipped') OR disk_uid IS NULL)
);
CREATE TRIGGER user_document_versions_no_delete BEFORE DELETE ON user_document_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER user_document_versions_prune_only BEFORE UPDATE ON user_document_versions
WHEN OLD.kind<>'content' OR OLD.body IS NULL OR OLD.body_pruned_at IS NOT NULL
  OR NEW.body IS NOT NULL OR NEW.body_pruned_at IS NULL
  OR NEW.version_id<>OLD.version_id OR NEW.document_id<>OLD.document_id OR NEW.version<>OLD.version OR NEW.kind<>OLD.kind
  OR NEW.digest IS NOT OLD.digest OR NEW.size IS NOT OLD.size OR NEW.disk_uid IS NOT OLD.disk_uid OR NEW.actor<>OLD.actor OR NEW.via<>OLD.via
  OR NEW.lint_version<>OLD.lint_version OR NEW.findings_json<>OLD.findings_json OR NEW.accepted<>OLD.accepted OR NEW.run_id IS NOT OLD.run_id OR NEW.created_at<>OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a version only loses its body, once'); END;

CREATE TABLE docs_sync_runs (
    run_id TEXT PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 128),
    intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 128),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    via TEXT NOT NULL CHECK(via IN ('sync','upload','remove')),
    started_at TEXT NOT NULL CHECK(length(started_at) BETWEEN 10 AND 40),
    finished_at TEXT NOT NULL CHECK(length(finished_at) BETWEEN 10 AND 40),
    loaded INTEGER NOT NULL CHECK(loaded >= 0),
    refused INTEGER NOT NULL CHECK(refused >= 0),
    withdrawn INTEGER NOT NULL CHECK(withdrawn >= 0),
    unchanged INTEGER NOT NULL CHECK(unchanged >= 0),
    log_json TEXT NOT NULL CHECK(json_valid(log_json) AND length(CAST(log_json AS BLOB)) <= 1048576),
    CHECK(finished_at >= started_at)
);
CREATE INDEX docs_sync_runs_started_idx ON docs_sync_runs(started_at);
CREATE TRIGGER docs_sync_runs_no_update BEFORE UPDATE ON docs_sync_runs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 85;
