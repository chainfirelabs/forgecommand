-- Schema 80 (FC-37.13d1) is the durable record of writing an approved result to a person's own folder (the write itself comes in a later slice; this only adds the place it is recorded).
--
-- folder_writes: one row per write.  write_id names it (1 to 80 characters of letters, digits, underscore and hyphen), repository_id is the managed repository whose folder is written (the same shape as
-- folder_bindings, and a foreign key to it: a write that names no binding is refused), task_id and attempt_id name the approved work and candidate_sha the commit that was approved (base_sha is the commit the
-- folder was bound to); both are 40 or 64 lowercase hexadecimal digits.  route is FILES (the files of the result written one by one) or BUNDLE (the result handed over as a bundle), both named now so the second needs
-- no migration.  path, device and inode are the folder's identity at the moment of the write, in the shape folder_bindings keeps them.  actor is the person who asked, manifest_json is the full list of what the write will change
-- (valid JSON, at most 16 MiB; the engine refuses a larger write plainly before it changes anything) and manifest_digest is its SHA-256.  There is deliberately no foreign key to tasks or attempts: like a binding, the
-- row is the controller's record of an act on a person's folder and must outlive the work it came from; no work-project purge touches it (it names no project).
--
-- folder_write_events: what happened to a write, append only.  A write's state is its newest event (event_id order).  STARTED, with the full manifest already in folder_writes, is committed before the first change,
-- then DONE or FAILED; a restore is RESTORE_STARTED followed by RESTORE_DONE or RESTORE_FAILED and may repeat.  At most one STARTED and at most one of DONE or FAILED are accepted for a write, by partial unique indexes.
-- detail_json is valid JSON of at most 1 MiB.
--
-- A row of either table is never changed and never removed.  Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these tables.
-- A fresh install and an upgrade both end with the same objects.
CREATE TABLE folder_writes (
    write_id TEXT PRIMARY KEY CHECK(length(write_id) BETWEEN 1 AND 80 AND write_id NOT GLOB '*[^A-Za-z0-9_-]*'),
    repository_id TEXT NOT NULL REFERENCES folder_bindings(repository_id) CHECK(length(repository_id)=29 AND substr(repository_id,1,13)='local/folder-' AND substr(repository_id,14) NOT GLOB '*[^0-9a-f]*'),
    task_id TEXT NOT NULL CHECK(length(task_id) BETWEEN 1 AND 200),
    attempt_id TEXT NOT NULL CHECK(length(attempt_id) BETWEEN 1 AND 200),
    candidate_sha TEXT NOT NULL CHECK(length(candidate_sha) IN (40,64) AND candidate_sha NOT GLOB '*[^0-9a-f]*'),
    base_sha TEXT NOT NULL CHECK(length(base_sha) IN (40,64) AND base_sha NOT GLOB '*[^0-9a-f]*'),
    route TEXT NOT NULL CHECK(route IN ('FILES','BUNDLE')),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 400 AND substr(path,1,1)='/'),
    device TEXT NOT NULL CHECK(length(device) BETWEEN 1 AND 20 AND device NOT GLOB '*[^0-9]*'),
    inode TEXT NOT NULL CHECK(length(inode) BETWEEN 1 AND 20 AND inode NOT GLOB '*[^0-9]*'),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json) AND length(CAST(manifest_json AS BLOB)) <= 16777216),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX folder_writes_repository_idx ON folder_writes(repository_id);
CREATE TRIGGER folder_writes_no_update BEFORE UPDATE ON folder_writes BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER folder_writes_no_delete BEFORE DELETE ON folder_writes BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE folder_write_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    write_id TEXT NOT NULL REFERENCES folder_writes(write_id),
    event TEXT NOT NULL CHECK(event IN ('STARTED','DONE','FAILED','RESTORE_STARTED','RESTORE_DONE','RESTORE_FAILED')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND length(CAST(detail_json AS BLOB)) <= 1048576),
    occurred_at TEXT NOT NULL CHECK(length(occurred_at) BETWEEN 10 AND 40)
);
CREATE INDEX folder_write_events_write_idx ON folder_write_events(write_id, event_id);
CREATE UNIQUE INDEX folder_write_events_started_once ON folder_write_events(write_id) WHERE event = 'STARTED';
CREATE UNIQUE INDEX folder_write_events_ended_once ON folder_write_events(write_id) WHERE event IN ('DONE','FAILED');
CREATE TRIGGER folder_write_events_no_update BEFORE UPDATE ON folder_write_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER folder_write_events_no_delete BEFORE DELETE ON folder_write_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 80;
