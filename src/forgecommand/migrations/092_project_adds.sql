-- Schema 92 (FC-M2P2-PX1h-2a) adds the add journal: one row for each confirmed "add a project" (a folder that already exists, a Git repository started in one, or a repository cloned into the
-- controller's managed folder).  The journal is what lets a start-up put right an add that was stopped half way: it says which folder or entry the add made, by the device and inode it saw, so
-- recovery removes only that object and never something that merely has the same name.
--
-- project_adds: add_id is the journal's own id; account_id is the person who confirmed; plan_digest is the digest of the plan they confirmed; source_kind is folder (nothing is made), init or url;
-- repository_id is the id the registry will hold; path is the project folder; parent_path, temp_name and final_name name the entry the add makes inside parent_path (temporary name first, final
-- name after the rename; all three are empty for a folder add).  created_dev/created_ino are recorded right after the entry was made, moved_dev/moved_ino after it was renamed and re-read.
-- state: started -> created -> moved -> done (folder: started -> done); started, created and moved may end abandoned; done may end lost (the registry lost the entry).  reason and notice are short
-- plain sentences (never a secret, a path's content or a credential); notice is what the Admin page shows until someone acknowledges it (notice_acked_at, notice_acked_by).
--
-- Rules the database keeps: the fields that say what the add is never change; an identity once recorded never changes; only the legal state steps are allowed; a row is never deleted; at most one
-- add for a repository id is in flight (started, created or moved).
--
-- project_owners keeps its immutable-delete trigger with one exception: the owner row an add wrote (assigned_by 'added') may be deleted when that same add's row is lost, so a project the registry
-- lost does not keep an owner.  Every other owner row stays undeletable.
--
-- A fresh install and an upgrade both end with the same objects.  No existing row is changed; the upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup
-- (an older release refuses a schema it does not know).
CREATE TABLE project_adds (
    add_id TEXT PRIMARY KEY CHECK(length(add_id) BETWEEN 1 AND 64),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    plan_digest TEXT NOT NULL CHECK(length(plan_digest) BETWEEN 1 AND 100),
    source_kind TEXT NOT NULL CHECK(source_kind IN ('folder','init','url')),
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 4096),
    parent_path TEXT CHECK(parent_path IS NULL OR length(parent_path) BETWEEN 1 AND 4096),
    temp_name TEXT CHECK(temp_name IS NULL OR (length(temp_name) BETWEEN 1 AND 255 AND temp_name NOT IN ('.','..') AND instr(temp_name,'/')=0)),
    final_name TEXT CHECK(final_name IS NULL OR (length(final_name) BETWEEN 1 AND 255 AND final_name NOT IN ('.','..') AND instr(final_name,'/')=0)),
    created_dev INTEGER CHECK(created_dev IS NULL OR created_dev >= 0),
    created_ino INTEGER CHECK(created_ino IS NULL OR created_ino >= 0),
    moved_dev INTEGER CHECK(moved_dev IS NULL OR moved_dev >= 0),
    moved_ino INTEGER CHECK(moved_ino IS NULL OR moved_ino >= 0),
    state TEXT NOT NULL CHECK(state IN ('started','created','moved','done','abandoned','lost')),
    reason TEXT CHECK(reason IS NULL OR length(reason) <= 300),
    notice TEXT CHECK(notice IS NULL OR length(notice) <= 600),
    notice_acked_at TEXT,
    notice_acked_by TEXT CHECK(notice_acked_by IS NULL OR length(notice_acked_by) BETWEEN 1 AND 128),
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK((source_kind='folder') = (parent_path IS NULL AND temp_name IS NULL AND final_name IS NULL)),
    CHECK((created_dev IS NULL) = (created_ino IS NULL)),
    CHECK((moved_dev IS NULL) = (moved_ino IS NULL)),
    CHECK(moved_dev IS NULL OR created_dev IS NOT NULL),
    CHECK(state NOT IN ('created','moved') OR created_dev IS NOT NULL),
    CHECK(state<>'moved' OR moved_dev IS NOT NULL),
    CHECK(state NOT IN ('abandoned','lost') OR reason IS NOT NULL),
    CHECK((notice_acked_at IS NULL) = (notice_acked_by IS NULL)),
    CHECK(notice_acked_at IS NULL OR notice IS NOT NULL)
);
CREATE UNIQUE INDEX project_adds_in_flight_idx ON project_adds(repository_id) WHERE state IN ('started','created','moved');
CREATE INDEX project_adds_state_idx ON project_adds(state, started_at);
CREATE TRIGGER project_adds_immutable_fields BEFORE UPDATE ON project_adds
WHEN NEW.add_id IS NOT OLD.add_id OR NEW.account_id IS NOT OLD.account_id OR NEW.plan_digest IS NOT OLD.plan_digest OR NEW.source_kind IS NOT OLD.source_kind
  OR NEW.repository_id IS NOT OLD.repository_id OR NEW.path IS NOT OLD.path OR NEW.parent_path IS NOT OLD.parent_path OR NEW.temp_name IS NOT OLD.temp_name
  OR NEW.final_name IS NOT OLD.final_name OR NEW.started_at IS NOT OLD.started_at
  OR (OLD.created_dev IS NOT NULL AND (NEW.created_dev IS NOT OLD.created_dev OR NEW.created_ino IS NOT OLD.created_ino))
  OR (OLD.moved_dev IS NOT NULL AND (NEW.moved_dev IS NOT OLD.moved_dev OR NEW.moved_ino IS NOT OLD.moved_ino))
  OR (OLD.notice_acked_at IS NOT NULL AND (NEW.notice_acked_at IS NOT OLD.notice_acked_at OR NEW.notice_acked_by IS NOT OLD.notice_acked_by OR NEW.notice IS NOT OLD.notice))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_adds_legal_steps BEFORE UPDATE ON project_adds
WHEN NEW.state IS NOT OLD.state AND NOT (
     (OLD.state='started' AND NEW.state IN ('created','abandoned') ) OR (OLD.state='started' AND NEW.state='done' AND OLD.source_kind='folder')
  OR (OLD.state='created' AND NEW.state IN ('moved','abandoned')) OR (OLD.state='moved' AND NEW.state IN ('done','abandoned')) OR (OLD.state='done' AND NEW.state='lost'))
BEGIN SELECT RAISE(ABORT,'illegal project add step'); END;
CREATE TRIGGER project_adds_no_delete BEFORE DELETE ON project_adds BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER project_owners_immutable_delete;
CREATE TRIGGER project_owners_immutable_delete BEFORE DELETE ON project_owners
WHEN NOT (OLD.assigned_by='added' AND EXISTS (SELECT 1 FROM project_adds a WHERE a.repository_id=OLD.project_id AND a.account_id=OLD.account_id AND a.state='lost'))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=92;
