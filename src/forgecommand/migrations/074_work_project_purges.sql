-- Schema 74 (FC-32.1a, D-092) adds the hard purge of a deleted work project: work_project_purges, the append-only ledger of purges, and the rule that lets exactly one thing delete work-project rows.
--
-- A person can delete a work project (state DELETED, deleted_at set, retention_days default 90) and recover it until deleted_at plus retention_days.  After that date an administrator may purge it
-- through `forgecommand gc plan` and `forgecommand gc apply --confirm` with the plan's digest (the optional retention class work_projects, disabled unless the operator enables it).  Nothing else deletes these rows.
--
-- work_project_purges: one row for each purged project (a project is purged once).  purge_id is pg- plus 16 hex; due_at is the recovery date the purge was planned for; planned_digest is the digest of the
-- cleanup plan the administrator confirmed; counts_json says how many rows of each table were removed.  A row is created unfinished (finished_at and counts_json empty) in the transaction that purges,
-- and only for a project that is DELETED and past its recovery date (a trigger refuses any other); it is finished once, in the same transaction.  It is never changed again and never deleted.
--
-- The delete refusals on the project's own history tables are recreated so that they hold unless a purge is in progress for that project (an unfinished work_project_purges row): the repository links,
-- the request links, the plan links, the thread, the queued instructions and their events, the decisions and their events, the pause ledger, the project's event history and its members' event history, and the owner's member row.  No other trigger is relaxed
-- (work_projects itself still cannot be deleted: the row stays as a tombstone with the name "Purged project"), and every UPDATE refusal is unchanged.
-- Requests, tasks, attempts, commits and the audit log are not touched by a purge.
--
-- A fresh install and an upgrade both end with the same objects.  Only triggers are dropped and recreated (no table is rebuilt), so an upgrade changes no stored row; the upgrade writes the verified
-- pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE work_project_purges (
    purge_id TEXT PRIMARY KEY CHECK(length(purge_id)=19 AND substr(purge_id,1,3)='pg-' AND substr(purge_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL UNIQUE REFERENCES work_projects(work_project_id),
    due_at TEXT NOT NULL CHECK(length(due_at) BETWEEN 10 AND 40),
    planned_digest TEXT NOT NULL CHECK(length(planned_digest)=64),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    started_at TEXT NOT NULL CHECK(length(started_at) BETWEEN 10 AND 40),
    finished_at TEXT CHECK(finished_at IS NULL OR length(finished_at) BETWEEN 10 AND 40),
    counts_json TEXT CHECK(counts_json IS NULL OR (json_valid(counts_json) AND json_type(counts_json)='object' AND length(CAST(counts_json AS BLOB)) <= 4096)),
    CHECK((finished_at IS NULL) = (counts_json IS NULL))
);
CREATE TRIGGER work_project_purges_no_delete BEFORE DELETE ON work_project_purges BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_purges_finish_once BEFORE UPDATE ON work_project_purges
WHEN OLD.finished_at IS NOT NULL OR NEW.finished_at IS NULL OR NEW.counts_json IS NULL OR NEW.purge_id IS NOT OLD.purge_id OR NEW.work_project_id IS NOT OLD.work_project_id
  OR NEW.due_at IS NOT OLD.due_at OR NEW.planned_digest IS NOT OLD.planned_digest OR NEW.actor IS NOT OLD.actor OR NEW.started_at IS NOT OLD.started_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_purges_only_when_due BEFORE INSERT ON work_project_purges
WHEN NEW.finished_at IS NOT NULL OR NOT EXISTS (
    SELECT 1 FROM work_projects w WHERE w.work_project_id=NEW.work_project_id AND w.state='DELETED' AND w.deleted_at IS NOT NULL
      AND datetime(NEW.due_at)=datetime(w.deleted_at,'+'||w.retention_days||' days') AND datetime(NEW.due_at)<=datetime(NEW.started_at))
BEGIN SELECT RAISE(ABORT,'a purge is recorded only for a deleted work project that is past its recovery date'); END;
CREATE TRIGGER work_projects_purged_final BEFORE UPDATE ON work_projects
WHEN (NEW.state IS NOT 'DELETED' OR NEW.deleted_at IS NOT OLD.deleted_at)
  AND EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'a purged work project cannot be restored'); END;

-- The delete refusals, recreated: still immutable ledger rows, except while a purge of the project is in progress.
DROP TRIGGER work_project_repositories_no_delete;
CREATE TRIGGER work_project_repositories_no_delete BEFORE DELETE ON work_project_repositories WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER work_project_requests_no_delete;
CREATE TRIGGER work_project_requests_no_delete BEFORE DELETE ON work_project_requests WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER work_project_plans_no_delete;
CREATE TRIGGER work_project_plans_no_delete BEFORE DELETE ON work_project_plans WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER project_messages_no_delete;
CREATE TRIGGER project_messages_no_delete BEFORE DELETE ON project_messages WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER project_instructions_no_delete;
CREATE TRIGGER project_instructions_no_delete BEFORE DELETE ON project_instructions WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER decisions_no_delete;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER work_project_holds_no_delete;
CREATE TRIGGER work_project_holds_no_delete BEFORE DELETE ON work_project_holds WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER project_instruction_events_no_delete;
CREATE TRIGGER project_instruction_events_no_delete BEFORE DELETE ON project_instruction_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT i.work_project_id FROM project_instructions i WHERE i.instruction_id=OLD.instruction_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER decision_events_no_delete;
CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER work_project_members_owner_kept;
CREATE TRIGGER work_project_members_owner_kept BEFORE DELETE ON work_project_members WHEN OLD.role='owner' AND NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL)
BEGIN SELECT RAISE(ABORT,'the owner row cannot be removed'); END;
DROP TRIGGER work_project_events_no_delete;
CREATE TRIGGER work_project_events_no_delete BEFORE DELETE ON work_project_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DROP TRIGGER work_project_member_events_no_delete;
CREATE TRIGGER work_project_member_events_no_delete BEFORE DELETE ON work_project_member_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 74;
