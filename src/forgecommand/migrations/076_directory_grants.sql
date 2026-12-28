-- Schema 76 (FC-32.2) lets the owner of a work project allow its agents to READ a directory on this machine, and records every such allowance.
--
-- project_path_grants: the ledger of directory grants.  grant_id is dg- plus 16 hex.  path is the validated absolute path of a directory (no link in any component, no "." or ".." component, no trailing slash);
-- root is the configured root (controller.json directory_grant_roots) that path lies in or is; decision_id is the directory_access decision whose Allow created the grant.  A grant is always read-only and
-- always covers the directory and everything under it, so neither is a column.  A row never changes except once, to revoke it: revoked_at, revoked_by and revoke_reason are set together (a reason may be empty
-- but is at most 500 characters), and nothing else about the row can change.  Nothing deletes a row except the purge of its work project (migration 074's guard: an unfinished work_project_purges row for that
-- project).  A project has at most 8 live grants (a trigger), the same path is live at most once for a project (a unique index), and a grant is recorded only for a work project that accepts changes (not
-- ARCHIVED, not DELETED) only with a directory_access decision of that same project, and only when that decision was answered with its recommended option (Allow): the answer is written before the grant, in the same transaction.
--
-- decisions.source gains the value directory_access.  A CHECK cannot be widened in place, so decisions is rebuilt: the rows are copied in their original order with every value unchanged, and every trigger of the
-- table is created again exactly as schema 74 left it (decisions_no_update; decisions_no_delete and decision_events_no_delete with their purge guards).  decision_events is not touched (its trigger is dropped
-- and created again only because its body names decisions).  Foreign-key enforcement is switched off for the rebuild by the migration plan, and the migration verifies that no row was lost, gained or changed.
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it
-- does not know).  No directory is configured by default, so no grant can exist until the operator adds a root to controller.json.
DROP TRIGGER decision_events_no_delete;
CREATE TABLE decisions_v76 (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy','directory_access')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
);
INSERT INTO decisions_v76(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at)
  SELECT decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at FROM decisions ORDER BY rowid;
DROP TABLE decisions;
ALTER TABLE decisions_v76 RENAME TO decisions;
CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at);
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE project_path_grants (
    grant_id TEXT PRIMARY KEY CHECK(length(grant_id)=19 AND substr(grant_id,1,3)='dg-' AND substr(grant_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 2 AND 400 AND substr(path,1,1)='/' AND substr(path,-1)<>'/'),
    root TEXT NOT NULL CHECK(length(root) BETWEEN 2 AND 400 AND substr(root,1,1)='/' AND substr(root,-1)<>'/'),
    decision_id TEXT NOT NULL UNIQUE REFERENCES decisions(decision_id),
    granted_by TEXT NOT NULL CHECK(length(granted_by) BETWEEN 1 AND 200),
    granted_at TEXT NOT NULL CHECK(length(granted_at) BETWEEN 10 AND 40),
    revoked_at TEXT CHECK(revoked_at IS NULL OR length(revoked_at) BETWEEN 10 AND 40),
    revoked_by TEXT CHECK(revoked_by IS NULL OR length(revoked_by) BETWEEN 1 AND 200),
    revoke_reason TEXT CHECK(revoke_reason IS NULL OR length(revoke_reason) <= 500),
    CHECK(path = root OR substr(path,1,length(root)+1) = root || '/'),
    CHECK((revoked_at IS NULL) = (revoked_by IS NULL) AND (revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX project_path_grants_project_idx ON project_path_grants(work_project_id, granted_at, grant_id);
CREATE UNIQUE INDEX project_path_grants_live_path_idx ON project_path_grants(work_project_id, path) WHERE revoked_at IS NULL;
CREATE TRIGGER project_path_grants_no_delete BEFORE DELETE ON project_path_grants WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_path_grants_revoke_once BEFORE UPDATE ON project_path_grants
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL OR NEW.revoke_reason IS NULL
  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.work_project_id IS NOT OLD.work_project_id OR NEW.path IS NOT OLD.path OR NEW.root IS NOT OLD.root
  OR NEW.decision_id IS NOT OLD.decision_id OR NEW.granted_by IS NOT OLD.granted_by OR NEW.granted_at IS NOT OLD.granted_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_path_grants_open_project BEFORE INSERT ON project_path_grants
WHEN NEW.revoked_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM work_projects w WHERE w.work_project_id=NEW.work_project_id AND w.state NOT IN ('ARCHIVED','DELETED'))
BEGIN SELECT RAISE(ABORT,'a directory grant is recorded only for a work project that accepts changes'); END;
CREATE TRIGGER project_path_grants_decision_matches BEFORE INSERT ON project_path_grants
WHEN NOT EXISTS (SELECT 1 FROM decisions d WHERE d.decision_id=NEW.decision_id AND d.work_project_id=NEW.work_project_id AND d.source='directory_access')
BEGIN SELECT RAISE(ABORT,'a directory grant needs the directory decision of the same work project'); END;
CREATE TRIGGER project_path_grants_decision_allowed BEFORE INSERT ON project_path_grants
WHEN NOT EXISTS (SELECT 1 FROM decision_events e WHERE e.decision_id=NEW.decision_id AND e.state='ANSWERED' AND e.choice='recommended')
BEGIN SELECT RAISE(ABORT,'a directory grant needs a decision that was answered with Allow'); END;
CREATE TRIGGER project_path_grants_limit BEFORE INSERT ON project_path_grants
WHEN (SELECT COUNT(*) FROM project_path_grants g WHERE g.work_project_id=NEW.work_project_id AND g.revoked_at IS NULL) >= 8
BEGIN SELECT RAISE(ABORT,'a work project can have at most 8 directories'); END;
PRAGMA user_version = 76;
