-- Schema 95 (RC-F0-GRANT-NAME-AND-CONSENT, contract R54) gives each directory grant a name and records whether the project's owner agreed that managed machines may use a copy of the folder.
--
-- name: what step cards and stop messages call the folder in place of its id (1 to 60 characters; the controller also refuses control characters).  Existing grants have none; readers fall back to the id.
-- A live name is used once in a project (the controller compares names case-insensitively; this index holds the exact spelling).
-- remote_ok: 1 only when a person allowed remote use, and then remote_ok_by and remote_ok_at say who and when.  Existing grants stay 0: nothing leaves this machine without that answer.
-- require_memory: 1 only with remote_ok, for a copy kept in memory only.
-- None of these can change once written: the revoke trigger is recreated so that it also refuses a change to them.
ALTER TABLE project_path_grants ADD COLUMN name TEXT CHECK(name IS NULL OR length(name) BETWEEN 1 AND 60);
ALTER TABLE project_path_grants ADD COLUMN remote_ok INTEGER NOT NULL DEFAULT 0 CHECK(remote_ok IN (0,1));
ALTER TABLE project_path_grants ADD COLUMN remote_ok_by TEXT CHECK((remote_ok_by IS NULL) = (remote_ok=0) AND (remote_ok_by IS NULL OR length(remote_ok_by) BETWEEN 1 AND 200));
ALTER TABLE project_path_grants ADD COLUMN remote_ok_at TEXT CHECK((remote_ok_at IS NULL) = (remote_ok=0) AND (remote_ok_at IS NULL OR length(remote_ok_at) BETWEEN 10 AND 40));
ALTER TABLE project_path_grants ADD COLUMN require_memory INTEGER NOT NULL DEFAULT 0 CHECK(require_memory IN (0,1) AND (require_memory=0 OR remote_ok=1));
CREATE UNIQUE INDEX project_path_grants_live_name_idx ON project_path_grants(work_project_id, name) WHERE revoked_at IS NULL AND name IS NOT NULL;
DROP TRIGGER project_path_grants_revoke_once;
CREATE TRIGGER project_path_grants_revoke_once BEFORE UPDATE ON project_path_grants
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL OR NEW.revoke_reason IS NULL
  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.work_project_id IS NOT OLD.work_project_id OR NEW.path IS NOT OLD.path OR NEW.root IS NOT OLD.root
  OR NEW.decision_id IS NOT OLD.decision_id OR NEW.granted_by IS NOT OLD.granted_by OR NEW.granted_at IS NOT OLD.granted_at
  OR NEW.name IS NOT OLD.name OR NEW.remote_ok IS NOT OLD.remote_ok OR NEW.remote_ok_by IS NOT OLD.remote_ok_by OR NEW.remote_ok_at IS NOT OLD.remote_ok_at
  OR NEW.require_memory IS NOT OLD.require_memory
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

PRAGMA user_version = 95;
