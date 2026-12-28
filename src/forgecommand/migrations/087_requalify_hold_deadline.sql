-- Schema 87 (FC-QT-ADMIN QTA-d1b) gives a Fleet requalification job a dispatch-hold deadline: an absolute UTC time after which the job, if still active, ends as failed and new work is allowed again.
--
-- fleet_requalify_jobs gains one nullable column, hold_deadline_at (an ISO-8601 UTC timestamp).  It is set once, when the job is recorded.  The immutable-fields trigger lets it only be raised later (a person may, QTA-d2): it refuses lowering it, clearing it, and giving one to a row
-- that has none, and nothing extends it automatically; the 24 h cap from the start is enforced by the controller, not here.  Values are fixed-format ISO UTC strings written by the controller, so text comparison orders them.  A job recorded before this schema keeps NULL: only the existing expiry of a finished-but-undecided job applies to it.  The column is added in place, so every row is
-- kept exactly as it was, and the one-active-job index, the created index and the other two triggers are not touched; only the immutable-fields trigger is recreated, with the new column added to its list.
-- The migration verifies that no row was lost, gained or changed and that every existing row reads NULL for the new column.
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
ALTER TABLE fleet_requalify_jobs ADD COLUMN hold_deadline_at TEXT CHECK(hold_deadline_at IS NULL OR length(hold_deadline_at) BETWEEN 20 AND 40);
DROP TRIGGER fleet_requalify_jobs_immutable_fields;
CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.hold_deadline_at IS NOT OLD.hold_deadline_at AND (OLD.hold_deadline_at IS NULL OR NEW.hold_deadline_at IS NULL OR NEW.hold_deadline_at < OLD.hold_deadline_at))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 87;
