-- Schema 90 (FC-QUAL-FAST QF-6e1) gives a Fleet requalification job the durable once-per-window marker that unattended renewal needs: a renewal key.
--
-- fleet_requalify_jobs gains one nullable column, renewal_key (a 64-character lower-case SHA-256 digest).  The key names what an unattended job set out to renew: the digest of every expiring qualification record (its id, its digest and its expiry) the job would replace.  It is not the
-- activation event, which moves when anything is activated.  An earlier unattended job for the same Fleet with the same key suppresses another unattended start, whatever state that job ended in, so a renewal that failed or needed a person is not retried every maintenance cycle; a person renewing from the Status page lifts it.
-- An unattended job must carry a key and an attended job must not: a new trigger refuses an insert that breaks that (a CHECK cannot do it, because jobs recorded by schema 89 may be unattended and have no key).  A job recorded before this schema keeps NULL.
-- The key is written once, when the job is recorded; the immutable-fields trigger is recreated with the new column added to its list, and every other rule in it (schemas 45, 82, 87 and 89) is kept exactly.
-- The column is added in place, so every row is kept exactly as it was, and the one-active-job index, the created index and the other two triggers are not touched.  The migration verifies that no row was lost, gained or changed and that every existing row reads NULL for the new column.
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
ALTER TABLE fleet_requalify_jobs ADD COLUMN renewal_key TEXT CHECK(renewal_key IS NULL OR (length(renewal_key)=64 AND renewal_key NOT GLOB '*[^0-9a-f]*'));
DROP TRIGGER fleet_requalify_jobs_immutable_fields;
CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.hold_deadline_at IS NOT OLD.hold_deadline_at AND (OLD.hold_deadline_at IS NULL OR NEW.hold_deadline_at IS NULL OR NEW.hold_deadline_at < OLD.hold_deadline_at))
  OR NEW.trigger IS NOT OLD.trigger OR NEW.renewal_setting_version IS NOT OLD.renewal_setting_version OR NEW.renewal_enabled_by IS NOT OLD.renewal_enabled_by
  OR NEW.renewal_key IS NOT OLD.renewal_key
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_requalify_jobs_renewal_key_insert BEFORE INSERT ON fleet_requalify_jobs
WHEN (NEW.trigger='unattended') IS NOT (NEW.renewal_key IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'renewal key rule: an unattended job carries one and an attended job does not'); END;
PRAGMA user_version = 90;
