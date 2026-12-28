-- Schema 82 (FC-43d1c) lets the dashboard's Fleet requalification job record a FIRST activation: a Fleet that was imported but never activated has no activation event for the job to name.
--
-- fleet_requalify_jobs is rebuilt so that activation_event_id may be NULL, and only for a job whose cause is FIRST_ACTIVATION (a CHECK makes the two go together: a FIRST_ACTIVATION job has no activation event, every other
-- job still names the one it started from, 1 to 128 characters).  Every other column, CHECK, the one-active-job index, the created index and the three triggers (immutable fields, immutable once finished, never deleted)
-- are exactly what schema 45 gave them.  The rows are copied in their original order with every value unchanged, and the migration verifies that no row was lost, gained or changed.  Nothing else refers to this table,
-- so foreign-key enforcement is not touched.
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE fleet_requalify_jobs_v82 (
    job_id TEXT PRIMARY KEY CHECK(length(job_id)=19 AND substr(job_id,1,3)='rj-' AND substr(job_id,4) NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING','ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED')),
    fleet_id TEXT NOT NULL CHECK(length(fleet_id) BETWEEN 1 AND 128),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    activation_event_id TEXT CHECK(activation_event_id IS NULL OR length(activation_event_id) BETWEEN 1 AND 128),
    cause TEXT NOT NULL CHECK(length(cause) BETWEEN 1 AND 64),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 160),
    owner_pid INTEGER CHECK(owner_pid IS NULL OR owner_pid>0),
    owner_start_ticks INTEGER CHECK(owner_start_ticks IS NULL OR owner_start_ticks>=0),
    dispatch_before_json TEXT NOT NULL CHECK(json_valid(dispatch_before_json) AND length(CAST(dispatch_before_json AS BLOB))<=1024),
    dispatch_changed_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(dispatch_changed_json) AND length(CAST(dispatch_changed_json AS BLOB))<=1024),
    dispatch_restored_at TEXT,
    endpoints_json TEXT NOT NULL CHECK(json_valid(endpoints_json) AND length(CAST(endpoints_json AS BLOB))<=131072),
    plan_json TEXT CHECK(plan_json IS NULL OR (json_valid(plan_json) AND length(CAST(plan_json AS BLOB))<=262144)),
    plan_digest TEXT CHECK(plan_digest IS NULL OR (length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*')),
    message TEXT NOT NULL DEFAULT '' CHECK(length(message)<=2000),
    cancel_requested_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT,
    CHECK((state IN ('ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED'))=(finished_at IS NOT NULL)),
    CHECK(state NOT IN ('READY_TO_ACTIVATE','ACTIVATING','ACTIVATED') OR (plan_json IS NOT NULL AND plan_digest IS NOT NULL)),
    CHECK((cause='FIRST_ACTIVATION')=(activation_event_id IS NULL))
);
INSERT INTO fleet_requalify_jobs_v82(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,dispatch_changed_json,dispatch_restored_at,endpoints_json,
                                     plan_json,plan_digest,message,cancel_requested_at,created_at,updated_at,finished_at)
  SELECT job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,dispatch_changed_json,dispatch_restored_at,endpoints_json,
         plan_json,plan_digest,message,cancel_requested_at,created_at,updated_at,finished_at FROM fleet_requalify_jobs ORDER BY rowid;
DROP TABLE fleet_requalify_jobs;
ALTER TABLE fleet_requalify_jobs_v82 RENAME TO fleet_requalify_jobs;
CREATE UNIQUE INDEX fleet_requalify_jobs_one_active_idx ON fleet_requalify_jobs((1)) WHERE state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING');
CREATE INDEX fleet_requalify_jobs_created_idx ON fleet_requalify_jobs(created_at, job_id);
CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_requalify_jobs_immutable_finished BEFORE UPDATE ON fleet_requalify_jobs
WHEN OLD.state IN ('ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED')
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_requalify_jobs_immutable_delete BEFORE DELETE ON fleet_requalify_jobs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 82;
