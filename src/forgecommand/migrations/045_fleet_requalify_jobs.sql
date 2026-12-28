-- Schema 45 (D-029, Stage 16f) adds two tables: the dashboard Fleet requalification job record, and append-only token scope grants so a
-- scope can be added to an existing access token (a token row itself is immutable) without issuing a new token.
--
-- The Fleet requalification job record.  One row per job that pauses new work, lets running work
-- finish, requalifies each model of the active Fleet one at a time and, after a person confirms the results, activates the new
-- qualification.  The row is the durable truth of the job: its state, the Fleet it started from, each model's progress and result, the
-- dispatch switches as they were before the job touched them (so a restart can put them back), who started it and when.
--
-- A row changes while its job is active and never after the job ends: the immutable-field trigger keeps what the job started from, the
-- finished-row trigger freezes a job once it is ACTIVATED, DECLINED, FAILED, CANCELED or INTERRUPTED, and a row can never be deleted.  At
-- most one job is active at a time (the partial unique index).  The row holds no token, secret or model output.  The activation plan
-- (when the job reached READY_TO_ACTIVATE) is stored here with its digest, so a person's confirmation is bound to exactly that plan.
CREATE TABLE fleet_requalify_jobs (
    job_id TEXT PRIMARY KEY CHECK(length(job_id)=19 AND substr(job_id,1,3)='rj-' AND substr(job_id,4) NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING','ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED')),
    fleet_id TEXT NOT NULL CHECK(length(fleet_id) BETWEEN 1 AND 128),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    activation_event_id TEXT NOT NULL CHECK(length(activation_event_id) BETWEEN 1 AND 128),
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
    CHECK(state NOT IN ('READY_TO_ACTIVATE','ACTIVATING','ACTIVATED') OR (plan_json IS NOT NULL AND plan_digest IS NOT NULL))
);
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
-- A scope granted to an existing access token (`forgecommand token grant`, workstation only).  A token's effective scopes are the scopes it was
-- issued with plus its grants.  Append-only: a grant is never changed or removed (revoke the token to end all of its access).
CREATE TABLE operator_token_scope_grants (
    grant_id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id TEXT NOT NULL REFERENCES operator_tokens(token_id),
    scope TEXT NOT NULL CHECK(length(scope) BETWEEN 1 AND 64 AND scope NOT GLOB '*[^a-z:_-]*'),
    granted_at TEXT NOT NULL,
    granted_by TEXT NOT NULL CHECK(length(granted_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
    UNIQUE(token_id, scope)
);
CREATE INDEX operator_token_scope_grants_token_idx ON operator_token_scope_grants(token_id);
CREATE TRIGGER operator_token_scope_grants_immutable_update BEFORE UPDATE ON operator_token_scope_grants BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_token_scope_grants_immutable_delete BEFORE DELETE ON operator_token_scope_grants BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=45;
