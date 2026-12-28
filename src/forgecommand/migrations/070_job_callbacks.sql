-- Schema 70 (FC-28, D-084) adds the optional job-completion callback of job contract v1 (addendum 1): a signed, pointer-only notice that a job finished or needs a person, sent by the controller
-- to a receiver an administrator allowed for one automation principal.  Polling stays the authority; a callback only says that a read is worth doing now.  Nothing here changes a job: the status
-- is still derived on every read, and external_jobs stays immutable.
--
-- job_callback_registrations: one row for each automation principal an administrator enabled callbacks for (the deployment opt-in, made at the controller's own command line only).  hosts_json is
-- the one to five host names the controller may send to, allow_http whether this principal may use plain http (effective only while the deployment setting jobs.callback_plain_http is on too), and
-- state 'active' or 'disabled'.  A principal with no row, or a disabled row, has no callbacks.
-- job_callback_secrets: the signing secrets of a registration.  The value (32 random bytes as lower-case hex) is stored only sealed under the controller key (sealed_json) and is wiped when the secret
-- is retired.  A secret is active while it is not retired and its expires_at (set when a rotation starts an overlap) has not passed.
-- job_callbacks: one row for each job that asked for a callback.  url_sealed is the address, sealed under the controller key (as the secrets are; it is kept only to deliver to, never returned by any read, and a database restored on another machine cannot unseal it); url_sha256 and host are what audit and evidence carry.  transport
-- ('https' or 'http') is fixed from the URL when the job is accepted.  last_status is the status the last sweep saw (NULL before the first sweep), needs_human_count how many job.needs_human events were
-- queued (at most 10), and finished whether job.finished was queued.
-- job_callback_deliveries: the durable outbox, one row for each (job, event, ordinal).  delivery_id is a UUID that stays the same across retries, body the exact bytes that are signed and sent
-- (fixed when the row is made), state 'pending', 'delivered', 'failed' or 'refused', attempts at most 4, next_attempt_at set while pending, and last_error a code from a closed set (never a
-- response, a header or a value).  The identity columns of a row cannot be changed and no row is ever deleted.
--
-- A fresh install and an upgrade both end with the same four tables.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE job_callback_registrations (
    principal_id TEXT PRIMARY KEY REFERENCES operator_principals(principal_id),
    hosts_json TEXT NOT NULL CHECK(json_valid(hosts_json) AND json_type(hosts_json)='array' AND json_array_length(hosts_json) BETWEEN 1 AND 5 AND length(CAST(hosts_json AS BLOB)) <= 1500),
    allow_http INTEGER NOT NULL CHECK(allow_http IN (0,1)),
    state TEXT NOT NULL CHECK(state IN ('active','disabled')),
    enabled_at TEXT NOT NULL CHECK(length(enabled_at) BETWEEN 10 AND 40),
    enabled_by TEXT NOT NULL CHECK(length(enabled_by) BETWEEN 1 AND 200),
    changed_at TEXT NOT NULL CHECK(length(changed_at) BETWEEN 10 AND 40),
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 200)
);
CREATE TRIGGER job_callback_registrations_no_delete BEFORE DELETE ON job_callback_registrations BEGIN SELECT RAISE(ABORT,'job callback rows are never deleted'); END;
CREATE TABLE job_callback_secrets (
    secret_id TEXT PRIMARY KEY CHECK(length(secret_id)=16 AND secret_id NOT GLOB '*[^0-9a-f]*'),
    principal_id TEXT NOT NULL REFERENCES job_callback_registrations(principal_id),
    sealed_json TEXT CHECK(sealed_json IS NULL OR (json_valid(sealed_json) AND json_type(sealed_json)='object' AND length(CAST(sealed_json AS BLOB)) <= 1024)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 200),
    expires_at TEXT CHECK(expires_at IS NULL OR length(expires_at) BETWEEN 10 AND 40),
    retired_at TEXT CHECK(retired_at IS NULL OR length(retired_at) BETWEEN 10 AND 40),
    CHECK((retired_at IS NULL AND sealed_json IS NOT NULL) OR (retired_at IS NOT NULL AND sealed_json IS NULL))
);
CREATE INDEX job_callback_secrets_principal_idx ON job_callback_secrets(principal_id, created_at);
CREATE TRIGGER job_callback_secrets_no_delete BEFORE DELETE ON job_callback_secrets BEGIN SELECT RAISE(ABORT,'job callback rows are never deleted'); END;
CREATE TABLE job_callbacks (
    job_id TEXT PRIMARY KEY REFERENCES external_jobs(job_id),
    principal_id TEXT NOT NULL REFERENCES job_callback_registrations(principal_id),
    url_sealed TEXT NOT NULL CHECK(json_valid(url_sealed) AND json_type(url_sealed)='object' AND length(CAST(url_sealed AS BLOB)) <= 8192),
    url_sha256 TEXT NOT NULL CHECK(length(url_sha256)=64 AND url_sha256 NOT GLOB '*[^0-9a-f]*'),
    host TEXT NOT NULL CHECK(length(host) BETWEEN 1 AND 253),
    transport TEXT NOT NULL CHECK(transport IN ('https','http')),
    last_status TEXT CHECK(last_status IS NULL OR length(last_status) BETWEEN 1 AND 40),
    needs_human_count INTEGER NOT NULL DEFAULT 0 CHECK(needs_human_count BETWEEN 0 AND 10),
    finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    checked_at TEXT CHECK(checked_at IS NULL OR length(checked_at) BETWEEN 10 AND 40)
);
CREATE INDEX job_callbacks_open_idx ON job_callbacks(finished, checked_at);
CREATE TRIGGER job_callbacks_no_delete BEFORE DELETE ON job_callbacks BEGIN SELECT RAISE(ABORT,'job callback rows are never deleted'); END;
CREATE TABLE job_callback_deliveries (
    delivery_id TEXT PRIMARY KEY CHECK(length(delivery_id)=36 AND delivery_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-*' AND delivery_id NOT GLOB '*[^0-9a-f-]*'),
    job_id TEXT NOT NULL REFERENCES job_callbacks(job_id),
    event TEXT NOT NULL CHECK(event IN ('job.finished','job.needs_human')),
    ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 1 AND 10),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 2 AND 1024),
    transport TEXT NOT NULL CHECK(transport IN ('https','http')),
    state TEXT NOT NULL CHECK(state IN ('pending','delivered','failed','refused')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 4),
    next_attempt_at TEXT CHECK(next_attempt_at IS NULL OR length(next_attempt_at) BETWEEN 10 AND 40),
    last_error TEXT CHECK(last_error IS NULL OR last_error IN ('http_status','redirect','timeout','unreachable','certificate','too_large','address','host_not_allowed','http_not_allowed','registration_retired','no_secret')),
    delivered_at TEXT CHECK(delivered_at IS NULL OR length(delivered_at) BETWEEN 10 AND 40),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(job_id, event, ordinal),
    CHECK((state='pending') = (next_attempt_at IS NOT NULL)),
    CHECK((state='delivered') = (delivered_at IS NOT NULL)),
    CHECK(event<>'job.finished' OR ordinal=1)
);
CREATE INDEX job_callback_deliveries_due_idx ON job_callback_deliveries(state, next_attempt_at);
CREATE TRIGGER job_callback_deliveries_no_delete BEFORE DELETE ON job_callback_deliveries BEGIN SELECT RAISE(ABORT,'job callback rows are never deleted'); END;
CREATE TRIGGER job_callback_deliveries_identity BEFORE UPDATE ON job_callback_deliveries
WHEN NEW.delivery_id IS NOT OLD.delivery_id OR NEW.job_id IS NOT OLD.job_id OR NEW.event IS NOT OLD.event OR NEW.ordinal IS NOT OLD.ordinal OR NEW.body IS NOT OLD.body
  OR NEW.transport IS NOT OLD.transport OR NEW.created_at IS NOT OLD.created_at OR OLD.state IN ('delivered','failed','refused')
BEGIN SELECT RAISE(ABORT,'job callback delivery identity and end state are fixed'); END;
PRAGMA user_version = 70;
