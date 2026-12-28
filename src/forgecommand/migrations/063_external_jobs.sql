-- Schema 63 (FC-21.2) adds the ledger of jobs that an automation principal submitted through a confirmed plan template (schema 62).  The code name is external_jobs because "jobs" already means the
-- integration and documentation jobs of the operator state and the model-routing jobs; in the product's words an external job is a "job".  A job is bounded work that an automation principal asked for;
-- the controller plans it inside the template, confirms the plan without a person only when the template and the plan both pass (judged again at that moment), and otherwise waits for a person.
-- The status and the result of a job are never stored here: they are derived on every read from the controller's own records (the request, the plan, the tasks and the verification records).
--
-- external_jobs: one immutable row for each job.  job_id names the job (job- and 16 hex characters).  principal_id is the automation principal that submitted it, and template_id with template_version
-- the exact template version it was admitted under (a stored plan template version).  target_kind and target_id are the repository or the group the template covers (never a parameter of the job) and
-- risk the risk the job asked for.  objective is the text of the request (at most 4,000 characters, scanned for secrets before it is stored), correlation_id the caller's own reference (echoed back,
-- never used to find a duplicate: the intent envelope's idempotency key does that), and document_ids_json the documents attached (always an empty list in this release).  request_id (unique) is the
-- request the controller keeps for the job, and intent_id correlates the row with the audit trail.
-- external_job_events: immutable events about a job: CONFIRMED_BY_TEMPLATE (the plan was confirmed without a person), HELD_FOR_PERSON (the template or the plan did not pass, so the plan waits for a
-- person; the refusal sentences are kept) and CANCEL_REQUESTED.  details_json is bounded to 8 KiB.
--
-- A fresh install and an upgrade both end with the same two tables.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE external_jobs (
    job_id TEXT NOT NULL PRIMARY KEY CHECK(length(job_id)=20 AND substr(job_id,1,4)='job-' AND substr(job_id,5) NOT GLOB '*[^0-9a-f]*'),
    principal_id TEXT NOT NULL REFERENCES operator_principals(principal_id),
    template_id TEXT NOT NULL,
    template_version INTEGER NOT NULL CHECK(template_version >= 1),
    target_kind TEXT NOT NULL CHECK(target_kind IN ('repository','group')),
    target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 200),
    risk TEXT NOT NULL CHECK(risk IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    objective TEXT NOT NULL CHECK(length(objective) BETWEEN 1 AND 4000),
    correlation_id TEXT CHECK(correlation_id IS NULL OR (length(correlation_id) BETWEEN 1 AND 128 AND correlation_id NOT GLOB '*[^A-Za-z0-9._:-]*')),
    document_ids_json TEXT NOT NULL CHECK(json_valid(document_ids_json) AND json_type(document_ids_json)='array' AND json_array_length(document_ids_json) <= 20),
    request_id TEXT NOT NULL UNIQUE CHECK(length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*'),
    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    FOREIGN KEY (template_id, template_version) REFERENCES plan_templates(template_id, version)
);
CREATE INDEX external_jobs_principal_idx ON external_jobs(principal_id, created_at);
CREATE TRIGGER external_jobs_immutable_update BEFORE UPDATE ON external_jobs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER external_jobs_immutable_delete BEFORE DELETE ON external_jobs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE external_job_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES external_jobs(job_id),
    kind TEXT NOT NULL CHECK(kind IN ('CONFIRMED_BY_TEMPLATE','HELD_FOR_PERSON','CANCEL_REQUESTED')),
    details_json TEXT NOT NULL CHECK(json_valid(details_json) AND json_type(details_json)='object' AND length(CAST(details_json AS BLOB)) <= 8192),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX external_job_events_job_idx ON external_job_events(job_id, event_id);
CREATE TRIGGER external_job_events_immutable_update BEFORE UPDATE ON external_job_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER external_job_events_immutable_delete BEFORE DELETE ON external_job_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=63;
