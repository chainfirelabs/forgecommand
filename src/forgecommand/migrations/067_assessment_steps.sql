-- Schema 67 (FC-27.2, D-077) adds the two ledgers behind security-assessment steps in confirmed plans: task_assessment_steps (the steps a task was confirmed with) and assessment_run_events (the append-only
-- events of each step's run against a security-assessment service such as TestSecurity).
--
-- A plan node may name up to three assessment steps, each {connection, profile, target}.  When the plan is confirmed, the steps of each task are written once, from the plan the person confirmed
-- (the plan digest binds them), and never edited: that is task_assessment_steps (task, plan, position 0 to 2, the connection's id, the profile's name, the target's id at the service).
--
-- Once the task's attempt is VERIFIED, the controller (never an agent) runs each step: it writes SUBMITTING (with the idempotency key, derived from the attempt, the position and the step's
-- canonical configuration), sends the request, then writes SUBMITTED with the service's run id (the two-phase submission: a restart between them resubmits with the same key and the service replays
-- the same run), polls (POLLED), reads the report, and writes COMPLETED (the run finished and its report was read), FAILED (the service says the run failed or was cancelled), ERROR (the controller
-- could not get a result: timeout, refusal, unsupported report), or, by a person, WAIVED.  Each event is a new row; the newest event of a step for an attempt is its state.
--   candidate_sha   the commit the controller verified for the attempt (an assessment is evidence about the named target, never about a commit the service does not hold).
--   idempotency_key the key sent with the submission; a retry by a person is a new key.
--   ts_run_id       the service's run id, stored the moment it is known (required from SUBMITTED on).
--   outcome_code    a code from the client's closed set (or a fixed word of the controller), never text a server said.
--   summary_json    at most 16 KiB: the severity counts and, for each tool, its name, version, image digest and ruleset identity.  Never a finding's text, an address or a key.
--   report_sha256   the SHA-256 of the full report kept as a private evidence file under the runtime directory (mode 0600 in a 0700 folder), and evidence_ref its name there; the file is checked
--                   against this digest whenever it is read.  Both are required for COMPLETED.
-- The summary and the counts are evidence, not authority: they never approve, merge or publish anything.  By default (the gate is off) a result changes nothing about the task; a policy profile may
-- turn the gate on, and then a result at or above a set severity sends the task back to rework once and an error holds the task out of integration until a person retries or waives the step.
--
-- Neither ledger is ever edited (the triggers below refuse UPDATE and DELETE).  A fresh install and an upgrade both end with the same tables.  No existing table is touched, so an upgrade changes no
-- stored row; the upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).  A database backup
-- carries the ledgers; the evidence files live under the runtime directory and are not part of it.
CREATE TABLE task_assessment_steps (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    plan_id TEXT NOT NULL REFERENCES objective_plans(plan_id),
    position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 2),
    connection_id TEXT NOT NULL CHECK(length(connection_id) BETWEEN 1 AND 48),
    profile TEXT NOT NULL CHECK(length(profile) BETWEEN 1 AND 80),
    target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 64),
    PRIMARY KEY(task_id, position)
);
CREATE INDEX task_assessment_steps_connection_idx ON task_assessment_steps(connection_id, task_id);
CREATE TRIGGER task_assessment_steps_immutable_update BEFORE UPDATE ON task_assessment_steps BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER task_assessment_steps_immutable_delete BEFORE DELETE ON task_assessment_steps BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE assessment_run_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    candidate_sha TEXT NOT NULL CHECK(length(candidate_sha) BETWEEN 40 AND 64 AND candidate_sha NOT GLOB '*[^0-9a-f]*'),
    position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 2),
    connection_id TEXT NOT NULL CHECK(length(connection_id) BETWEEN 1 AND 48),
    profile TEXT NOT NULL CHECK(length(profile) BETWEEN 1 AND 80),
    target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 64),
    idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 255),
    event TEXT NOT NULL CHECK(event IN ('SUBMITTING','SUBMITTED','POLLED','COMPLETED','FAILED','ERROR','WAIVED')),
    ts_run_id TEXT CHECK(ts_run_id IS NULL OR length(ts_run_id) BETWEEN 1 AND 64),
    outcome_code TEXT CHECK(outcome_code IS NULL OR length(outcome_code) BETWEEN 1 AND 40),
    summary_json TEXT NOT NULL CHECK(json_valid(summary_json) AND json_type(summary_json)='object' AND length(CAST(summary_json AS BLOB)) <= 16384),
    report_sha256 TEXT CHECK(report_sha256 IS NULL OR (length(report_sha256)=64 AND report_sha256 NOT GLOB '*[^0-9a-f]*')),
    evidence_ref TEXT CHECK(evidence_ref IS NULL OR length(evidence_ref) BETWEEN 1 AND 300),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    CHECK(event NOT IN ('SUBMITTED','POLLED','COMPLETED') OR ts_run_id IS NOT NULL),
    CHECK(event <> 'COMPLETED' OR (report_sha256 IS NOT NULL AND evidence_ref IS NOT NULL))
);
CREATE INDEX assessment_run_events_step_idx ON assessment_run_events(task_id, attempt_id, position, event_id);
CREATE INDEX assessment_run_events_run_idx ON assessment_run_events(ts_run_id) WHERE ts_run_id IS NOT NULL;
CREATE TRIGGER assessment_run_events_immutable_update BEFORE UPDATE ON assessment_run_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assessment_run_events_immutable_delete BEFORE DELETE ON assessment_run_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=67;
