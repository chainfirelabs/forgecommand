-- Schema 83 (FC-43g2) gives the controller what it needs to check, at the end of a remote attempt, which model the remote machine's own server showed.  Only names and digests are kept here,
-- never the contents a server or its files returned.
--
-- worker_job_end_identities: what the machine's worker said about its model server after the agent process ended (the names and digests of the protocol's modelIdentity, at most 4 KiB), one row
-- for a finished job that sent a usable one.  It is untrusted evidence, kept beside the finish and used only by the end check; a job whose worker sent nothing, or something the controller did not
-- accept, has no row ("absent").  It is written once, in the transaction that records the finish, and never changed or removed.  It lives in its own table so the finished job's row, its manifest
-- and its digest do not move.
--
-- machine_endpoint_baselines: one row per (machine, endpoint name) that has passed a controller-checked test job since this schema: the model server identity that machine showed when the test job
-- ended (served model, catalog digest, and the harness digest, configuration digest and build when the machine showed them), the controller endpoint the machine's endpoint maps to, and the test job
-- it came from.  A newer passed test replaces the row.  A machine never tested since this schema has no row, and its harness, configuration and build are then "not compared".
--
-- machine_endpoint_baseline_events: append only.  Every recording or replacement of a baseline adds one event that carries the whole new baseline and the job it replaced (NULL for the first).
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these objects.  A fresh install and an upgrade both end with the same objects.
CREATE TABLE worker_job_end_identities (
    job_id TEXT PRIMARY KEY REFERENCES worker_jobs(job_id),
    identity_json TEXT NOT NULL CHECK(json_valid(identity_json) AND length(CAST(identity_json AS BLOB)) <= 4096),
    recorded_at TEXT NOT NULL CHECK(length(recorded_at) BETWEEN 10 AND 40)
);
CREATE TRIGGER worker_job_end_identities_no_update BEFORE UPDATE ON worker_job_end_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_end_identities_no_delete BEFORE DELETE ON worker_job_end_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE machine_endpoint_baselines (
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id) CHECK(length(machine_id) BETWEEN 1 AND 63),
    endpoint_name TEXT NOT NULL CHECK(length(endpoint_name) BETWEEN 1 AND 128),
    controller_endpoint_id TEXT NOT NULL CHECK(length(controller_endpoint_id) BETWEEN 1 AND 128),
    served_model_id TEXT NOT NULL CHECK(length(served_model_id) BETWEEN 1 AND 200),
    catalog_digest TEXT NOT NULL CHECK(length(catalog_digest)=64 AND catalog_digest NOT GLOB '*[^0-9a-f]*'),
    harness_digest TEXT CHECK(harness_digest IS NULL OR (length(harness_digest)=64 AND harness_digest NOT GLOB '*[^0-9a-f]*')),
    config_digest TEXT CHECK(config_digest IS NULL OR (length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*')),
    build TEXT CHECK(build IS NULL OR length(build) BETWEEN 1 AND 512),
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    recorded_at TEXT NOT NULL CHECK(length(recorded_at) BETWEEN 10 AND 40),
    PRIMARY KEY(machine_id, endpoint_name)
);
CREATE TRIGGER machine_endpoint_baselines_no_delete BEFORE DELETE ON machine_endpoint_baselines BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_endpoint_baselines_replace_only BEFORE UPDATE ON machine_endpoint_baselines
WHEN NEW.machine_id<>OLD.machine_id OR NEW.endpoint_name<>OLD.endpoint_name OR NEW.job_id=OLD.job_id
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a baseline is only replaced by the baseline of a newer test job'); END;

CREATE TABLE machine_endpoint_baseline_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    endpoint_name TEXT NOT NULL CHECK(length(endpoint_name) BETWEEN 1 AND 128),
    event TEXT NOT NULL CHECK(event IN ('RECORDED','REPLACED')),
    controller_endpoint_id TEXT NOT NULL CHECK(length(controller_endpoint_id) BETWEEN 1 AND 128),
    served_model_id TEXT NOT NULL CHECK(length(served_model_id) BETWEEN 1 AND 200),
    catalog_digest TEXT NOT NULL CHECK(length(catalog_digest)=64 AND catalog_digest NOT GLOB '*[^0-9a-f]*'),
    harness_digest TEXT CHECK(harness_digest IS NULL OR (length(harness_digest)=64 AND harness_digest NOT GLOB '*[^0-9a-f]*')),
    config_digest TEXT CHECK(config_digest IS NULL OR (length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*')),
    build TEXT CHECK(build IS NULL OR length(build) BETWEEN 1 AND 512),
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    replaced_job_id TEXT CHECK(replaced_job_id IS NULL OR length(replaced_job_id) BETWEEN 1 AND 128),
    occurred_at TEXT NOT NULL CHECK(length(occurred_at) BETWEEN 10 AND 40),
    CHECK((event='REPLACED')=(replaced_job_id IS NOT NULL))
);
CREATE INDEX machine_endpoint_baseline_events_idx ON machine_endpoint_baseline_events(machine_id, endpoint_name, event_id);
CREATE TRIGGER machine_endpoint_baseline_events_no_update BEFORE UPDATE ON machine_endpoint_baseline_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_endpoint_baseline_events_no_delete BEFORE DELETE ON machine_endpoint_baseline_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 83;
