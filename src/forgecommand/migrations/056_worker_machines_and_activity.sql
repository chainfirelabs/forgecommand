-- Schema 56 (D-037, D-043, D-044, Stage 18a) records the machines that connect out to the controller, the work offered to them and what they send back, and the live
-- activity feed of every agent.  Nothing here is used until it is: a fresh install and an upgrade end with every new table empty, no machine certificate authority exists
-- until an administrator creates the first enrollment code, and the worker listener stays off until it is configured.
--
-- enrollment_codes: a one-time code an administrator creates for an intended machine id.  Only the hash of the code's secret is stored; the code itself is shown once.  A code is
-- ACTIVE until it is used once, revoked, or past its expiry (the expiry is judged on the controller's clock).  Nothing but the state may ever change.
--
-- machine_identities: one row per machine that enrolled.  It starts QUARANTINED (visible, given no work).  An administrator or an operator approves or refuses it; approval records
-- who chose what (trust zone, repositories, concurrency) and completes only after one controller-checked test job has passed (qualification PENDING, then PASSED or FAILED).
-- REFUSED and REVOKED are final.  facts_json, self_test_json and endpoints_json are the machine's own last report: untrusted evidence, bounded, never authority.
--
-- machine_identity_events: the append-only history of one machine's identity (who did what and why).  Immutable.
--
-- machine_certificates: the certificates the controller's authority signed for a machine.  The controller sets the subject, the serial and the lifetime; the table holds the digest of
-- the certificate the machine presents (revocation is a change of state, checked on every request).  Nothing but the state may ever change.
--
-- worker_jobs: one row for each job offered to a machine (a step of a task, or the test job of an approval).  The controller's clock decides every time in it.  The row carries the
-- machine's evidence (heartbeats, the finished result manifest, the stop proof); only the controller's maintenance turns that evidence into a change of a task's state.
--
-- worker_job_inputs / worker_job_artifacts: what the controller shipped (the packet, the base commit as a bundle, the request's documents) and what the machine returned (the result
-- packet and bundle, or partial work), each with its sha256 and size.  Immutable.  The files live in a controller-owned staging folder.
--
-- worker_job_commands: what the controller wants a machine to do next (cancel, interrupt, recover, release); delivered with the machine's next heartbeat.
--
-- recovered_work: partial work that came back after the controller had already given up on a machine: kept as quarantined evidence, never applied.
--
-- activity_events / activity_streams: the bounded, redacted history of what an agent did (messages, commands, files changed, check results), for every agent, local or remote.
-- At most 5,000 events or 1 MiB of events for one attempt, then one truncation marker.  Removed together with the attempt.

CREATE TABLE enrollment_codes (
    token_id TEXT PRIMARY KEY CHECK(length(token_id)=6 AND token_id NOT GLOB '*[^a-z0-9]*'),
    machine_id TEXT NOT NULL CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
    secret_sha256 TEXT NOT NULL CHECK(length(secret_sha256)=64 AND secret_sha256 NOT GLOB '*[^0-9a-f]*'),
    ca_fingerprint TEXT NOT NULL CHECK(length(ca_fingerprint)=64 AND ca_fingerprint NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('ACTIVE','USED','REVOKED')),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    revoked_by TEXT,
    CHECK((state='USED')=(used_at IS NOT NULL)),
    CHECK((state='REVOKED')=(revoked_at IS NOT NULL))
);
CREATE INDEX enrollment_codes_machine_idx ON enrollment_codes(machine_id, state);
CREATE TRIGGER enrollment_codes_immutable_delete BEFORE DELETE ON enrollment_codes BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER enrollment_codes_one_way BEFORE UPDATE ON enrollment_codes
WHEN OLD.state<>'ACTIVE' OR NEW.token_id<>OLD.token_id OR NEW.machine_id<>OLD.machine_id OR NEW.secret_sha256<>OLD.secret_sha256 OR NEW.ca_fingerprint<>OLD.ca_fingerprint
  OR NEW.created_at<>OLD.created_at OR NEW.created_by<>OLD.created_by OR NEW.expires_at<>OLD.expires_at OR NEW.state='ACTIVE'
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE machine_identities (
    machine_id TEXT PRIMARY KEY CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
    state TEXT NOT NULL CHECK(state IN ('QUARANTINED','APPROVED','REFUSED','REVOKED')),
    qualification TEXT NOT NULL DEFAULT 'NONE' CHECK(qualification IN ('NONE','PENDING','PASSED','FAILED')),
    token_id TEXT NOT NULL UNIQUE REFERENCES enrollment_codes(token_id),
    enrolled_at TEXT NOT NULL,
    state_changed_at TEXT NOT NULL,
    approval_json TEXT CHECK(approval_json IS NULL OR (json_valid(approval_json) AND length(CAST(approval_json AS BLOB)) <= 16384)),
    facts_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(facts_json) AND length(CAST(facts_json AS BLOB)) <= 16384),
    self_test_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(self_test_json) AND length(CAST(self_test_json AS BLOB)) <= 16384),
    endpoints_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(endpoints_json) AND length(CAST(endpoints_json AS BLOB)) <= 16384),
    qualification_json TEXT CHECK(qualification_json IS NULL OR (json_valid(qualification_json) AND length(CAST(qualification_json AS BLOB)) <= 16384)),
    worker_version TEXT CHECK(worker_version IS NULL OR length(worker_version) <= 64),
    last_contact_at TEXT,
    last_report_at TEXT,
    CHECK(state<>'APPROVED' OR (approval_json IS NOT NULL AND qualification='PASSED'))
);
CREATE INDEX machine_identities_state_idx ON machine_identities(state);
CREATE TRIGGER machine_identities_immutable_delete BEFORE DELETE ON machine_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_identities_final_states BEFORE UPDATE ON machine_identities
WHEN NEW.machine_id<>OLD.machine_id OR NEW.token_id<>OLD.token_id OR NEW.enrolled_at<>OLD.enrolled_at
  OR (OLD.state IN ('REFUSED','REVOKED') AND NEW.state<>OLD.state)
  OR (OLD.state='APPROVED' AND NEW.state NOT IN ('APPROVED','REVOKED'))
  OR (OLD.state='QUARANTINED' AND NEW.state='QUARANTINED' AND OLD.approval_json IS NOT NULL AND OLD.qualification<>'FAILED' AND NEW.approval_json IS NOT OLD.approval_json)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE machine_identity_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    event_type TEXT NOT NULL CHECK(event_type IN ('ENROLLED','APPROVAL_RECORDED','TEST_PASSED','TEST_FAILED','APPROVED','REFUSED','REVOKED','CERTIFICATE_RENEWED','ENROLLMENT_REFUSED')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 1000),
    details_json TEXT NOT NULL CHECK(json_valid(details_json) AND length(CAST(details_json AS BLOB)) <= 16384),
    occurred_at TEXT NOT NULL
);
CREATE INDEX machine_identity_events_machine_idx ON machine_identity_events(machine_id, event_id);
CREATE TRIGGER machine_identity_events_immutable_update BEFORE UPDATE ON machine_identity_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_identity_events_immutable_delete BEFORE DELETE ON machine_identity_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE machine_certificates (
    serial TEXT PRIMARY KEY CHECK(length(serial) BETWEEN 8 AND 40 AND serial NOT GLOB '*[^0-9a-f]*'),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    cert_sha256 TEXT NOT NULL UNIQUE CHECK(length(cert_sha256)=64 AND cert_sha256 NOT GLOB '*[^0-9a-f]*'),
    public_key_sha256 TEXT NOT NULL CHECK(length(public_key_sha256)=64 AND public_key_sha256 NOT GLOB '*[^0-9a-f]*'),
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('CURRENT','SUPERSEDED','REVOKED')),
    issued_at TEXT NOT NULL,
    issued_by TEXT NOT NULL CHECK(length(issued_by) BETWEEN 1 AND 128)
);
CREATE INDEX machine_certificates_machine_idx ON machine_certificates(machine_id, state);
CREATE TRIGGER machine_certificates_immutable_delete BEFORE DELETE ON machine_certificates BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_certificates_state_only BEFORE UPDATE ON machine_certificates
WHEN NEW.serial<>OLD.serial OR NEW.machine_id<>OLD.machine_id OR NEW.cert_sha256<>OLD.cert_sha256 OR NEW.public_key_sha256<>OLD.public_key_sha256
  OR NEW.not_before<>OLD.not_before OR NEW.not_after<>OLD.not_after OR NEW.issued_at<>OLD.issued_at OR NEW.issued_by<>OLD.issued_by
  OR OLD.state='REVOKED' OR (OLD.state='SUPERSEDED' AND NEW.state='CURRENT')
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE worker_jobs (
    job_id TEXT PRIMARY KEY CHECK(length(job_id) BETWEEN 1 AND 128),
    kind TEXT NOT NULL CHECK(kind IN ('STEP','MACHINE_TEST')),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    task_id TEXT REFERENCES tasks(task_id),
    attempt_id TEXT UNIQUE REFERENCES attempts(attempt_id),
    dispatch_id TEXT NOT NULL UNIQUE CHECK(length(dispatch_id) BETWEEN 1 AND 128),
    runner_id TEXT NOT NULL UNIQUE CHECK(length(runner_id) BETWEEN 1 AND 128),
    lease_id TEXT UNIQUE CHECK(lease_id IS NULL OR length(lease_id) BETWEEN 1 AND 128),
    state TEXT NOT NULL CHECK(state IN ('OFFERED','GRANTED','ACCEPTED','FINISHED','STOPPED','WITHDRAWN','SILENT')),
    endpoint_name TEXT NOT NULL CHECK(length(endpoint_name) BETWEEN 1 AND 128),
    base_sha TEXT NOT NULL CHECK(length(base_sha) IN (40,64) AND base_sha NOT GLOB '*[^0-9a-f]*'),
    packet_sha256 TEXT NOT NULL CHECK(length(packet_sha256)=64 AND packet_sha256 NOT GLOB '*[^0-9a-f]*'),
    documents_delivered INTEGER NOT NULL DEFAULT 0 CHECK(documents_delivered IN (0,1)),
    offered_at TEXT NOT NULL,
    granted_at TEXT,
    accepted_at TEXT,
    last_heartbeat_at TEXT,
    lease_expires_at TEXT,
    finished_at TEXT,
    manifest_json TEXT CHECK(manifest_json IS NULL OR (json_valid(manifest_json) AND length(CAST(manifest_json AS BLOB)) <= 16384)),
    manifest_digest TEXT CHECK(manifest_digest IS NULL OR (length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*')),
    stopped_at TEXT,
    stop_proof TEXT CHECK(stop_proof IS NULL OR length(stop_proof) BETWEEN 1 AND 512),
    stop_kind TEXT CHECK(stop_kind IS NULL OR stop_kind IN ('cancel','interrupt','failed','fenced','never-accepted','recovered')),
    silent_at TEXT,
    released_at TEXT,
    CHECK((kind='STEP' AND task_id IS NOT NULL AND attempt_id IS NOT NULL AND lease_id IS NOT NULL) OR (kind='MACHINE_TEST' AND task_id IS NULL AND attempt_id IS NULL)),
    CHECK((state='FINISHED')=(manifest_json IS NOT NULL AND manifest_digest IS NOT NULL AND finished_at IS NOT NULL) OR state IN ('STOPPED','SILENT','WITHDRAWN'))
);
CREATE INDEX worker_jobs_machine_idx ON worker_jobs(machine_id, state);
CREATE TRIGGER worker_jobs_immutable_delete BEFORE DELETE ON worker_jobs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_jobs_identity_fixed BEFORE UPDATE ON worker_jobs
WHEN NEW.job_id<>OLD.job_id OR NEW.kind<>OLD.kind OR NEW.machine_id<>OLD.machine_id OR NEW.task_id IS NOT OLD.task_id OR NEW.attempt_id IS NOT OLD.attempt_id
  OR NEW.dispatch_id<>OLD.dispatch_id OR NEW.runner_id<>OLD.runner_id OR NEW.lease_id IS NOT OLD.lease_id OR NEW.base_sha<>OLD.base_sha
  OR NEW.packet_sha256<>OLD.packet_sha256 OR NEW.offered_at<>OLD.offered_at OR NEW.endpoint_name<>OLD.endpoint_name OR NEW.documents_delivered<>OLD.documents_delivered
  OR (OLD.manifest_json IS NOT NULL AND NEW.manifest_json IS NOT OLD.manifest_json)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

-- (defence in depth) a job only moves along the ways the protocol lets it: offered, then granted, then accepted, then finished; a stop or a silence can end it from any live state;
-- a silent job can still be stopped (its machine handing the work over); finished and withdrawn jobs never move again.
CREATE TRIGGER worker_jobs_state_moves BEFORE UPDATE OF state ON worker_jobs
WHEN NEW.state<>OLD.state AND NOT (
     (OLD.state='OFFERED' AND NEW.state IN ('GRANTED','WITHDRAWN','SILENT','STOPPED'))
  OR (OLD.state='GRANTED' AND NEW.state IN ('ACCEPTED','STOPPED','SILENT'))
  OR (OLD.state='ACCEPTED' AND NEW.state IN ('FINISHED','STOPPED','SILENT'))
  OR (OLD.state='SILENT' AND NEW.state='STOPPED'))
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a job does not move between those states'); END;

CREATE TABLE worker_job_inputs (
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    name TEXT NOT NULL CHECK(name IN ('packet','bundle','documents')),
    sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    bytes INTEGER NOT NULL CHECK(bytes >= 1),
    PRIMARY KEY(job_id, name)
);
CREATE TRIGGER worker_job_inputs_immutable_update BEFORE UPDATE ON worker_job_inputs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_inputs_immutable_delete BEFORE DELETE ON worker_job_inputs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE worker_job_artifacts (
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    name TEXT NOT NULL CHECK(name IN ('bundle','packet','partial')),
    sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    bytes INTEGER NOT NULL CHECK(bytes >= 1),
    received_at TEXT NOT NULL,
    PRIMARY KEY(job_id, name)
);
CREATE TRIGGER worker_job_artifacts_immutable_update BEFORE UPDATE ON worker_job_artifacts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_artifacts_immutable_delete BEFORE DELETE ON worker_job_artifacts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE worker_job_commands (
    command_id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    command TEXT NOT NULL CHECK(command IN ('cancel','interrupt','recover','release')),
    issued_at TEXT NOT NULL,
    issued_by TEXT NOT NULL CHECK(length(issued_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 500),
    delivered_at TEXT,
    acknowledged_at TEXT,
    UNIQUE(job_id, command)
);
CREATE TRIGGER worker_job_commands_immutable_delete BEFORE DELETE ON worker_job_commands BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_commands_progress_only BEFORE UPDATE ON worker_job_commands
WHEN NEW.command_id<>OLD.command_id OR NEW.job_id<>OLD.job_id OR NEW.command<>OLD.command OR NEW.issued_at<>OLD.issued_at OR NEW.issued_by<>OLD.issued_by OR NEW.reason<>OLD.reason
  OR (OLD.acknowledged_at IS NOT NULL AND NEW.acknowledged_at IS NOT OLD.acknowledged_at)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE recovered_work (
    recovery_id TEXT PRIMARY KEY CHECK(length(recovery_id) BETWEEN 1 AND 128),
    job_id TEXT NOT NULL UNIQUE REFERENCES worker_jobs(job_id),
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    state TEXT NOT NULL CHECK(state IN ('RECEIVED','IMPORTED','REJECTED')),
    artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256)=64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'),
    artifact_bytes INTEGER NOT NULL CHECK(artifact_bytes >= 1),
    base_sha TEXT NOT NULL CHECK(length(base_sha) IN (40,64) AND base_sha NOT GLOB '*[^0-9a-f]*'),
    candidate_sha TEXT CHECK(candidate_sha IS NULL OR (length(candidate_sha) IN (40,64) AND candidate_sha NOT GLOB '*[^0-9a-f]*')),
    quarantine_ref TEXT CHECK(quarantine_ref IS NULL OR length(quarantine_ref) BETWEEN 1 AND 255),
    changed_files_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(changed_files_json) AND length(CAST(changed_files_json AS BLOB)) <= 16384),
    detail TEXT NOT NULL DEFAULT '' CHECK(length(detail) <= 500),
    received_at TEXT NOT NULL,
    decided_at TEXT,
    CHECK((state='RECEIVED')=(decided_at IS NULL))
);
CREATE INDEX recovered_work_attempt_idx ON recovered_work(attempt_id);
CREATE TRIGGER recovered_work_immutable_delete BEFORE DELETE ON recovered_work BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER recovered_work_decide_once BEFORE UPDATE ON recovered_work
WHEN OLD.state<>'RECEIVED' OR NEW.recovery_id<>OLD.recovery_id OR NEW.job_id<>OLD.job_id OR NEW.attempt_id<>OLD.attempt_id OR NEW.machine_id<>OLD.machine_id
  OR NEW.artifact_sha256<>OLD.artifact_sha256 OR NEW.artifact_bytes<>OLD.artifact_bytes OR NEW.base_sha<>OLD.base_sha OR NEW.received_at<>OLD.received_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE activity_streams (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id) ON DELETE CASCADE,
    event_count INTEGER NOT NULL DEFAULT 0 CHECK(event_count >= 0),
    byte_count INTEGER NOT NULL DEFAULT 0 CHECK(byte_count >= 0),
    last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq >= 0),
    truncated INTEGER NOT NULL DEFAULT 0 CHECK(truncated IN (0,1)),
    source TEXT NOT NULL CHECK(source IN ('local','remote')),
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE activity_events (
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK(seq >= 1),
    event_type TEXT NOT NULL CHECK(event_type IN ('message','command_started','command_finished','file_changed','check_result','truncated')),
    recorded_at TEXT NOT NULL,
    body_json TEXT NOT NULL CHECK(json_valid(body_json) AND length(CAST(body_json AS BLOB)) <= 2048),
    PRIMARY KEY(attempt_id, seq)
);
CREATE TRIGGER activity_events_immutable_update BEFORE UPDATE ON activity_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

PRAGMA user_version=56;
