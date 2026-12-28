-- Schema 57 (D-037, D-043, D-045, Stage 18b) lets a Kubernetes cluster be one machine that runs agents as pods.  Nothing here is used until it is: a fresh install and an upgrade end with
-- every new table empty, and no cluster exists until an administrator adds one.
--
-- machine_identities is rebuilt once so that a machine has a kind (WORKER, which enrolled with a code, or KUBERNETES, which an administrator added) and so that token_id may be empty
-- for a cluster alone: a cluster has no enrollment code.  Every row is copied unchanged (the migration verifies this), the table keeps its triggers, and the kind never changes.
--
-- cluster_configs: the versioned, append-only configuration of a cluster (how the controller reaches its API, the namespace, the image pinned by digest, the resources, the model
-- endpoints and the controller address the pods use, and the isolation the cluster is approved for).  A change appends one row; the newest row of a cluster is in force.  The digest
-- of the version in force is what an approval and a passed check are bound to.  No row holds a secret (a cluster API token is a stored key, named here and never copied).
--
-- cluster_checks: what the controller proved about a cluster for one configuration version: its permissions, the network policy and a probe pod (CHECK), or that a small test job
-- passed through it (TEST).  Evidence, appended and never edited.
--
-- pod_job_tokens: the one-use credential minted for one step's pod.  Only the sha256 of the token is kept.  ISSUED becomes REDEEMED once, or VOID (never redeemed in time, the step
-- ended, the token was used twice or by the wrong pod).  The pod's name and uid, the certificate it received, the report it made before it ran anything (network tripwire and the
-- isolation it measured) and the image the cluster says it ran are kept with it.  Nothing here is a Kubernetes Secret and the table holds no token.
--
-- cluster_pods / cluster_events: what the cluster says about the pods and events of the pods the controller made.  Untrusted evidence: bounded, redacted, never authority.  Only the
-- watch writes them, and only the controller's maintenance turns anything into a change of a step.
--
-- worker_jobs.isolation: the isolation a step's pod measured (sandbox, or pod-only: no user namespace).  Set once.  machine_certificates.job_id: a certificate that is good for one
-- job only (a pod's job certificate); it is refused for every other job and for every machine route.

CREATE TABLE machine_identities_v57 (
    machine_id TEXT PRIMARY KEY CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
    kind TEXT NOT NULL DEFAULT 'WORKER' CHECK(kind IN ('WORKER','KUBERNETES')),
    state TEXT NOT NULL CHECK(state IN ('QUARANTINED','APPROVED','REFUSED','REVOKED')),
    qualification TEXT NOT NULL DEFAULT 'NONE' CHECK(qualification IN ('NONE','PENDING','PASSED','FAILED')),
    token_id TEXT UNIQUE REFERENCES enrollment_codes(token_id),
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
    CHECK(kind='KUBERNETES' OR token_id IS NOT NULL),
    CHECK(state<>'APPROVED' OR (approval_json IS NOT NULL AND qualification='PASSED'))
);
INSERT INTO machine_identities_v57(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,
                                   worker_version,last_contact_at,last_report_at)
  SELECT machine_id,'WORKER',state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,
         worker_version,last_contact_at,last_report_at FROM machine_identities ORDER BY machine_id;
DROP TABLE machine_identities;
ALTER TABLE machine_identities_v57 RENAME TO machine_identities;
CREATE INDEX machine_identities_state_idx ON machine_identities(state);
CREATE TRIGGER machine_identities_immutable_delete BEFORE DELETE ON machine_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_identities_final_states BEFORE UPDATE ON machine_identities
WHEN NEW.machine_id<>OLD.machine_id OR NEW.kind<>OLD.kind OR NEW.token_id IS NOT OLD.token_id OR NEW.enrolled_at<>OLD.enrolled_at
  OR (OLD.state IN ('REFUSED','REVOKED') AND NEW.state<>OLD.state)
  OR (OLD.state='APPROVED' AND NEW.state NOT IN ('APPROVED','REVOKED'))
  OR (OLD.state='QUARANTINED' AND NEW.state='QUARANTINED' AND OLD.approval_json IS NOT NULL AND OLD.qualification<>'FAILED' AND NEW.approval_json IS NOT OLD.approval_json)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE cluster_configs (
    cluster_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    version INTEGER NOT NULL CHECK(version >= 1),
    config_json TEXT NOT NULL CHECK(json_valid(config_json) AND length(CAST(config_json AS BLOB)) BETWEEN 2 AND 32768),
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 300),
    PRIMARY KEY(cluster_id, version)
);
CREATE TRIGGER cluster_configs_immutable_update BEFORE UPDATE ON cluster_configs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER cluster_configs_immutable_delete BEFORE DELETE ON cluster_configs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

-- (a cluster is a machine of kind KUBERNETES, and only such a machine has a configuration)
CREATE TRIGGER cluster_configs_only_clusters BEFORE INSERT ON cluster_configs
WHEN (SELECT kind FROM machine_identities WHERE machine_id=NEW.cluster_id) IS NOT 'KUBERNETES'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: only a cluster has a configuration'); END;

CREATE TABLE cluster_checks (
    check_id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id TEXT NOT NULL,
    config_version INTEGER NOT NULL,
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('CHECK','TEST')),
    outcome TEXT NOT NULL CHECK(outcome IN ('PASSED','FAILED')),
    job_id TEXT REFERENCES worker_jobs(job_id),
    details_json TEXT NOT NULL CHECK(json_valid(details_json) AND length(CAST(details_json AS BLOB)) <= 16384),
    checked_at TEXT NOT NULL,
    checked_by TEXT NOT NULL CHECK(length(checked_by) BETWEEN 1 AND 128),
    FOREIGN KEY(cluster_id, config_version) REFERENCES cluster_configs(cluster_id, version),
    CHECK(kind<>'TEST' OR job_id IS NOT NULL)
);
CREATE INDEX cluster_checks_cluster_idx ON cluster_checks(cluster_id, kind, config_version, check_id);
CREATE TRIGGER cluster_checks_immutable_update BEFORE UPDATE ON cluster_checks BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER cluster_checks_immutable_delete BEFORE DELETE ON cluster_checks BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE pod_job_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK(length(token_sha256)=64 AND token_sha256 NOT GLOB '*[^0-9a-f]*'),
    job_id TEXT NOT NULL UNIQUE REFERENCES worker_jobs(job_id),
    cluster_id TEXT NOT NULL,
    config_version INTEGER NOT NULL,
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('ISSUED','REDEEMED','VOID')),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    job_name TEXT NOT NULL CHECK(length(job_name) BETWEEN 1 AND 63),
    job_uid TEXT CHECK(job_uid IS NULL OR length(job_uid) BETWEEN 1 AND 128),
    redeemed_at TEXT,
    pod_name TEXT CHECK(pod_name IS NULL OR length(pod_name) BETWEEN 1 AND 253),
    pod_uid TEXT CHECK(pod_uid IS NULL OR length(pod_uid) BETWEEN 1 AND 128),
    source_address TEXT CHECK(source_address IS NULL OR length(source_address) <= 80),
    cert_serial TEXT CHECK(cert_serial IS NULL OR length(cert_serial) BETWEEN 8 AND 40),
    reported_at TEXT,
    report_json TEXT CHECK(report_json IS NULL OR (json_valid(report_json) AND length(CAST(report_json AS BLOB)) <= 16384)),
    image_id TEXT CHECK(image_id IS NULL OR length(image_id) <= 400),
    image_verified_at TEXT,
    voided_at TEXT,
    void_reason TEXT CHECK(void_reason IS NULL OR length(void_reason) <= 400),
    job_deleted_at TEXT,
    job_gone_at TEXT,
    FOREIGN KEY(cluster_id, config_version) REFERENCES cluster_configs(cluster_id, version),
    CHECK(state<>'REDEEMED' OR (redeemed_at IS NOT NULL AND pod_name IS NOT NULL AND pod_uid IS NOT NULL)),
    CHECK((state='VOID')=(voided_at IS NOT NULL))
);
CREATE INDEX pod_job_tokens_cluster_idx ON pod_job_tokens(cluster_id, state);
CREATE TRIGGER pod_job_tokens_immutable_delete BEFORE DELETE ON pod_job_tokens BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER pod_job_tokens_one_way BEFORE UPDATE ON pod_job_tokens
WHEN NEW.token_sha256<>OLD.token_sha256 OR NEW.job_id<>OLD.job_id OR NEW.cluster_id<>OLD.cluster_id OR NEW.config_version<>OLD.config_version OR NEW.config_digest<>OLD.config_digest
  OR NEW.issued_at<>OLD.issued_at OR NEW.expires_at<>OLD.expires_at OR NEW.job_name<>OLD.job_name
  OR (OLD.state='VOID' AND (NEW.state<>'VOID' OR NEW.voided_at IS NOT OLD.voided_at OR NEW.void_reason IS NOT OLD.void_reason OR NEW.redeemed_at IS NOT OLD.redeemed_at OR NEW.pod_name IS NOT OLD.pod_name
        OR NEW.pod_uid IS NOT OLD.pod_uid OR NEW.cert_serial IS NOT OLD.cert_serial OR NEW.job_uid IS NOT OLD.job_uid OR NEW.reported_at IS NOT OLD.reported_at OR NEW.report_json IS NOT OLD.report_json
        OR NEW.image_id IS NOT OLD.image_id OR NEW.image_verified_at IS NOT OLD.image_verified_at))
  OR (OLD.state='REDEEMED' AND NEW.state='ISSUED')
  OR (OLD.state='REDEEMED' AND (NEW.redeemed_at IS NOT OLD.redeemed_at OR NEW.pod_name IS NOT OLD.pod_name OR NEW.pod_uid IS NOT OLD.pod_uid OR NEW.cert_serial IS NOT OLD.cert_serial))
  OR (OLD.job_uid IS NOT NULL AND NEW.job_uid IS NOT OLD.job_uid)
  OR (OLD.report_json IS NOT NULL AND NEW.report_json IS NOT OLD.report_json)
  OR (OLD.image_id IS NOT NULL AND NEW.image_id IS NOT OLD.image_id)
  OR (OLD.job_deleted_at IS NOT NULL AND NEW.job_deleted_at IS NOT OLD.job_deleted_at)
  OR (OLD.job_gone_at IS NOT NULL AND NEW.job_gone_at IS NOT OLD.job_gone_at)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE cluster_pods (
    cluster_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    pod_uid TEXT NOT NULL CHECK(length(pod_uid) BETWEEN 1 AND 128),
    pod_name TEXT NOT NULL CHECK(length(pod_name) BETWEEN 1 AND 253),
    job_name TEXT CHECK(job_name IS NULL OR length(job_name) <= 63),
    role TEXT CHECK(role IS NULL OR role IN ('agent','probe')),
    phase TEXT NOT NULL CHECK(length(phase) <= 32),
    reason TEXT CHECK(reason IS NULL OR length(reason) <= 200),
    message TEXT CHECK(message IS NULL OR length(message) <= 400),
    pod_ip TEXT CHECK(pod_ip IS NULL OR length(pod_ip) <= 80),
    image_id TEXT CHECK(image_id IS NULL OR length(image_id) <= 400),
    exit_code INTEGER,
    restart_count INTEGER NOT NULL DEFAULT 0 CHECK(restart_count >= 0),
    log_tail TEXT CHECK(log_tail IS NULL OR length(CAST(log_tail AS BLOB)) <= 8192),
    created_at TEXT,
    observed_at TEXT NOT NULL,
    deleted_at TEXT,
    PRIMARY KEY(cluster_id, pod_uid)
);
CREATE INDEX cluster_pods_job_idx ON cluster_pods(cluster_id, job_name);

CREATE TABLE cluster_events (
    cluster_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    event_uid TEXT NOT NULL CHECK(length(event_uid) BETWEEN 1 AND 128),
    object_kind TEXT NOT NULL CHECK(length(object_kind) <= 32),
    object_name TEXT NOT NULL CHECK(length(object_name) BETWEEN 1 AND 253),
    job_name TEXT CHECK(job_name IS NULL OR length(job_name) <= 63),
    event_type TEXT CHECK(event_type IS NULL OR length(event_type) <= 32),
    reason TEXT CHECK(reason IS NULL OR length(reason) <= 100),
    message TEXT CHECK(message IS NULL OR length(message) <= 400),
    count INTEGER NOT NULL DEFAULT 1 CHECK(count >= 1),
    last_seen TEXT,
    observed_at TEXT NOT NULL,
    PRIMARY KEY(cluster_id, event_uid)
);
CREATE INDEX cluster_events_job_idx ON cluster_events(cluster_id, job_name, observed_at);

ALTER TABLE worker_jobs ADD COLUMN isolation TEXT CHECK(isolation IS NULL OR isolation IN ('sandbox','pod-only'));
CREATE TRIGGER worker_jobs_isolation_once BEFORE UPDATE OF isolation ON worker_jobs
WHEN OLD.isolation IS NOT NULL AND NEW.isolation IS NOT OLD.isolation
BEGIN SELECT RAISE(ABORT,'immutable ledger row: the isolation a step measured is set once'); END;

ALTER TABLE machine_certificates ADD COLUMN job_id TEXT REFERENCES worker_jobs(job_id);
CREATE INDEX machine_certificates_job_idx ON machine_certificates(job_id);
DROP TRIGGER machine_certificates_state_only;
CREATE TRIGGER machine_certificates_state_only BEFORE UPDATE ON machine_certificates
WHEN NEW.serial<>OLD.serial OR NEW.machine_id<>OLD.machine_id OR NEW.cert_sha256<>OLD.cert_sha256 OR NEW.public_key_sha256<>OLD.public_key_sha256
  OR NEW.not_before<>OLD.not_before OR NEW.not_after<>OLD.not_after OR NEW.issued_at<>OLD.issued_at OR NEW.issued_by<>OLD.issued_by OR NEW.job_id IS NOT OLD.job_id
  OR OLD.state='REVOKED' OR (OLD.state='SUPERSEDED' AND NEW.state='CURRENT')
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
-- (a job certificate belongs to a cluster and to one of that cluster's jobs, and to nothing else)
CREATE TRIGGER machine_certificates_job_scope BEFORE INSERT ON machine_certificates
WHEN NEW.job_id IS NOT NULL AND ((SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS NOT 'KUBERNETES'
                                 OR (SELECT machine_id FROM worker_jobs WHERE job_id=NEW.job_id) IS NOT NEW.machine_id)
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a job certificate belongs to one job of a cluster'); END;
-- (and a cluster has no certificate of its own: every certificate of a cluster is one job's)
CREATE TRIGGER machine_certificates_cluster_job_only BEFORE INSERT ON machine_certificates
WHEN NEW.job_id IS NULL AND (SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS 'KUBERNETES'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a cluster has only the certificates of its steps'); END;

PRAGMA user_version=57;
