-- Schema 58 (D-037, D-043, D-046, Stage 18c) lets a machine be reached over SSH (the fallback where nothing can connect out) and lets an administrator declare the model services a person may
-- ask to be restarted on a remote machine.  Nothing here is used until it is: a fresh install and an upgrade end with every new table empty, no SSH machine exists until an administrator
-- adds one, the restart setting is off and nothing is declared.
--
-- machine_identities is rebuilt once more so that a machine may also be of kind SSH (an administrator added it; it has no enrollment code and no machine certificate) and so that it can
-- keep the unit state its worker last reported for the model services declared on it (services_json, empty until a worker reports some).  Every row is copied unchanged (the migration
-- verifies this), the table keeps its triggers, and the kind never changes.
--
-- ssh_machine_configs: the versioned, append-only configuration of an SSH machine (its host name, port, user, the host key pinned before the first connection and the name of the stored key
-- it signs in with).  A change appends one row; the newest row of a machine is in force.  The digest of the version in force is what an approval and a passed check are bound to.  No row
-- holds a secret: the private key is a stored key, named here and never copied.
--
-- ssh_checks: what the controller proved about an SSH machine for one configuration version: that it can connect, that the pinned host key matches, that its worker answers and passes the
-- same self-test as any worker (CHECK), or that a small test job passed through it (TEST).  Evidence, appended and never edited.
--
-- ssh_sessions: one row for each time the controller held (or tried to hold) a session with an SSH machine.  Evidence about the connection, never about a step.
--
-- api_keys.purpose: what a stored key is for.  An 'api' key is sent to a provider's host; an 'ssh' key is an SSH private key used to sign in to a machine.  Each refuses the other's use.
--
-- declared_services: the model services an administrator declared restartable on a machine (append-only; a withdrawal is a new row).  Only declared services can be restarted, and only
-- when the machine's own file lists them too.
--
-- service_restarts: a person's request to restart one declared service, and where it stands (waiting for running steps, commanded, restarted, testing, done, canceled before anything was
-- run, or kept held with the reason).  The row only moves forward.  machine_commands: the command the controller sent to the machine for it (the machine answers in its next report).

DROP TRIGGER cluster_configs_only_clusters;
DROP TRIGGER machine_certificates_job_scope;
DROP TRIGGER machine_certificates_cluster_job_only;

CREATE TABLE machine_identities_v58 (
    machine_id TEXT PRIMARY KEY CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
    kind TEXT NOT NULL DEFAULT 'WORKER' CHECK(kind IN ('WORKER','KUBERNETES','SSH')),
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
    services_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(services_json) AND length(CAST(services_json AS BLOB)) <= 8192),
    CHECK(kind IN ('KUBERNETES','SSH') OR token_id IS NOT NULL),
    CHECK(state<>'APPROVED' OR (approval_json IS NOT NULL AND qualification='PASSED'))
);
INSERT INTO machine_identities_v58(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,
                                   worker_version,last_contact_at,last_report_at)
  SELECT machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,
         worker_version,last_contact_at,last_report_at FROM machine_identities ORDER BY machine_id;
DROP TABLE machine_identities;
ALTER TABLE machine_identities_v58 RENAME TO machine_identities;
CREATE INDEX machine_identities_state_idx ON machine_identities(state);
CREATE TRIGGER machine_identities_immutable_delete BEFORE DELETE ON machine_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_identities_final_states BEFORE UPDATE ON machine_identities
WHEN NEW.machine_id<>OLD.machine_id OR NEW.kind<>OLD.kind OR NEW.token_id IS NOT OLD.token_id OR NEW.enrolled_at<>OLD.enrolled_at
  OR (OLD.state IN ('REFUSED','REVOKED') AND NEW.state<>OLD.state)
  OR (OLD.state='APPROVED' AND NEW.state NOT IN ('APPROVED','REVOKED'))
  OR (OLD.state='QUARANTINED' AND NEW.state='QUARANTINED' AND OLD.approval_json IS NOT NULL AND OLD.qualification<>'FAILED' AND NEW.approval_json IS NOT OLD.approval_json)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

-- (a cluster is a machine of kind KUBERNETES, and only such a machine has a configuration)
CREATE TRIGGER cluster_configs_only_clusters BEFORE INSERT ON cluster_configs
WHEN (SELECT kind FROM machine_identities WHERE machine_id=NEW.cluster_id) IS NOT 'KUBERNETES'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: only a cluster has a configuration'); END;
-- (a job certificate belongs to a cluster and to one of that cluster's jobs, and to nothing else)
CREATE TRIGGER machine_certificates_job_scope BEFORE INSERT ON machine_certificates
WHEN NEW.job_id IS NOT NULL AND ((SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS NOT 'KUBERNETES'
                                 OR (SELECT machine_id FROM worker_jobs WHERE job_id=NEW.job_id) IS NOT NEW.machine_id)
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a job certificate belongs to one job of a cluster'); END;
-- (and a cluster has no certificate of its own: every certificate of a cluster is one job's)
CREATE TRIGGER machine_certificates_cluster_job_only BEFORE INSERT ON machine_certificates
WHEN NEW.job_id IS NULL AND (SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS 'KUBERNETES'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a cluster has only the certificates of its steps'); END;
-- (an SSH machine has no certificate at all: the session, judged by the controller on every request, is its identity)
CREATE TRIGGER machine_certificates_not_for_ssh BEFORE INSERT ON machine_certificates
WHEN (SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS 'SSH'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: an SSH machine has no certificate'); END;

CREATE TABLE ssh_machine_configs (
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    version INTEGER NOT NULL CHECK(version >= 1),
    config_json TEXT NOT NULL CHECK(json_valid(config_json) AND length(CAST(config_json AS BLOB)) BETWEEN 2 AND 16384),
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 300),
    PRIMARY KEY(machine_id, version)
);
CREATE TRIGGER ssh_machine_configs_immutable_update BEFORE UPDATE ON ssh_machine_configs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER ssh_machine_configs_immutable_delete BEFORE DELETE ON ssh_machine_configs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER ssh_machine_configs_only_ssh BEFORE INSERT ON ssh_machine_configs
WHEN (SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS NOT 'SSH'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: only an SSH machine has a configuration'); END;

CREATE TABLE ssh_checks (
    check_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL,
    config_version INTEGER NOT NULL,
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('CHECK','TEST')),
    outcome TEXT NOT NULL CHECK(outcome IN ('PASSED','FAILED')),
    job_id TEXT REFERENCES worker_jobs(job_id),
    details_json TEXT NOT NULL CHECK(json_valid(details_json) AND length(CAST(details_json AS BLOB)) <= 16384),
    checked_at TEXT NOT NULL,
    checked_by TEXT NOT NULL CHECK(length(checked_by) BETWEEN 1 AND 128),
    FOREIGN KEY(machine_id, config_version) REFERENCES ssh_machine_configs(machine_id, version),
    CHECK(kind<>'TEST' OR job_id IS NOT NULL)
);
CREATE INDEX ssh_checks_machine_idx ON ssh_checks(machine_id, kind, config_version, check_id);
CREATE TRIGGER ssh_checks_immutable_update BEFORE UPDATE ON ssh_checks BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER ssh_checks_immutable_delete BEFORE DELETE ON ssh_checks BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE ssh_sessions (
    session_id TEXT PRIMARY KEY CHECK(length(session_id) BETWEEN 8 AND 64),
    machine_id TEXT NOT NULL,
    config_version INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('CONNECTED','ENDED','FAILED')),
    started_at TEXT NOT NULL,
    last_contact_at TEXT,
    ended_at TEXT,
    end_reason TEXT CHECK(end_reason IS NULL OR length(end_reason) <= 400),
    worker_version TEXT CHECK(worker_version IS NULL OR length(worker_version) <= 64),
    FOREIGN KEY(machine_id, config_version) REFERENCES ssh_machine_configs(machine_id, version),
    CHECK((state='CONNECTED')=(ended_at IS NULL))
);
CREATE INDEX ssh_sessions_machine_idx ON ssh_sessions(machine_id, started_at);
CREATE TRIGGER ssh_sessions_immutable_delete BEFORE DELETE ON ssh_sessions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER ssh_sessions_one_way BEFORE UPDATE ON ssh_sessions
WHEN NEW.session_id<>OLD.session_id OR NEW.machine_id<>OLD.machine_id OR NEW.config_version<>OLD.config_version OR NEW.started_at<>OLD.started_at
  OR (OLD.state<>'CONNECTED') OR (OLD.state='CONNECTED' AND NEW.state='FAILED')
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

ALTER TABLE api_keys ADD COLUMN purpose TEXT NOT NULL DEFAULT 'api' CHECK(purpose IN ('api','ssh'));
CREATE TRIGGER api_keys_purpose_fixed BEFORE UPDATE OF purpose ON api_keys
WHEN NEW.purpose<>OLD.purpose
BEGIN SELECT RAISE(ABORT,'immutable ledger row: what a stored key is for never changes'); END;

CREATE TABLE declared_services (
    declaration_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    service_name TEXT NOT NULL CHECK(length(service_name) BETWEEN 1 AND 48 AND substr(service_name,1,1) GLOB '[a-z]' AND service_name NOT GLOB '*[^a-z0-9-]*'),
    endpoint_name TEXT NOT NULL CHECK(length(endpoint_name) BETWEEN 1 AND 128),
    action TEXT NOT NULL CHECK(action IN ('DECLARED','WITHDRAWN')),
    declared_at TEXT NOT NULL,
    declared_by TEXT NOT NULL CHECK(length(declared_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 300)
);
CREATE INDEX declared_services_machine_idx ON declared_services(machine_id, service_name, declaration_id);
CREATE TRIGGER declared_services_immutable_update BEFORE UPDATE ON declared_services BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER declared_services_immutable_delete BEFORE DELETE ON declared_services BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER declared_services_not_for_clusters BEFORE INSERT ON declared_services
WHEN (SELECT kind FROM machine_identities WHERE machine_id=NEW.machine_id) IS 'KUBERNETES'
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a cluster has no model service to declare'); END;

CREATE TABLE service_restarts (
    restart_id TEXT PRIMARY KEY CHECK(length(restart_id) BETWEEN 8 AND 64),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    service_name TEXT NOT NULL,
    endpoint_name TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('WAITING','COMMANDED','RESTARTED','TESTING','DONE','KEPT_HELD','CANCELED')),
    now_requested INTEGER NOT NULL DEFAULT 0 CHECK(now_requested IN (0,1)),
    requested_by TEXT NOT NULL CHECK(length(requested_by) BETWEEN 1 AND 128),
    requested_at TEXT NOT NULL,
    reason TEXT NOT NULL CHECK(length(reason) <= 300),
    identity_before TEXT CHECK(identity_before IS NULL OR length(identity_before) <= 500),
    interrupted_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(interrupted_json) AND length(CAST(interrupted_json AS BLOB)) <= 8192),
    command_id INTEGER,
    commanded_at TEXT,
    result_json TEXT CHECK(result_json IS NULL OR (json_valid(result_json) AND length(CAST(result_json AS BLOB)) <= 4096)),
    result_at TEXT,
    test_job_id TEXT REFERENCES worker_jobs(job_id),
    words TEXT CHECK(words IS NULL OR length(words) <= 600),
    finished_at TEXT,
    CHECK((state IN ('DONE','KEPT_HELD','CANCELED'))=(finished_at IS NOT NULL))
);
CREATE INDEX service_restarts_machine_idx ON service_restarts(machine_id, endpoint_name, requested_at);
CREATE TRIGGER service_restarts_immutable_delete BEFORE DELETE ON service_restarts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER service_restarts_one_way BEFORE UPDATE ON service_restarts
WHEN NEW.restart_id<>OLD.restart_id OR NEW.machine_id<>OLD.machine_id OR NEW.service_name<>OLD.service_name OR NEW.endpoint_name<>OLD.endpoint_name
  OR NEW.requested_by<>OLD.requested_by OR NEW.requested_at<>OLD.requested_at OR NEW.reason<>OLD.reason
  OR (OLD.identity_before IS NOT NULL AND NEW.identity_before IS NOT OLD.identity_before)
  OR (OLD.state IN ('DONE','KEPT_HELD','CANCELED'))
  OR (OLD.state='WAITING' AND NEW.state NOT IN ('WAITING','COMMANDED','KEPT_HELD','CANCELED'))
  OR (OLD.state='COMMANDED' AND NEW.state NOT IN ('COMMANDED','RESTARTED','KEPT_HELD','CANCELED'))
  OR (OLD.state='RESTARTED' AND NEW.state NOT IN ('RESTARTED','TESTING','KEPT_HELD'))
  OR (OLD.state='TESTING' AND NEW.state NOT IN ('TESTING','DONE','KEPT_HELD'))
  OR (OLD.now_requested=1 AND NEW.now_requested=0)
  OR (OLD.commanded_at IS NOT NULL AND NEW.commanded_at IS NOT OLD.commanded_at)
  OR (OLD.command_id IS NOT NULL AND NEW.command_id IS NOT OLD.command_id)
  OR (OLD.result_at IS NOT NULL AND NEW.result_at IS NOT OLD.result_at)
  OR (OLD.test_job_id IS NOT NULL AND NEW.test_job_id IS NOT OLD.test_job_id)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
-- (at most one restart is in progress for a machine's service at a time, and at most one for a machine's model endpoint: two declared services may serve one endpoint)
CREATE UNIQUE INDEX service_restarts_one_open_idx ON service_restarts(machine_id, service_name) WHERE state NOT IN ('DONE','KEPT_HELD','CANCELED');
CREATE UNIQUE INDEX service_restarts_one_open_endpoint_idx ON service_restarts(machine_id, endpoint_name) WHERE state NOT IN ('DONE','KEPT_HELD','CANCELED');

CREATE TABLE machine_commands (
    command_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    command TEXT NOT NULL CHECK(command IN ('restart-service')),
    service_name TEXT NOT NULL,
    restart_id TEXT NOT NULL REFERENCES service_restarts(restart_id),
    force_now INTEGER NOT NULL DEFAULT 0 CHECK(force_now IN (0,1)),
    issued_at TEXT NOT NULL,
    issued_by TEXT NOT NULL CHECK(length(issued_by) BETWEEN 1 AND 128),
    delivered_at TEXT,
    result_at TEXT,
    result_json TEXT CHECK(result_json IS NULL OR (json_valid(result_json) AND length(CAST(result_json AS BLOB)) <= 4096))
);
CREATE INDEX machine_commands_machine_idx ON machine_commands(machine_id, result_at);
CREATE TRIGGER machine_commands_immutable_delete BEFORE DELETE ON machine_commands BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_commands_progress_only BEFORE UPDATE ON machine_commands
WHEN NEW.command_id<>OLD.command_id OR NEW.machine_id<>OLD.machine_id OR NEW.command<>OLD.command OR NEW.service_name<>OLD.service_name OR NEW.restart_id<>OLD.restart_id
  OR NEW.force_now<>OLD.force_now OR NEW.issued_at<>OLD.issued_at OR NEW.issued_by<>OLD.issued_by
  OR (OLD.delivered_at IS NOT NULL AND NEW.delivered_at IS NOT OLD.delivered_at)
  OR (OLD.result_at IS NOT NULL AND (NEW.result_at IS NOT OLD.result_at OR NEW.result_json IS NOT OLD.result_json))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

PRAGMA user_version=58;
