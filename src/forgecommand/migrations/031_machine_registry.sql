-- Schema 31: machine registry.  Machine manifests are append-only operator
-- intent and readiness observations are append-only untrusted evidence; neither
-- grants dispatch, qualification, or acceptance authority.  Existing local
-- rows keep the deterministic machine identity 'local'.
CREATE TABLE machine_manifest_imports (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 machine_id TEXT NOT NULL CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 imported_at TEXT NOT NULL, imported_by TEXT NOT NULL, reason TEXT NOT NULL,
 UNIQUE(machine_id,payload_sha256)
);
CREATE INDEX machine_manifest_imports_machine_idx ON machine_manifest_imports(machine_id,sequence_id);
CREATE TABLE machine_readiness_observations (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, observation_id TEXT NOT NULL UNIQUE,
 machine_id TEXT NOT NULL, manifest_digest TEXT NOT NULL,
 category TEXT NOT NULL CHECK(category IN ('REACHABILITY','RUNTIME_ADAPTER','REPOSITORY_ACCESS','CREDENTIAL')),
 outcome TEXT NOT NULL CHECK(outcome IN ('READY','NOT_READY','UNKNOWN')),
 observed_at TEXT NOT NULL, stale_after TEXT NOT NULL,
 evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json) AND length(CAST(evidence_json AS BLOB))<=4096),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL,
 FOREIGN KEY(machine_id,manifest_digest) REFERENCES machine_manifest_imports(machine_id,payload_sha256)
);
CREATE INDEX machine_readiness_observations_latest_idx ON machine_readiness_observations(machine_id,category,sequence_id);
CREATE TRIGGER machine_manifest_imports_immutable_update BEFORE UPDATE ON machine_manifest_imports BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_manifest_imports_immutable_delete BEFORE DELETE ON machine_manifest_imports BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_readiness_observations_immutable_update BEFORE UPDATE ON machine_readiness_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_readiness_observations_immutable_delete BEFORE DELETE ON machine_readiness_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
ALTER TABLE worker_capabilities ADD COLUMN machine_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE capability_claims ADD COLUMN machine_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE workers ADD COLUMN machine_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE leases ADD COLUMN machine_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE runtime_runs ADD COLUMN machine_id TEXT NOT NULL DEFAULT 'local';
CREATE UNIQUE INDEX leases_one_live_per_task_idx ON leases(task_id) WHERE state IN ('ACTIVE','SUSPENDED');
CREATE UNIQUE INDEX runtime_runs_machine_session_idx ON runtime_runs(machine_id,session_id) WHERE session_id IS NOT NULL;
CREATE INDEX capability_claims_machine_idx ON capability_claims(machine_id,state);
CREATE INDEX leases_machine_state_idx ON leases(machine_id,state);
PRAGMA user_version = 31;
