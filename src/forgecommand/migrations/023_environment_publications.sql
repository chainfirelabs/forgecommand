-- Schema 23: local-only immutable manual-publication readiness bindings.
-- No statement in this migration contacts a remote or mutates a Git ref.
CREATE UNIQUE INDEX IF NOT EXISTS environment_execution_node_publication_ref_idx
  ON environment_execution_nodes(execution_id,node_id,task_id);
CREATE UNIQUE INDEX IF NOT EXISTS environment_execution_environment_publication_ref_idx
  ON environment_executions(execution_id,environment_id);
CREATE UNIQUE INDEX IF NOT EXISTS environment_attempt_binding_publication_ref_idx
  ON environment_attempt_bindings(execution_id,node_id,task_id,attempt_id,base_sha);
CREATE UNIQUE INDEX IF NOT EXISTS environment_review_publication_ref_idx
  ON environment_review_invocations(invocation_id,execution_id,node_id,task_id,attempt_id);
CREATE UNIQUE INDEX IF NOT EXISTS environment_review_publication_digest_ref_idx
  ON environment_review_invocations(invocation_id,payload_sha256,execution_id,node_id,task_id,attempt_id);
CREATE UNIQUE INDEX IF NOT EXISTS integration_job_publication_ref_idx
  ON integration_jobs(integration_job_id,task_id,attempt_id);
CREATE UNIQUE INDEX IF NOT EXISTS integration_job_publication_exact_ref_idx
  ON integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,status);
CREATE UNIQUE INDEX IF NOT EXISTS manual_publication_root_ref_idx
  ON manual_publication_records(publication_id,environment_id,repository_id,receipt_state);

CREATE TABLE IF NOT EXISTS environment_publication_intents (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, intent_id TEXT NOT NULL UNIQUE,
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 publication_id TEXT NOT NULL UNIQUE, execution_id TEXT NOT NULL, node_id TEXT NOT NULL, task_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
 environment_id TEXT NOT NULL, repository_id TEXT NOT NULL, base_sha TEXT NOT NULL, candidate_sha TEXT NOT NULL,
 integration_job_id TEXT NOT NULL, integration_sha TEXT NOT NULL, integration_status TEXT NOT NULL CHECK(integration_status='SIMULATED'), review_invocation_id TEXT NOT NULL,
 review_invocation_digest TEXT NOT NULL, integration_evidence_digest TEXT NOT NULL, plan_id TEXT NOT NULL, plan_digest TEXT NOT NULL,
 command_digest TEXT NOT NULL, checklist_digest TEXT NOT NULL, change_digest TEXT NOT NULL, evidence_digest TEXT NOT NULL,
 expected_remote TEXT NOT NULL, expected_remote_url_digest TEXT NOT NULL, expected_ref TEXT NOT NULL,
 expected_ref_sha TEXT, root_receipt_state TEXT NOT NULL CHECK(root_receipt_state='PENDING'), local_default_ref TEXT NOT NULL, local_default_sha TEXT NOT NULL, expires_at TEXT NOT NULL,
 planned_at TEXT NOT NULL, approved_at TEXT NOT NULL, approved_by TEXT NOT NULL, reason TEXT NOT NULL,
 FOREIGN KEY(execution_id,environment_id) REFERENCES environment_executions(execution_id,environment_id),
 FOREIGN KEY(execution_id,node_id,task_id) REFERENCES environment_execution_nodes(execution_id,node_id,task_id),
 FOREIGN KEY(execution_id,node_id,task_id,attempt_id,base_sha) REFERENCES environment_attempt_bindings(execution_id,node_id,task_id,attempt_id,base_sha),
 FOREIGN KEY(review_invocation_id,review_invocation_digest,execution_id,node_id,task_id,attempt_id) REFERENCES environment_review_invocations(invocation_id,payload_sha256,execution_id,node_id,task_id,attempt_id),
 FOREIGN KEY(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,integration_status) REFERENCES integration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,status),
 FOREIGN KEY(environment_id) REFERENCES environment_specs(environment_id), FOREIGN KEY(repository_id) REFERENCES repositories(repository_id),
 FOREIGN KEY(publication_id,environment_id,repository_id,root_receipt_state) REFERENCES manual_publication_records(publication_id,environment_id,repository_id,receipt_state),
 UNIQUE(execution_id,node_id), UNIQUE(plan_id), UNIQUE(intent_id,environment_id,repository_id),
 CHECK(expected_ref_sha IS NULL OR (expected_ref_sha NOT GLOB '*[^0-9A-Fa-f]*' AND length(expected_ref_sha) IN (40,64))),
 CHECK(expected_ref LIKE 'refs/heads/%'), CHECK(length(reason)>0 AND length(reason)<=1024)
);
CREATE TABLE IF NOT EXISTS environment_publication_observations (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, observation_id TEXT NOT NULL UNIQUE,
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 intent_id TEXT NOT NULL, environment_id TEXT NOT NULL, repository_id TEXT NOT NULL, request_key TEXT NOT NULL, request_digest TEXT NOT NULL, publication_id TEXT NOT NULL UNIQUE, receipt_state TEXT NOT NULL CHECK(receipt_state IN ('RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
 predecessor_publication_id TEXT NOT NULL, observation_kind TEXT NOT NULL CHECK(observation_kind IN ('ATTESTATION','REMOTE_LOOKUP')),
 expected_remote TEXT NOT NULL, expected_remote_url_digest TEXT NOT NULL, expected_ref TEXT NOT NULL,
 expected_integration_sha TEXT NOT NULL, observed_sha TEXT, outcome TEXT NOT NULL,
 attestation_digest TEXT, probe_argv_digest TEXT, evidence_digest TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL, failure_class TEXT,
 FOREIGN KEY(intent_id,environment_id,repository_id) REFERENCES environment_publication_intents(intent_id,environment_id,repository_id),
 FOREIGN KEY(publication_id,environment_id,repository_id,receipt_state) REFERENCES manual_publication_records(publication_id,environment_id,repository_id,receipt_state),
 FOREIGN KEY(predecessor_publication_id,environment_id,repository_id) REFERENCES manual_publication_records(publication_id,environment_id,repository_id),
 UNIQUE(intent_id,request_key),
 CHECK((observation_kind='ATTESTATION' AND outcome='RECORDED' AND attestation_digest IS NOT NULL AND probe_argv_digest IS NULL AND observed_sha IS NULL AND failure_class IS NULL) OR
       (observation_kind='REMOTE_LOOKUP' AND attestation_digest IS NULL)),
 CHECK((outcome='MATCH' AND observed_sha=expected_integration_sha AND failure_class IS NULL) OR
       (outcome='DIVERGED' AND observed_sha IS NOT NULL AND observed_sha<>expected_integration_sha AND failure_class IS NULL) OR
       (outcome='UNKNOWN' AND observed_sha IS NULL AND failure_class IS NOT NULL) OR outcome='RECORDED')
);
CREATE UNIQUE INDEX IF NOT EXISTS environment_publication_intent_node_idx ON environment_publication_intents(execution_id,node_id);
CREATE UNIQUE INDEX IF NOT EXISTS environment_publication_observation_edge_idx ON environment_publication_observations(intent_id,predecessor_publication_id);
CREATE TRIGGER IF NOT EXISTS environment_publication_intents_immutable_update BEFORE UPDATE ON environment_publication_intents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS environment_publication_intents_immutable_delete BEFORE DELETE ON environment_publication_intents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS environment_publication_observations_immutable_update BEFORE UPDATE ON environment_publication_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS environment_publication_observations_immutable_delete BEFORE DELETE ON environment_publication_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 23;
