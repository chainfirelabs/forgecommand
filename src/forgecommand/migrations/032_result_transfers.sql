-- Schema 32: remote result transfer and quarantine.  result_transfers is the
-- controller-owned state row for one remote result artifact (REQUESTED ->
-- RECEIVED -> QUARANTINED -> VERIFIED, or REJECTED); result_transfer_events is
-- the append-only history.  Remote bytes, digests and SHAs are untrusted
-- evidence: nothing here accepts work, and a transferred result still passes
-- through the normal verify, review and integration gates.
CREATE TABLE result_transfers (
 transfer_id TEXT PRIMARY KEY CHECK(length(transfer_id) BETWEEN 1 AND 128),
 attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
 task_id TEXT NOT NULL REFERENCES tasks(task_id),
 machine_id TEXT NOT NULL CHECK(length(machine_id) BETWEEN 1 AND 63 AND machine_id<>'local'),
 source_runner_id TEXT NOT NULL CHECK(length(source_runner_id) BETWEEN 1 AND 128),
 source_worktree_id TEXT NOT NULL CHECK(length(source_worktree_id) BETWEEN 1 AND 128),
 manifest_digest TEXT NOT NULL CHECK(manifest_digest NOT GLOB '*[^0-9a-f]*' AND length(manifest_digest)=64),
 base_sha TEXT NOT NULL CHECK(base_sha NOT GLOB '*[^0-9a-f]*' AND length(base_sha) IN (40,64)),
 remote_candidate_sha TEXT CHECK(remote_candidate_sha IS NULL OR (remote_candidate_sha NOT GLOB '*[^0-9a-f]*' AND length(remote_candidate_sha) IN (40,64))),
 remote_tree_sha TEXT CHECK(remote_tree_sha IS NULL OR (remote_tree_sha NOT GLOB '*[^0-9a-f]*' AND length(remote_tree_sha) IN (40,64))),
 artifact_sha256 TEXT NOT NULL CHECK(artifact_sha256 NOT GLOB '*[^0-9a-f]*' AND length(artifact_sha256)=64),
 artifact_bytes INTEGER NOT NULL CHECK(artifact_bytes>=0),
 packet_sha256 TEXT NOT NULL CHECK(packet_sha256 NOT GLOB '*[^0-9a-f]*' AND length(packet_sha256)=64),
 state TEXT NOT NULL CHECK(state IN ('REQUESTED','RECEIVED','VERIFIED','QUARANTINED','REJECTED')),
 quarantine_ref TEXT CHECK(quarantine_ref IS NULL OR quarantine_ref LIKE 'refs/forgecommand/quarantine/%'),
 local_candidate_sha TEXT CHECK(local_candidate_sha IS NULL OR (local_candidate_sha NOT GLOB '*[^0-9a-f]*' AND length(local_candidate_sha) IN (40,64))),
 rejection_code TEXT, rejection_reason TEXT,
 requested_at TEXT NOT NULL, requested_by TEXT NOT NULL, request_reason TEXT NOT NULL,
 received_at TEXT, quarantined_at TEXT, verified_at TEXT, rejected_at TEXT,
 updated_at TEXT NOT NULL,
 attempt_count INTEGER NOT NULL DEFAULT 1 CHECK(attempt_count>=1),
 UNIQUE(attempt_id, artifact_sha256),
 CHECK((state='REJECTED')=(rejection_code IS NOT NULL))
);
CREATE INDEX result_transfers_state_idx ON result_transfers(state,attempt_id);
CREATE TABLE result_transfer_events (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 transfer_id TEXT NOT NULL REFERENCES result_transfers(transfer_id),
 event_type TEXT NOT NULL CHECK(event_type IN ('REQUESTED','RETRY_REQUESTED','RESUMED','PARTIAL_DISCARDED','RECEIVED','QUARANTINED','VERIFIED','REJECTED','CONFLICT')),
 state TEXT NOT NULL CHECK(state IN ('REQUESTED','RECEIVED','VERIFIED','QUARANTINED','REJECTED')),
 detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND length(CAST(detail_json AS BLOB))<=4096),
 actor TEXT NOT NULL, recorded_at TEXT NOT NULL
);
CREATE INDEX result_transfer_events_transfer_idx ON result_transfer_events(transfer_id,sequence_id);
CREATE TRIGGER result_transfers_no_delete BEFORE DELETE ON result_transfers BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER result_transfers_identity_immutable BEFORE UPDATE OF transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,manifest_digest,base_sha,remote_candidate_sha,remote_tree_sha,artifact_sha256,artifact_bytes,packet_sha256,requested_at,requested_by,request_reason ON result_transfers BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER result_transfers_verified_terminal BEFORE UPDATE ON result_transfers WHEN OLD.state='VERIFIED' BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER result_transfer_events_immutable_update BEFORE UPDATE ON result_transfer_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER result_transfer_events_immutable_delete BEFORE DELETE ON result_transfer_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 32;
