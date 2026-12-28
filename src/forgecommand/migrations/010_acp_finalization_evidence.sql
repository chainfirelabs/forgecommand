-- Durable controller-owned evidence for post-result candidate finalization.
-- The worker ResultPacket stays immutable; the controller-created candidate
-- identity and cancellation proof have their own append-only locations.

ALTER TABLE runtime_runs ADD COLUMN cancellation_evidence_json TEXT;

CREATE TABLE candidate_finalizations (
  attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  base_sha TEXT NOT NULL,
  expected_paths_json TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PREPARED','COMMITTED')),
  candidate_sha TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX candidate_finalizations_state_idx
  ON candidate_finalizations(state, attempt_id);

PRAGMA user_version = 10;
