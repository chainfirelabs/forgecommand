CREATE TABLE capability_claims (
  claim_id TEXT PRIMARY KEY,
  capability_id TEXT NOT NULL REFERENCES worker_capabilities(capability_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
  slots INTEGER NOT NULL CHECK(slots > 0),
  state TEXT NOT NULL CHECK(state IN ('ACTIVE','RELEASED')),
  acquired_at TEXT NOT NULL,
  released_at TEXT
);

CREATE INDEX capability_claims_active_idx
ON capability_claims(capability_id, state);

PRAGMA user_version = 4;
