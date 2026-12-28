CREATE TABLE retry_decisions (
  decision_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  failure_class TEXT NOT NULL,
  action TEXT NOT NULL,
  reason TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  retry_count INTEGER NOT NULL CHECK(retry_count >= 0),
  deferred_until TEXT,
  approval_required INTEGER NOT NULL CHECK(approval_required IN (0,1)),
  status TEXT NOT NULL CHECK(status IN ('PENDING','WAITING_APPROVAL','FINAL','APPLIED','SUPERSEDED')),
  created_at TEXT NOT NULL,
  applied_at TEXT,
  UNIQUE(attempt_id, failure_class)
);

CREATE INDEX retry_decisions_due_idx
ON retry_decisions(status, deferred_until);

PRAGMA user_version = 5;
