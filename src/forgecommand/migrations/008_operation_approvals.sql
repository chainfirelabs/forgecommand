CREATE TABLE operation_approvals (
  approval_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  dispatch_id TEXT NOT NULL,
  worktree_path TEXT NOT NULL,
  policy_digest TEXT NOT NULL,
  operation_digest TEXT NOT NULL,
  operation_json TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('ALLOW_ONCE','DENY')),
  reason TEXT NOT NULL,
  selected_option_id TEXT,
  requested_at TEXT NOT NULL,
  decided_at TEXT NOT NULL,
  UNIQUE(attempt_id, operation_digest)
);

CREATE INDEX operation_approvals_attempt_idx
ON operation_approvals(attempt_id, requested_at);

PRAGMA user_version = 8;
