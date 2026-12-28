CREATE TABLE IF NOT EXISTS structured_invocations (
  invocation_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  invocation_kind TEXT NOT NULL CHECK(invocation_kind IN ('PLANNER','REVIEWER')),
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  base_sha TEXT NOT NULL,
  planner_identity TEXT NOT NULL,
  model_identity TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('CODEX','LOCAL_FALLBACK','LOCAL_ONLY')),
  request_digest TEXT NOT NULL,
  output_digest TEXT,
  fallback_from TEXT,
  status TEXT NOT NULL CHECK(status IN ('SUCCEEDED','CLARIFICATION','FAILED','BLOCKED')),
  failure_class TEXT,
  resulting_plan_id TEXT REFERENCES objective_plans(plan_id),
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS structured_invocations_repository_idx
ON structured_invocations(repository_id, created_at);

CREATE INDEX IF NOT EXISTS structured_invocations_request_idx
ON structured_invocations(repository_id, base_sha, request_digest, invocation_kind);

PRAGMA user_version = 15;
