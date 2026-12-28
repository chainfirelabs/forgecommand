CREATE TABLE IF NOT EXISTS automated_reviews (
  review_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  plan_id TEXT NOT NULL REFERENCES objective_plans(plan_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  base_sha TEXT NOT NULL,
  candidate_sha TEXT NOT NULL,
  executor_model_identity TEXT NOT NULL,
  reviewer_model_identity TEXT,
  mode TEXT,
  request_digest TEXT NOT NULL,
  output_digest TEXT,
  decision TEXT,
  feedback_json TEXT,
  status TEXT NOT NULL CHECK(status IN ('PENDING','PASS','REWORK','ESCALATE','BLOCKED')),
  failure_class TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT,
  UNIQUE(attempt_id)
);

CREATE INDEX IF NOT EXISTS automated_reviews_task_idx
ON automated_reviews(task_id, created_at);

PRAGMA user_version = 16;
