-- Stable, digest-only replay keys for successful `run` front-door intents.
-- The original prompt remains only in the immutable TaskBrief contract.
CREATE TABLE IF NOT EXISTS run_intents (
  intent_digest TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  base_sha TEXT NOT NULL,
  context_digest TEXT NOT NULL,
  risk_class TEXT NOT NULL CHECK(risk_class IN ('LOW','MEDIUM','HIGH','CRITICAL')),
  local_only INTEGER NOT NULL CHECK(local_only IN (0,1)),
  plan_id TEXT NOT NULL REFERENCES objective_plans(plan_id),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS run_intents_plan_idx ON run_intents(plan_id);

PRAGMA user_version = 17;
