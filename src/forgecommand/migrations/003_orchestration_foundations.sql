CREATE TABLE task_briefs (
  brief_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  canonical_json TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  submitter_identity TEXT NOT NULL,
  created_at TEXT NOT NULL
);

ALTER TABLE tasks ADD COLUMN brief_id TEXT REFERENCES task_briefs(brief_id);
ALTER TABLE tasks ADD COLUMN brief_digest TEXT;
ALTER TABLE tasks ADD COLUMN preferred_capability_id TEXT;

CREATE TABLE repository_contexts (
  context_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  base_sha TEXT NOT NULL,
  digest TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  stale_after TEXT NOT NULL,
  valid INTEGER NOT NULL DEFAULT 1 CHECK(valid IN (0,1)),
  UNIQUE(repository_id, base_sha, digest)
);

CREATE TABLE worker_capabilities (
  capability_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  runtime_adapter TEXT NOT NULL,
  model_identity TEXT NOT NULL,
  model_roles_json TEXT NOT NULL,
  availability TEXT NOT NULL,
  dispatchable INTEGER NOT NULL CHECK(dispatchable IN (0,1)),
  slot_count INTEGER NOT NULL CHECK(slot_count >= 0),
  context_capacity INTEGER,
  tool_permissions_json TEXT NOT NULL,
  repository_access_json TEXT NOT NULL,
  max_risk TEXT NOT NULL,
  current_load INTEGER NOT NULL CHECK(current_load >= 0),
  cost_rank INTEGER NOT NULL CHECK(cost_rank >= 0),
  reliability_successes INTEGER NOT NULL DEFAULT 0 CHECK(reliability_successes >= 0),
  reliability_failures INTEGER NOT NULL DEFAULT 0 CHECK(reliability_failures >= 0),
  observed_at TEXT NOT NULL,
  stale_after TEXT NOT NULL,
  evidence_json TEXT NOT NULL
);

CREATE TABLE objective_plans (
  plan_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  brief_id TEXT NOT NULL REFERENCES task_briefs(brief_id),
  brief_digest TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  context_id TEXT NOT NULL REFERENCES repository_contexts(context_id),
  context_digest TEXT NOT NULL,
  planner_identity TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE plan_nodes (
  plan_id TEXT NOT NULL REFERENCES objective_plans(plan_id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
  position INTEGER NOT NULL,
  dependencies_json TEXT NOT NULL,
  capability_requirement_json TEXT NOT NULL,
  assigned_capability_id TEXT REFERENCES worker_capabilities(capability_id),
  status TEXT NOT NULL,
  PRIMARY KEY(plan_id, node_id)
);

CREATE INDEX task_briefs_repository_idx ON task_briefs(repository_id, created_at);
CREATE INDEX repository_context_current_idx ON repository_contexts(repository_id, valid, stale_after);
CREATE INDEX worker_capabilities_available_idx ON worker_capabilities(availability, dispatchable, stale_after);
CREATE INDEX objective_plans_repository_idx ON objective_plans(repository_id, created_at);

PRAGMA user_version = 3;
