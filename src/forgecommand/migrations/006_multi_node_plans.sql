CREATE TABLE plan_specs (
  plan_spec_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  brief_digest TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  planner_identity TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

ALTER TABLE objective_plans ADD COLUMN plan_spec_id TEXT REFERENCES plan_specs(plan_spec_id);
ALTER TABLE objective_plans ADD COLUMN plan_spec_digest TEXT;

ALTER TABLE plan_nodes ADD COLUMN task_type TEXT NOT NULL DEFAULT 'implementation';
ALTER TABLE plan_nodes ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE plan_nodes ADD COLUMN read_scope_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE plan_nodes ADD COLUMN required_inputs_json TEXT NOT NULL DEFAULT '["brief","repository_context"]';
ALTER TABLE plan_nodes ADD COLUMN outputs_json TEXT NOT NULL DEFAULT '[]';

CREATE INDEX plan_specs_repository_idx
ON plan_specs(repository_id, created_at);

PRAGMA user_version = 6;
