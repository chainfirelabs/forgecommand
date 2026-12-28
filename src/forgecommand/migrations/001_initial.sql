PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS controller_metadata (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_profiles (
  policy_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  version TEXT NOT NULL,
  body_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repositories (
  repository_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  provider TEXT NOT NULL CHECK(provider IN ('github','gitlab')),
  owner_or_namespace TEXT NOT NULL,
  remote_url TEXT NOT NULL,
  authoritative_remote TEXT NOT NULL,
  local_checkout TEXT NOT NULL,
  default_branch TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK(visibility IN ('public','private','internal')),
  network_requirement TEXT NOT NULL DEFAULT 'none',
  credential_profile TEXT NOT NULL,
  policy_profile TEXT NOT NULL REFERENCES policy_profiles(policy_id),
  integration_strategy TEXT NOT NULL DEFAULT 'change_request',
  publication_targets_json TEXT NOT NULL DEFAULT '[]',
  paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  state TEXT NOT NULL,
  objective TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  risk_class TEXT NOT NULL CHECK(risk_class IN ('LOW','MEDIUM','HIGH','CRITICAL')),
  documentation_policy TEXT NOT NULL CHECK(documentation_policy IN ('none','optional','required','auto')),
  allowed_write_scope_json TEXT NOT NULL,
  required_checks_json TEXT NOT NULL,
  attempt_limit INTEGER NOT NULL DEFAULT 3,
  current_attempt INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dependencies (
  task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
  depends_on_task_id TEXT NOT NULL REFERENCES tasks(task_id),
  accepted_sha TEXT,
  PRIMARY KEY(task_id, depends_on_task_id),
  CHECK(task_id <> depends_on_task_id)
);

CREATE TABLE IF NOT EXISTS attempts (
  attempt_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_number INTEGER NOT NULL,
  dispatch_id TEXT NOT NULL UNIQUE,
  base_sha TEXT NOT NULL,
  result_path TEXT NOT NULL,
  task_packet_json TEXT NOT NULL,
  result_packet_json TEXT,
  result_commit_sha TEXT,
  controller_version TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  task_template_version TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT,
  completed_at TEXT,
  UNIQUE(task_id, attempt_number)
);

CREATE TABLE IF NOT EXISTS workers (
  worker_id TEXT PRIMARY KEY,
  runtime_kind TEXT NOT NULL,
  model_identity TEXT NOT NULL,
  configuration_json TEXT NOT NULL,
  state TEXT NOT NULL,
  herdr_workspace_id TEXT,
  herdr_pane_id TEXT,
  last_seen TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS worktrees (
  worktree_id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
  branch_name TEXT NOT NULL,
  base_sha TEXT NOT NULL,
  worktree_path TEXT NOT NULL UNIQUE,
  worker_id TEXT REFERENCES workers(worker_id),
  herdr_workspace_id TEXT,
  herdr_pane_id TEXT,
  state TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(repository_id, branch_name)
);

CREATE TABLE IF NOT EXISTS branches (
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  branch_name TEXT NOT NULL,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  base_sha TEXT NOT NULL,
  head_sha TEXT,
  state TEXT NOT NULL,
  PRIMARY KEY(repository_id, branch_name)
);

CREATE TABLE IF NOT EXISTS leases (
  lease_id TEXT PRIMARY KEY,
  worker_id TEXT NOT NULL REFERENCES workers(worker_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
  worktree_id TEXT NOT NULL UNIQUE REFERENCES worktrees(worktree_id),
  lease_started TEXT NOT NULL,
  lease_expires TEXT NOT NULL,
  last_heartbeat TEXT NOT NULL,
  state TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heartbeats (
  heartbeat_id INTEGER PRIMARY KEY AUTOINCREMENT,
  lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  observed_at TEXT NOT NULL,
  activity TEXT NOT NULL,
  source TEXT NOT NULL,
  details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_jobs (
  integration_job_id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  candidate_sha TEXT NOT NULL,
  expected_head_sha TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS one_active_integration_per_repository
ON integration_jobs(repository_id)
WHERE status IN ('QUEUED','RUNNING','RECONCILING');

CREATE TABLE IF NOT EXISTS remote_operations (
  operation_id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
  provider TEXT NOT NULL,
  operation_type TEXT NOT NULL,
  branch TEXT NOT NULL,
  expected_old_sha TEXT,
  intended_new_sha TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  provider_reference TEXT,
  reconciliation_json TEXT
);

CREATE TABLE IF NOT EXISTS documentation_jobs (
  documentation_job_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  impact TEXT NOT NULL,
  targets_json TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at TEXT NOT NULL,
  source TEXT NOT NULL,
  event_type TEXT NOT NULL,
  body_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at TEXT NOT NULL,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  repository_id TEXT REFERENCES repositories(repository_id),
  task_id TEXT REFERENCES tasks(task_id),
  attempt_id TEXT REFERENCES attempts(attempt_id),
  commit_sha TEXT,
  reason TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  controller_version TEXT NOT NULL,
  details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
  metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
  observed_at TEXT NOT NULL,
  name TEXT NOT NULL,
  value REAL NOT NULL,
  labels_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tasks_state_priority_idx ON tasks(state, priority, created_at);
CREATE INDEX IF NOT EXISTS dependencies_predecessor_idx ON dependencies(depends_on_task_id);
CREATE INDEX IF NOT EXISTS leases_expiry_idx ON leases(state, lease_expires);
CREATE INDEX IF NOT EXISTS audit_task_idx ON audit_events(task_id, occurred_at);
CREATE INDEX IF NOT EXISTS events_type_idx ON events(event_type, occurred_at);
CREATE INDEX IF NOT EXISTS metrics_name_idx ON metrics(name, observed_at);

PRAGMA user_version = 1;

