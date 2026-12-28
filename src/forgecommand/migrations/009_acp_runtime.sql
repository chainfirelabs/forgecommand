CREATE TABLE runtime_runs (
  runner_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  dispatch_id TEXT NOT NULL,
  runtime_kind TEXT NOT NULL CHECK(runtime_kind IN ('omp-acp')),
  protocol_version INTEGER NOT NULL,
  omp_version TEXT,
  configuration_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PREPARED','STARTING','READY','RUNNING','CANCEL_REQUESTED','EXITED','FAILED','LOST')),
  pid INTEGER,
  boot_id TEXT,
  process_start_ticks TEXT,
  control_socket_path TEXT,
  session_id TEXT,
  token_digest TEXT NOT NULL,
  started_at TEXT NOT NULL,
  last_heartbeat TEXT,
  completed_at TEXT,
  exit_code INTEGER,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  UNIQUE(attempt_id),
  UNIQUE(control_socket_path)
);

CREATE TABLE terminal_operations (
  terminal_operation_id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL REFERENCES runtime_runs(runner_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  dispatch_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  approval_id TEXT REFERENCES operation_approvals(approval_id),
  tool_call_id TEXT,
  request_digest TEXT NOT NULL,
  command_policy_version TEXT NOT NULL,
  executable TEXT,
  arguments_digest TEXT NOT NULL,
  working_directory_digest TEXT NOT NULL,
  environment_names_json TEXT NOT NULL,
  operation_digest TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('POLICY_VALIDATED','ALLOW_ONCE','DENY')),
  reason TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PREPARED','RUNNING','EXITED','KILLED','RELEASED','DENIED')),
  started_at TEXT NOT NULL,
  completed_at TEXT,
  exit_code INTEGER,
  termination_reason TEXT,
  output_digest TEXT,
  output_artifact_path TEXT,
  output_truncated INTEGER NOT NULL DEFAULT 0 CHECK(output_truncated IN (0,1)),
  UNIQUE(runner_id, operation_digest)
);

ALTER TABLE operation_approvals ADD COLUMN runner_id TEXT REFERENCES runtime_runs(runner_id);
ALTER TABLE operation_approvals ADD COLUMN acp_session_id TEXT;
ALTER TABLE operation_approvals ADD COLUMN tool_call_id TEXT;
ALTER TABLE operation_approvals ADD COLUMN request_digest TEXT;
ALTER TABLE operation_approvals ADD COLUMN operation_class TEXT;
ALTER TABLE operation_approvals ADD COLUMN consumed_at TEXT;
ALTER TABLE operation_approvals ADD COLUMN terminal_operation_id TEXT REFERENCES terminal_operations(terminal_operation_id);

CREATE INDEX runtime_runs_active_idx ON runtime_runs(state,attempt_id);
CREATE INDEX terminal_operations_runner_idx ON terminal_operations(runner_id,state);
CREATE INDEX operation_approvals_runner_idx ON operation_approvals(runner_id,acp_session_id,consumed_at);

PRAGMA user_version = 9;
