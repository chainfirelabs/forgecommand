CREATE TABLE runtime_questions (
  question_id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL REFERENCES runtime_runs(runner_id),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  dispatch_id TEXT NOT NULL,
  session_id TEXT NOT NULL CHECK(length(session_id) BETWEEN 1 AND 255),
  callback_id TEXT NOT NULL,
  question TEXT NOT NULL CHECK(length(CAST(question AS BLOB)) BETWEEN 1 AND 4000),
  state TEXT NOT NULL CHECK(state IN ('PENDING','ANSWERED','DELIVERED','EXPIRED','ABANDONED')),
  answer TEXT CHECK(answer IS NULL OR length(CAST(answer AS BLOB)) BETWEEN 1 AND 8000),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  replied_at TEXT,
  replied_by TEXT,
  delivered_at TEXT,
  UNIQUE(runner_id,session_id,callback_id)
);
CREATE UNIQUE INDEX runtime_questions_pending_idx ON runtime_questions(runner_id) WHERE state IN ('PENDING','ANSWERED');
CREATE INDEX runtime_questions_task_idx ON runtime_questions(task_id,created_at);
PRAGMA user_version = 68;
