"""The worker's own small ledger (Stage 18a, D-037).

A worker keeps the same evidence about a run that the controller keeps - the run itself, its terminal operations and the approvals behind them, the audit trail, and the activity of
the agent - but in a database of its own, without the controller's foreign keys to tasks and attempts, which a worker does not have.  The supervisor, the sandbox, the approval gate
and the activity sink are the controller's own code pointed at this database, so a worker enforces exactly the rules a local run does.

The ledger is the worker's record, not the controller's: the controller never reads this file; it learns what the worker chooses to report over the protocol, as untrusted evidence.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ..database import Database
from ..errors import ConfigurationError
from ..runtime.acp import AGENT_VERSION_KEY, RUNTIME_ADAPTER_ID

LEDGER_VERSION = 3
OPTIN_COLUMN = "ALTER TABLE jobs ADD COLUMN process_group_optin_revision INTEGER"      # (version 3, PX-R9 S1.2: the opt-in revision a job ran under, decided once before its agent started)

_SCHEMA = """
CREATE TABLE runtime_runs (
  runner_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  dispatch_id TEXT NOT NULL,
  runtime_kind TEXT NOT NULL CHECK(runtime_kind IN ('{runtime}')),
  protocol_version INTEGER NOT NULL,
  {version_column} TEXT,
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
  cancellation_evidence_json TEXT,
  machine_id TEXT NOT NULL DEFAULT 'local',
  UNIQUE(attempt_id),
  UNIQUE(control_socket_path)
);
CREATE INDEX runtime_runs_active_idx ON runtime_runs(state,attempt_id);
CREATE UNIQUE INDEX runtime_runs_runner_attempt_ref_idx ON runtime_runs(runner_id,attempt_id);

CREATE TABLE operation_approvals (
  approval_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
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
  runner_id TEXT, acp_session_id TEXT, tool_call_id TEXT, request_digest TEXT, operation_class TEXT, consumed_at TEXT, terminal_operation_id TEXT,
  UNIQUE(attempt_id, operation_digest)
);
CREATE INDEX operation_approvals_attempt_idx ON operation_approvals(attempt_id, requested_at);
CREATE INDEX operation_approvals_runner_idx ON operation_approvals(runner_id,acp_session_id,consumed_at);

CREATE TABLE terminal_operations (
  terminal_operation_id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  dispatch_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  approval_id TEXT,
  tool_call_id TEXT,
  request_digest TEXT,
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
  UNIQUE(runner_id, tool_call_id)
);
CREATE INDEX terminal_operations_runner_idx ON terminal_operations(runner_id,state);

CREATE TABLE audit_events (
  audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at TEXT NOT NULL,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  repository_id TEXT,
  task_id TEXT,
  attempt_id TEXT,
  commit_sha TEXT,
  reason TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  controller_version TEXT NOT NULL,
  details_json TEXT NOT NULL,
  project_id TEXT, dispatch_id TEXT, lease_id TEXT, machine_id TEXT, runner_id TEXT, capability_id TEXT, review_decision_id TEXT, integration_job_id TEXT,
  publication_intent_id TEXT, effective_policy_digest TEXT, outcome_class TEXT, intent_id TEXT
);
CREATE TRIGGER audit_events_immutable_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER audit_events_immutable_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE activity_streams (
  attempt_id TEXT PRIMARY KEY,
  event_count INTEGER NOT NULL DEFAULT 0 CHECK(event_count >= 0),
  byte_count INTEGER NOT NULL DEFAULT 0 CHECK(byte_count >= 0),
  last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq >= 0),
  truncated INTEGER NOT NULL DEFAULT 0 CHECK(truncated IN (0,1)),
  source TEXT NOT NULL CHECK(source IN ('local','remote')),
  started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE activity_events (
  attempt_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK(seq >= 1),
  event_type TEXT NOT NULL CHECK(event_type IN ('message','command_started','command_finished','file_changed','check_result','truncated')),
  recorded_at TEXT NOT NULL,
  body_json TEXT NOT NULL CHECK(json_valid(body_json) AND length(CAST(body_json AS BLOB)) <= 2048),
  PRIMARY KEY(attempt_id, seq)
);
CREATE TRIGGER activity_events_immutable_update BEFORE UPDATE ON activity_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE jobs (
  job_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('STEP','MACHINE_TEST')),
  state TEXT NOT NULL CHECK(state IN ('FETCHING','STARTING','RUNNING','DELIVERING','DONE','STOPPING','STOPPED','STOPPED_UNDELIVERED','FENCED','RECOVERABLE','RELEASED','FAILED')),
  grant_json TEXT NOT NULL,
  attempt_id TEXT,
  runner_id TEXT NOT NULL,
  base_sha TEXT NOT NULL,
  started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  activity_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(activity_uploaded >= 0),
  partial_sha256 TEXT,
  note TEXT NOT NULL DEFAULT '',
  process_group_optin_revision INTEGER
);
"""


QUESTION_SCHEMA = """
CREATE TABLE runtime_questions (
  question_id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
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
"""

SCHEMA = (_SCHEMA + QUESTION_SCHEMA).replace("{runtime}", RUNTIME_ADAPTER_ID).replace("{version_column}", AGENT_VERSION_KEY)


class WorkerLedger(Database):
    """A ``Database`` whose file is the worker's own ledger.  Everything the supervisor, the sandbox and the approval gate need from a database works against it."""

    def connect(self, *, verify: bool = True) -> sqlite3.Connection:  # noqa: ARG002 - the ledger's own shape is all there is to check
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            self._apply_durability(connection)
            connection.execute("PRAGMA foreign_keys = OFF")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                self._create(connection)
            elif version < LEDGER_VERSION:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    found = int(connection.execute("PRAGMA user_version").fetchone()[0])
                    if found == 1:
                        for statement in _statements(QUESTION_SCHEMA):
                            connection.execute(statement)
                    if found in (1, 2):
                        connection.execute(OPTIN_COLUMN)
                        connection.execute(f"PRAGMA user_version={LEDGER_VERSION}")
                    connection.execute("COMMIT")
                except BaseException:
                    connection.execute("ROLLBACK")
                    raise
            elif version > LEDGER_VERSION:
                raise ConfigurationError("this worker's ledger was made by a newer release; use that release, or move the ledger away (running work must be finished first)")
            return connection
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _create(connection: sqlite3.Connection) -> None:
        connection.execute("BEGIN IMMEDIATE")
        try:
            if int(connection.execute("PRAGMA user_version").fetchone()[0]) == 0:
                for statement in _statements(SCHEMA):
                    connection.execute(statement)
                connection.execute(f"PRAGMA user_version={LEDGER_VERSION}")
            connection.execute("COMMIT")
        except BaseException:
            connection.execute("ROLLBACK")
            raise

    def migrate(self, *, explicit_upgrade: bool = False) -> None:  # noqa: ARG002
        self.connect().close()

    def verify_full(self, *, integrity: bool = False) -> None:  # noqa: ARG002
        with self.transaction(immediate=False) as connection:
            if integrity and connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ConfigurationError("this worker's ledger is damaged")


def _statements(script: str) -> list[str]:
    """Split the schema into statements (triggers hold semicolons inside BEGIN ... END)."""
    statements: list[str] = []
    buffer = ""
    for line in script.splitlines():
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            if buffer.strip():
                statements.append(buffer.strip())
            buffer = ""
    return statements
