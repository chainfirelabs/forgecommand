-- Schema 88 (FC-20.4b2b1) adds the record of the tool gateway: what an agent asked a tool server to do, and how each request ended.  The gateway (FC-20.4b) is the only way an agent reaches a tool server;
-- every list or call it is asked for, and every request it refuses, is one row here.
--
-- tool_gateway_calls: one row for each event.  kind is STARTED (written and committed before anything is sent), ENDED (after the call finished; code is the outcome) or REFUSED (nothing was sent; code is
-- the reason).  A call that has a STARTED row and no ENDED row has an outcome nobody knows (the controller stopped, or the row could not be written); it is shown as that and never retried.  The rows
-- are counted per attempt: the gateway admits at most 500 STARTED rows, 16 MiB of argument size and 100 REFUSED rows for one attempt.  Only the SHA-256 and the size of the arguments and of the result
-- are kept, never their values.  Evidence, appended and never edited or deleted: it is not authority, and no count or outcome here is acceptance evidence.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and rolling
-- back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE tool_gateway_calls (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('STARTED','ENDED','REFUSED')),
    call_id TEXT NOT NULL CHECK(length(call_id)=32 AND call_id NOT GLOB '*[^0-9a-f]*'),
    task_id TEXT NOT NULL CHECK(length(task_id) BETWEEN 1 AND 200),
    attempt_id TEXT NOT NULL CHECK(length(attempt_id) BETWEEN 1 AND 200),
    runner_id TEXT NOT NULL CHECK(length(runner_id) BETWEEN 1 AND 200),
    connection_id TEXT NOT NULL CHECK(length(connection_id) BETWEEN 1 AND 128),
    method TEXT NOT NULL CHECK(length(method) <= 64),
    tool TEXT CHECK(tool IS NULL OR length(tool) BETWEEN 1 AND 128),
    cloud INTEGER NOT NULL CHECK(cloud IN (0,1)),
    args_sha256 TEXT CHECK(args_sha256 IS NULL OR (length(args_sha256)=64 AND args_sha256 NOT GLOB '*[^0-9a-f]*')),
    args_size INTEGER NOT NULL CHECK(args_size >= 0),
    result_sha256 TEXT CHECK(result_sha256 IS NULL OR (length(result_sha256)=64 AND result_sha256 NOT GLOB '*[^0-9a-f]*')),
    result_size INTEGER NOT NULL CHECK(result_size >= 0),
    code TEXT CHECK(code IS NULL OR length(code) BETWEEN 1 AND 64),
    created_at TEXT NOT NULL,
    CHECK((kind='STARTED') = (code IS NULL)),
    CHECK(kind='ENDED' OR (result_sha256 IS NULL AND result_size=0)),
    CHECK(kind<>'REFUSED' OR (args_sha256 IS NULL AND args_size=0 AND cloud=0)),
    UNIQUE(call_id, kind)
);
CREATE INDEX tool_gateway_calls_attempt_idx ON tool_gateway_calls(task_id, attempt_id, kind, sequence_id);
CREATE TRIGGER tool_gateway_calls_immutable_update BEFORE UPDATE ON tool_gateway_calls BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER tool_gateway_calls_immutable_delete BEFORE DELETE ON tool_gateway_calls BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=88;
