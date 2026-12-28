-- Schema 39: authenticated controller intents.  Operator principals, hashed
-- bearer tokens (SHA-256 only; the secret is never stored), an append-only
-- token event log (ISSUED/REVOKED), and one row per attempted intent that
-- carries the canonical request digest and the bounded stored result.  The
-- (principal, idempotency key) pair is unique, so a retry replays the stored
-- outcome instead of acting twice.  Principals, tokens, and token events are
-- immutable.  An intent row can move exactly once, from PENDING to a final
-- outcome; no other column can change and no row can be deleted.
-- audit_events gains one nullable intent_id correlation column; the schema-38
-- immutability triggers are untouched.
CREATE TABLE operator_principals (
    principal_id TEXT PRIMARY KEY CHECK(length(principal_id) BETWEEN 1 AND 128 AND principal_id NOT GLOB '*[^A-Za-z0-9._:@-]*'),
    principal_kind TEXT NOT NULL CHECK(principal_kind IN ('human','automation')),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128)
);
CREATE TABLE operator_tokens (
    token_id TEXT PRIMARY KEY CHECK(length(token_id)=16 AND token_id NOT GLOB '*[^0-9a-f]*'),
    principal_id TEXT NOT NULL REFERENCES operator_principals(principal_id),
    token_sha256 TEXT NOT NULL UNIQUE CHECK(length(token_sha256)=64 AND token_sha256 NOT GLOB '*[^0-9a-f]*'),
    scopes_json TEXT NOT NULL CHECK(json_valid(scopes_json) AND json_type(scopes_json)='array' AND length(scopes_json) BETWEEN 3 AND 1024),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    issued_by TEXT NOT NULL CHECK(length(issued_by) BETWEEN 1 AND 128),
    CHECK(expires_at > issued_at)
);
CREATE TABLE operator_token_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id TEXT NOT NULL REFERENCES operator_tokens(token_id),
    event_type TEXT NOT NULL CHECK(event_type IN ('ISSUED','REVOKED')),
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
    UNIQUE(token_id, event_type)
);
CREATE TABLE controller_intents (
    intent_id TEXT PRIMARY KEY CHECK(length(intent_id) BETWEEN 8 AND 128),
    principal_id TEXT NOT NULL CHECK(length(principal_id) BETWEEN 1 AND 128),
    principal_kind TEXT NOT NULL CHECK(principal_kind IN ('human','automation')),
    auth_method TEXT NOT NULL CHECK(auth_method IN ('local','socket','token')),
    intent_type TEXT NOT NULL CHECK(length(intent_type) BETWEEN 1 AND 64),
    target TEXT NOT NULL CHECK(length(target) BETWEEN 1 AND 256),
    request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
    idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 128),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    precondition_digest TEXT CHECK(precondition_digest IS NULL OR (length(precondition_digest)=64 AND precondition_digest NOT GLOB '*[^0-9a-f]*')),
    created_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('PENDING','SUCCEEDED','FAILED')),
    result_json TEXT CHECK(result_json IS NULL OR (json_valid(result_json) AND length(CAST(result_json AS BLOB))<=65536)),
    completed_at TEXT,
    CHECK((outcome='PENDING')=(result_json IS NULL AND completed_at IS NULL)),
    UNIQUE(principal_id, idempotency_key)
);
CREATE INDEX controller_intents_created_idx ON controller_intents(created_at);
CREATE INDEX operator_tokens_principal_idx ON operator_tokens(principal_id);
CREATE TRIGGER operator_principals_immutable_update BEFORE UPDATE ON operator_principals BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_principals_immutable_delete BEFORE DELETE ON operator_principals BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_tokens_immutable_update BEFORE UPDATE ON operator_tokens BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_tokens_immutable_delete BEFORE DELETE ON operator_tokens BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_token_events_immutable_update BEFORE UPDATE ON operator_token_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER operator_token_events_immutable_delete BEFORE DELETE ON operator_token_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER controller_intents_immutable_delete BEFORE DELETE ON controller_intents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER controller_intents_finalize_once BEFORE UPDATE ON controller_intents
WHEN OLD.outcome<>'PENDING' OR NEW.outcome='PENDING' OR NEW.intent_id IS NOT OLD.intent_id OR NEW.principal_id IS NOT OLD.principal_id
  OR NEW.principal_kind IS NOT OLD.principal_kind OR NEW.auth_method IS NOT OLD.auth_method OR NEW.intent_type IS NOT OLD.intent_type
  OR NEW.target IS NOT OLD.target OR NEW.request_digest IS NOT OLD.request_digest OR NEW.idempotency_key IS NOT OLD.idempotency_key
  OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at OR NEW.precondition_digest IS NOT OLD.precondition_digest
  OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
ALTER TABLE audit_events ADD COLUMN intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 256);
CREATE INDEX audit_events_intent_id_idx ON audit_events(intent_id) WHERE intent_id IS NOT NULL;
PRAGMA user_version=39;
