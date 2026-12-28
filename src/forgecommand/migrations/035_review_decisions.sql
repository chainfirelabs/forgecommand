-- Schema 35: append-only review decisions.  One row per automated-review
-- attempt records which policy rule applied, which independence basis was
-- proven, who reviewed (or that nobody did), and what was decided.  The
-- table's CHECKs make the safety rules physical: a deterministic-only or
-- no-model decision is always human-gated and names no reviewer, a cross-model
-- approval cannot name the same model identity as the executor, and a reviewer
-- session can never equal the executor's session.  automated_reviews is kept
-- for compatibility and is still written.
CREATE TABLE review_decisions (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 decision_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536),
 plan_id TEXT NOT NULL, task_id TEXT NOT NULL,
 attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
 policy_id TEXT NOT NULL,
 policy_digest TEXT NOT NULL CHECK(policy_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_digest)=64),
 rule_id TEXT NOT NULL,
 mode TEXT NOT NULL CHECK(mode IN ('SAME_MODEL_INDEPENDENT','CROSS_MODEL','DETERMINISTIC_ONLY','NO_MODEL_REVIEW')),
 independence_basis TEXT NOT NULL CHECK(independence_basis IN ('SESSION_DISTINCT','MODEL_DISTINCT','LEGACY_IDENTITY','NOT_APPLICABLE','UNPROVEN')),
 reviewer_capability_id TEXT, reviewer_endpoint_id TEXT,
 reviewer_url_digest TEXT CHECK(reviewer_url_digest IS NULL OR (reviewer_url_digest NOT GLOB '*[^0-9a-f]*' AND length(reviewer_url_digest)=64)),
 reviewer_adapter_id TEXT,
 reviewer_adapter_digest TEXT CHECK(reviewer_adapter_digest IS NULL OR (reviewer_adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(reviewer_adapter_digest)=64)),
 reviewer_provider TEXT, reviewer_served_model_id TEXT, reviewer_machine_id TEXT, reviewer_session_id TEXT, executor_session_id TEXT,
 executor_identity_digest TEXT CHECK(executor_identity_digest IS NULL OR (executor_identity_digest NOT GLOB '*[^0-9a-f]*' AND length(executor_identity_digest)=64)),
 reviewer_identity_digest TEXT CHECK(reviewer_identity_digest IS NULL OR (reviewer_identity_digest NOT GLOB '*[^0-9a-f]*' AND length(reviewer_identity_digest)=64)),
 request_digest TEXT NOT NULL CHECK(request_digest NOT GLOB '*[^0-9a-f]*' AND length(request_digest)=64),
 output_digest TEXT CHECK(output_digest IS NULL OR (output_digest NOT GLOB '*[^0-9a-f]*' AND length(output_digest)=64)),
 evidence_digest TEXT NOT NULL CHECK(evidence_digest NOT GLOB '*[^0-9a-f]*' AND length(evidence_digest)=64),
 findings_json TEXT NOT NULL CHECK(json_valid(findings_json) AND length(CAST(findings_json AS BLOB))<=16384),
 decision TEXT NOT NULL CHECK(decision IN ('PASS','REWORK','ESCALATE')),
 failure_class TEXT,
 escalated INTEGER NOT NULL CHECK(escalated IN (0,1)),
 human_gated INTEGER NOT NULL CHECK(human_gated IN (0,1)),
 created_at TEXT NOT NULL,
 CHECK(escalated=(decision='ESCALATE')),
 CHECK(escalated=0 OR human_gated=1),
 CHECK(mode NOT IN ('DETERMINISTIC_ONLY','NO_MODEL_REVIEW') OR (human_gated=1 AND reviewer_provider IS NULL AND reviewer_identity_digest IS NULL AND reviewer_session_id IS NULL AND reviewer_adapter_id IS NULL)),
 CHECK(executor_session_id IS NULL OR reviewer_session_id IS NULL OR executor_session_id<>reviewer_session_id),
 CHECK(mode<>'CROSS_MODEL' OR decision='ESCALATE' OR independence_basis='LEGACY_IDENTITY' OR (independence_basis='MODEL_DISTINCT' AND reviewer_identity_digest IS NOT NULL AND executor_identity_digest IS NOT NULL AND reviewer_identity_digest<>executor_identity_digest)),
 CHECK(mode<>'SAME_MODEL_INDEPENDENT' OR decision='ESCALATE' OR (independence_basis='SESSION_DISTINCT' AND reviewer_session_id IS NOT NULL))
);
CREATE INDEX review_decisions_task_idx ON review_decisions(task_id,sequence_id);
CREATE TRIGGER review_decisions_immutable_update BEFORE UPDATE ON review_decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER review_decisions_immutable_delete BEFORE DELETE ON review_decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=35;
