-- Schema 33: hierarchical capacity.  Every claim stores the dimension vector
-- computed from controller rows inside its claim transaction plus the digest of
-- the policy that admitted it, so pool usage is derived from ACTIVE claims and a
-- policy change never rewrites or revokes an existing claim.  Policy
-- activations are append-only; an INVALID activation makes the controller
-- refuse new claims (never unlimited).  Existing claims keep NULL (unknown).
ALTER TABLE capability_claims ADD COLUMN dimension_vector_json TEXT CHECK(dimension_vector_json IS NULL OR (json_valid(dimension_vector_json) AND length(CAST(dimension_vector_json AS BLOB))<=4096));
ALTER TABLE capability_claims ADD COLUMN capacity_policy_digest TEXT CHECK(capacity_policy_digest IS NULL OR (capacity_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(capacity_policy_digest)=64));
CREATE TABLE capacity_policy_activations (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 policy_digest TEXT NOT NULL CHECK(policy_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_digest)=64),
 state TEXT NOT NULL CHECK(state IN ('VALID','INVALID')),
 payload_json TEXT CHECK(payload_json IS NULL OR (json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536)),
 source TEXT NOT NULL CHECK(source IN ('file','builtin-default')),
 reason TEXT NOT NULL,
 activated_at TEXT NOT NULL,
 activated_by TEXT NOT NULL,
 CHECK((state='VALID')=(payload_json IS NOT NULL))
);
CREATE INDEX capacity_policy_activations_latest_idx ON capacity_policy_activations(sequence_id);
CREATE TRIGGER capacity_policy_activations_immutable_update BEFORE UPDATE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER capacity_policy_activations_immutable_delete BEFORE DELETE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 33;
