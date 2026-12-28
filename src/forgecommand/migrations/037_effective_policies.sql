-- Schema 37: append-only effective policies.  An effective policy is the
-- composition of a repository policy profile, an optional operating profile,
-- and the security floor.  Each row is keyed by the SHA-256 of its canonical
-- payload and records the digests of the three components it was composed
-- from, so a later configuration change can never rewrite what an earlier
-- attempt, retry decision, review decision, integration job, or publication
-- intent was judged under.  The five consequential tables gain a nullable
-- effective_policy_digest; rows written before this schema keep NULL.  The
-- column carries no foreign key (so it stays droppable); a partial index keeps
-- the open-time proof that every recorded digest resolves to a row here cheap.
CREATE TABLE effective_policies (
 digest TEXT PRIMARY KEY CHECK(digest NOT GLOB '*[^0-9a-f]*' AND length(digest)=64),
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536),
 repository_profile_id TEXT NOT NULL,
 repository_profile_digest TEXT NOT NULL CHECK(repository_profile_digest NOT GLOB '*[^0-9a-f]*' AND length(repository_profile_digest)=64),
 operating_profile_id TEXT,
 operating_profile_digest TEXT CHECK(operating_profile_digest IS NULL OR (operating_profile_digest NOT GLOB '*[^0-9a-f]*' AND length(operating_profile_digest)=64)),
 security_floor_digest TEXT NOT NULL CHECK(security_floor_digest NOT GLOB '*[^0-9a-f]*' AND length(security_floor_digest)=64),
 recorded_at TEXT NOT NULL,
 CHECK((operating_profile_id IS NULL)=(operating_profile_digest IS NULL))
);
CREATE TRIGGER effective_policies_immutable_update BEFORE UPDATE ON effective_policies BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER effective_policies_immutable_delete BEFORE DELETE ON effective_policies BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
ALTER TABLE attempts ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
ALTER TABLE retry_decisions ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
ALTER TABLE review_decisions ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
ALTER TABLE integration_jobs ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
ALTER TABLE environment_publication_intents ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
CREATE INDEX attempts_effective_policy_idx ON attempts(effective_policy_digest) WHERE effective_policy_digest IS NOT NULL;
CREATE INDEX retry_decisions_effective_policy_idx ON retry_decisions(effective_policy_digest) WHERE effective_policy_digest IS NOT NULL;
CREATE INDEX review_decisions_effective_policy_idx ON review_decisions(effective_policy_digest) WHERE effective_policy_digest IS NOT NULL;
CREATE INDEX integration_jobs_effective_policy_idx ON integration_jobs(effective_policy_digest) WHERE effective_policy_digest IS NOT NULL;
CREATE INDEX environment_publication_intents_effective_policy_idx ON environment_publication_intents(effective_policy_digest) WHERE effective_policy_digest IS NOT NULL;
PRAGMA user_version=37;
