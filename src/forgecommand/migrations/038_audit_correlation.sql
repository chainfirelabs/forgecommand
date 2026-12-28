-- Schema 38: audit correlation and an append-only audit log.  Nine nullable
-- identifier columns, an effective-policy digest, and a small outcome-class
-- enum let one task be followed across dispatch, lease, machine, runner,
-- review, integration, and publication records.  Columns hold identifiers
-- only (bounded, never free text or secrets).  No code path updates or
-- deletes audit_events, so schema 38 also makes that physical: update and
-- delete are refused by trigger.  Existing rows keep NULL in every new column.
ALTER TABLE audit_events ADD COLUMN project_id TEXT CHECK(project_id IS NULL OR length(project_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN dispatch_id TEXT CHECK(dispatch_id IS NULL OR length(dispatch_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN lease_id TEXT CHECK(lease_id IS NULL OR length(lease_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN machine_id TEXT CHECK(machine_id IS NULL OR length(machine_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN runner_id TEXT CHECK(runner_id IS NULL OR length(runner_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN capability_id TEXT CHECK(capability_id IS NULL OR length(capability_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN review_decision_id TEXT CHECK(review_decision_id IS NULL OR length(review_decision_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN integration_job_id TEXT CHECK(integration_job_id IS NULL OR length(integration_job_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN publication_intent_id TEXT CHECK(publication_intent_id IS NULL OR length(publication_intent_id) BETWEEN 1 AND 256);
ALTER TABLE audit_events ADD COLUMN effective_policy_digest TEXT CHECK(effective_policy_digest IS NULL OR (effective_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(effective_policy_digest)=64));
ALTER TABLE audit_events ADD COLUMN outcome_class TEXT CHECK(outcome_class IS NULL OR outcome_class IN ('SUCCEEDED','FAILED','DENIED','DEFERRED','ESCALATED','CANCELED','RECOVERED','PENDING'));
CREATE INDEX audit_events_machine_id_idx ON audit_events(machine_id) WHERE machine_id IS NOT NULL;
CREATE INDEX audit_events_dispatch_id_idx ON audit_events(dispatch_id) WHERE dispatch_id IS NOT NULL;
CREATE INDEX audit_events_integration_job_id_idx ON audit_events(integration_job_id) WHERE integration_job_id IS NOT NULL;
CREATE TRIGGER audit_events_immutable_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER audit_events_immutable_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=38;
