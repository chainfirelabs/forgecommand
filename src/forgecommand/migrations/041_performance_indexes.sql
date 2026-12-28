-- Schema 41: lookup indexes for hot paths and one attempt-uniqueness guarantee.  No table is rebuilt and no
-- row is read or changed: every statement adds an index.
--
-- audit_events(event_type, task_id) serves the contract-ledger and publication audit lookups and the per-task
-- event lookups that used to scan the whole audit trail.  The partial index on details_json serves the
-- presentation-event duplicate check that runs inside the write lock for every presented state change.
-- environment_publication_intents(task_id) and result_transfers(task_id) serve the per-task trace and
-- retention lookups.  benchmark_trials(attempt_id) becomes unique for attempt-derived trials, so one attempt
-- is never counted as two trials; fixture trials (NULL attempt) are unaffected.  The migration runner refuses
-- to apply this schema, and changes nothing, if existing trials already name one attempt twice.
CREATE INDEX audit_events_event_type_task_idx ON audit_events(event_type, task_id);
CREATE INDEX audit_events_presentation_dedupe_idx ON audit_events(details_json) WHERE event_type='OPERATOR_PRESENTATION_EVENT';
CREATE INDEX environment_publication_intents_task_idx ON environment_publication_intents(task_id);
CREATE INDEX result_transfers_task_idx ON result_transfers(task_id);
CREATE UNIQUE INDEX benchmark_trials_attempt_unique_idx ON benchmark_trials(attempt_id) WHERE attempt_id IS NOT NULL;
PRAGMA user_version=41;
