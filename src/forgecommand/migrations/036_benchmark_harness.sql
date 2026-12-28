-- Schema 36: append-only benchmark harness evidence.  Subjects (a registered
-- adapter profile run on a machine), task sets (TaskBrief digests plus a
-- scorer identity), trials (one subject on one task in one run), and human
-- rework annotations appended later.  Nothing here is mutable and nothing here
-- is authority: no benchmark row can enable an adapter or change Fleet or
-- qualification state, and summaries are derived by query, never stored.
CREATE TABLE benchmark_subjects (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 subject_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536),
 profile_type TEXT NOT NULL CHECK(profile_type IN ('ASSISTANT','RUNTIME')),
 assistant_adapter_id TEXT, assistant_adapter_digest TEXT CHECK(assistant_adapter_digest IS NULL OR (assistant_adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(assistant_adapter_digest)=64)),
 runtime_adapter_id TEXT, runtime_adapter_digest TEXT CHECK(runtime_adapter_digest IS NULL OR (runtime_adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(runtime_adapter_digest)=64)),
 benchmark_target_id TEXT, benchmark_target_digest TEXT CHECK(benchmark_target_digest IS NULL OR (benchmark_target_digest NOT GLOB '*[^0-9a-f]*' AND length(benchmark_target_digest)=64)),
 machine_id TEXT NOT NULL,
 configuration_digest TEXT NOT NULL CHECK(configuration_digest NOT GLOB '*[^0-9a-f]*' AND length(configuration_digest)=64),
 version TEXT NOT NULL,
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 UNIQUE(subject_id,payload_sha256),
 CHECK((profile_type='ASSISTANT' AND assistant_adapter_id IS NOT NULL AND assistant_adapter_digest IS NOT NULL AND runtime_adapter_id IS NULL AND runtime_adapter_digest IS NULL) OR (profile_type='RUNTIME' AND runtime_adapter_id IS NOT NULL AND runtime_adapter_digest IS NOT NULL AND assistant_adapter_id IS NULL AND assistant_adapter_digest IS NULL)),
 CHECK((benchmark_target_id IS NULL)=(benchmark_target_digest IS NULL)),
 FOREIGN KEY(assistant_adapter_id,assistant_adapter_digest) REFERENCES assistant_adapter_profiles(adapter_id,payload_sha256),
 FOREIGN KEY(runtime_adapter_id,runtime_adapter_digest) REFERENCES runtime_adapter_profiles(runtime_adapter_id,payload_sha256),
 FOREIGN KEY(benchmark_target_id,benchmark_target_digest) REFERENCES benchmark_targets(target_id,payload_sha256)
);
CREATE TABLE benchmark_task_sets (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 task_set_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 task_set_digest TEXT NOT NULL CHECK(task_set_digest NOT GLOB '*[^0-9a-f]*' AND length(task_set_digest)=64),
 task_count INTEGER NOT NULL CHECK(task_count>=1),
 scorer_id TEXT NOT NULL, scorer_version TEXT NOT NULL,
 scorer_digest TEXT NOT NULL CHECK(scorer_digest NOT GLOB '*[^0-9a-f]*' AND length(scorer_digest)=64),
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 UNIQUE(task_set_id,payload_sha256)
);
CREATE TABLE benchmark_trials (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 trial_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536),
 subject_id TEXT NOT NULL, subject_digest TEXT NOT NULL CHECK(subject_digest NOT GLOB '*[^0-9a-f]*' AND length(subject_digest)=64),
 task_set_id TEXT NOT NULL, task_set_record_digest TEXT NOT NULL CHECK(task_set_record_digest NOT GLOB '*[^0-9a-f]*' AND length(task_set_record_digest)=64),
 task_digest TEXT NOT NULL CHECK(task_digest NOT GLOB '*[^0-9a-f]*' AND length(task_digest)=64),
 run_id TEXT NOT NULL,
 source TEXT NOT NULL CHECK(source IN ('ATTEMPT','FIXTURE')),
 attempt_id TEXT REFERENCES attempts(attempt_id),
 outcome TEXT NOT NULL CHECK(outcome IN ('SUCCESS','FAILURE','CANCELED','UNKNOWN')),
 accepted INTEGER CHECK(accepted IS NULL OR accepted IN (0,1)),
 wall_clock_ms INTEGER CHECK(wall_clock_ms IS NULL OR wall_clock_ms>=0),
 retries INTEGER CHECK(retries IS NULL OR retries>=0),
 failure_class TEXT,
 review_decision_id TEXT REFERENCES review_decisions(decision_id),
 review_decision TEXT CHECK(review_decision IS NULL OR review_decision IN ('PASS','REWORK','ESCALATE')),
 review_findings_count INTEGER CHECK(review_findings_count IS NULL OR review_findings_count>=0),
 usage_observation_id TEXT REFERENCES adapter_usage_observations(observation_id),
 tokens_input INTEGER CHECK(tokens_input IS NULL OR tokens_input>=0), tokens_input_source TEXT CHECK(tokens_input_source IS NULL OR tokens_input_source IN ('ADAPTER_USAGE','EXPLICIT')),
 tokens_output INTEGER CHECK(tokens_output IS NULL OR tokens_output>=0), tokens_output_source TEXT CHECK(tokens_output_source IS NULL OR tokens_output_source IN ('ADAPTER_USAGE','EXPLICIT')),
 cost_minor INTEGER CHECK(cost_minor IS NULL OR cost_minor>=0), cost_currency TEXT, cost_minor_source TEXT CHECK(cost_minor_source IS NULL OR cost_minor_source IN ('ADAPTER_USAGE','EXPLICIT')),
 memory_bytes INTEGER CHECK(memory_bytes IS NULL OR memory_bytes>=0), memory_bytes_source TEXT CHECK(memory_bytes_source IS NULL OR memory_bytes_source IN ('ADAPTER_USAGE','EXPLICIT')),
 explicit_source_note TEXT,
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 UNIQUE(subject_id,task_set_id,task_digest,run_id),
 CHECK((tokens_input IS NULL)=(tokens_input_source IS NULL) AND (tokens_output IS NULL)=(tokens_output_source IS NULL) AND (cost_minor IS NULL)=(cost_minor_source IS NULL) AND (memory_bytes IS NULL)=(memory_bytes_source IS NULL)),
 CHECK((cost_minor IS NULL)=(cost_currency IS NULL)),
 CHECK((tokens_input_source='ADAPTER_USAGE' OR tokens_output_source='ADAPTER_USAGE' OR cost_minor_source='ADAPTER_USAGE' OR memory_bytes_source='ADAPTER_USAGE') = 0 OR usage_observation_id IS NOT NULL),
 CHECK((tokens_input_source='EXPLICIT' OR tokens_output_source='EXPLICIT' OR cost_minor_source='EXPLICIT' OR memory_bytes_source='EXPLICIT') = 0 OR explicit_source_note IS NOT NULL),
 CHECK((source='ATTEMPT')=(attempt_id IS NOT NULL)),
 CHECK((review_decision_id IS NULL)=(review_decision IS NULL) AND (review_decision IS NULL)=(review_findings_count IS NULL)),
 FOREIGN KEY(subject_id,subject_digest) REFERENCES benchmark_subjects(subject_id,payload_sha256),
 FOREIGN KEY(task_set_id,task_set_record_digest) REFERENCES benchmark_task_sets(task_set_id,payload_sha256)
);
CREATE TABLE benchmark_annotations (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 annotation_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=16384),
 trial_id TEXT NOT NULL REFERENCES benchmark_trials(trial_id),
 kind TEXT NOT NULL CHECK(kind IN ('HUMAN_REWORK')),
 rework_required INTEGER NOT NULL CHECK(rework_required IN (0,1)),
 rework_minutes INTEGER CHECK(rework_minutes IS NULL OR rework_minutes>=0),
 note TEXT,
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 CHECK(rework_required=1 OR rework_minutes IS NULL OR rework_minutes=0)
);
CREATE INDEX benchmark_trials_subject_idx ON benchmark_trials(subject_id,sequence_id);
CREATE INDEX benchmark_trials_task_set_idx ON benchmark_trials(task_set_id,sequence_id);
CREATE INDEX benchmark_annotations_trial_idx ON benchmark_annotations(trial_id,sequence_id);
CREATE TRIGGER benchmark_subjects_immutable_update BEFORE UPDATE ON benchmark_subjects BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_subjects_immutable_delete BEFORE DELETE ON benchmark_subjects BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_task_sets_immutable_update BEFORE UPDATE ON benchmark_task_sets BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_task_sets_immutable_delete BEFORE DELETE ON benchmark_task_sets BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_trials_immutable_update BEFORE UPDATE ON benchmark_trials BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_trials_immutable_delete BEFORE DELETE ON benchmark_trials BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_annotations_immutable_update BEFORE UPDATE ON benchmark_annotations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER benchmark_annotations_immutable_delete BEFORE DELETE ON benchmark_annotations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=36;
