-- Schema 27: deterministic adapter conformance evidence only.  It is not a
-- qualification, Fleet, dispatch, or runtime lifecycle ledger.
CREATE TABLE adapter_conformance_intents (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 conformance_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 profile_type TEXT NOT NULL CHECK(profile_type IN ('ASSISTANT','RUNTIME')),
 assistant_adapter_id TEXT, assistant_adapter_digest TEXT CHECK(assistant_adapter_digest IS NULL OR (assistant_adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(assistant_adapter_digest)=64)),
 runtime_adapter_id TEXT, runtime_adapter_digest TEXT CHECK(runtime_adapter_digest IS NULL OR (runtime_adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(runtime_adapter_digest)=64)),
 implementation_id TEXT NOT NULL, descriptor_digest TEXT NOT NULL CHECK(descriptor_digest NOT GLOB '*[^0-9a-f]*' AND length(descriptor_digest)=64),
 suite_id TEXT NOT NULL, suite_version TEXT NOT NULL, suite_digest TEXT NOT NULL CHECK(suite_digest NOT GLOB '*[^0-9a-f]*' AND length(suite_digest)=64),
 transport_id TEXT NOT NULL, transport_digest TEXT NOT NULL CHECK(transport_digest NOT GLOB '*[^0-9a-f]*' AND length(transport_digest)=64),
 limits_digest TEXT NOT NULL CHECK(limits_digest NOT GLOB '*[^0-9a-f]*' AND length(limits_digest)=64),
 idempotency_key TEXT NOT NULL UNIQUE, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 CHECK((profile_type='ASSISTANT' AND assistant_adapter_id IS NOT NULL AND assistant_adapter_digest IS NOT NULL AND runtime_adapter_id IS NULL AND runtime_adapter_digest IS NULL) OR (profile_type='RUNTIME' AND runtime_adapter_id IS NOT NULL AND runtime_adapter_digest IS NOT NULL AND assistant_adapter_id IS NULL AND assistant_adapter_digest IS NULL)),
 FOREIGN KEY(assistant_adapter_id,assistant_adapter_digest) REFERENCES assistant_adapter_profiles(adapter_id,payload_sha256),
 FOREIGN KEY(runtime_adapter_id,runtime_adapter_digest) REFERENCES runtime_adapter_profiles(runtime_adapter_id,payload_sha256)
);
CREATE INDEX adapter_conformance_assistant_profile_ref_idx ON adapter_conformance_intents(assistant_adapter_id,assistant_adapter_digest) WHERE assistant_adapter_id IS NOT NULL;
CREATE INDEX adapter_conformance_runtime_profile_ref_idx ON adapter_conformance_intents(runtime_adapter_id,runtime_adapter_digest) WHERE runtime_adapter_id IS NOT NULL;
CREATE UNIQUE INDEX adapter_conformance_intent_ref_idx ON adapter_conformance_intents(conformance_id,payload_sha256);
CREATE UNIQUE INDEX adapter_conformance_intent_plan_ref_idx ON adapter_conformance_intents(conformance_id,payload_sha256);
CREATE TABLE adapter_conformance_events (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 event_id TEXT NOT NULL UNIQUE, conformance_id TEXT NOT NULL, plan_digest TEXT NOT NULL CHECK(plan_digest NOT GLOB '*[^0-9a-f]*' AND length(plan_digest)=64),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 event_type TEXT NOT NULL CHECK(event_type IN ('STARTED','CONFORMANT','NONCONFORMANT','CANCELED','UNKNOWN')),
 predecessor_event_id TEXT, predecessor_event_digest TEXT CHECK(predecessor_event_digest IS NULL OR (predecessor_event_digest NOT GLOB '*[^0-9a-f]*' AND length(predecessor_event_digest)=64)),
 evidence_digest TEXT CHECK(evidence_digest IS NULL OR (evidence_digest NOT GLOB '*[^0-9a-f]*' AND length(evidence_digest)=64)), failure_class TEXT,
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 CHECK((predecessor_event_id IS NULL AND predecessor_event_digest IS NULL) OR (predecessor_event_id IS NOT NULL AND predecessor_event_digest IS NOT NULL)),
 CHECK((event_type='STARTED' AND predecessor_event_id IS NULL AND evidence_digest IS NULL AND failure_class IS NULL) OR (event_type='CONFORMANT' AND evidence_digest IS NOT NULL AND failure_class IS NULL) OR (event_type IN ('NONCONFORMANT','CANCELED','UNKNOWN') AND evidence_digest IS NOT NULL AND failure_class IS NOT NULL)),
 FOREIGN KEY(conformance_id,plan_digest) REFERENCES adapter_conformance_intents(conformance_id,payload_sha256),
 FOREIGN KEY(conformance_id,plan_digest,predecessor_event_id,predecessor_event_digest) REFERENCES adapter_conformance_events(conformance_id,plan_digest,event_id,payload_sha256)
);
CREATE UNIQUE INDEX adapter_conformance_event_ref_idx ON adapter_conformance_events(conformance_id,plan_digest,event_id,payload_sha256);
CREATE UNIQUE INDEX adapter_conformance_event_chain_idx ON adapter_conformance_events(conformance_id,sequence_id);
CREATE UNIQUE INDEX adapter_conformance_event_root_idx ON adapter_conformance_events(conformance_id) WHERE predecessor_event_id IS NULL;
CREATE UNIQUE INDEX adapter_conformance_event_predecessor_idx ON adapter_conformance_events(conformance_id,predecessor_event_id) WHERE predecessor_event_id IS NOT NULL;
CREATE TRIGGER adapter_conformance_events_chain_insert BEFORE INSERT ON adapter_conformance_events BEGIN SELECT RAISE(ABORT,'invalid conformance event chain') WHERE (NEW.event_type='STARTED' AND EXISTS(SELECT 1 FROM adapter_conformance_events WHERE conformance_id=NEW.conformance_id)) OR (NEW.event_type<>'STARTED' AND (NOT EXISTS(SELECT 1 FROM adapter_conformance_events WHERE conformance_id=NEW.conformance_id AND event_id=NEW.predecessor_event_id AND payload_sha256=NEW.predecessor_event_digest) OR EXISTS(SELECT 1 FROM adapter_conformance_events WHERE conformance_id=NEW.conformance_id AND event_type IN ('CONFORMANT','NONCONFORMANT','CANCELED','UNKNOWN')))); END;
CREATE TRIGGER adapter_conformance_intents_immutable_update BEFORE UPDATE ON adapter_conformance_intents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER adapter_conformance_intents_immutable_delete BEFORE DELETE ON adapter_conformance_intents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER adapter_conformance_events_immutable_update BEFORE UPDATE ON adapter_conformance_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER adapter_conformance_events_immutable_delete BEFORE DELETE ON adapter_conformance_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=27;
