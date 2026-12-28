-- Schema 34: adapter lifecycle.  (1) Rebuild runtime_adapter_profiles without
-- the hard-coded adapter_kind/adapter_protocol CHECK values so the adapter
-- registry, not the database schema, decides which implementations exist.
-- The rebuild copies every row byte-for-byte; Database._verify_adapter_lifecycle_shape
-- compares the copy against a pre-migration snapshot before this transaction
-- commits.  (2) Add the append-only adapter_enablement_events ledger.
-- The migration runner disables foreign-key enforcement before this
-- transaction (the pragma cannot change inside one), the verifier runs
-- PRAGMA foreign_key_check before commit, and the runner re-enables it.
CREATE TABLE runtime_adapter_profiles_v34 (sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, runtime_adapter_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64), payload_json TEXT NOT NULL CHECK(json_valid(payload_json)), schema_version TEXT NOT NULL CHECK(schema_version='1.0'), adapter_kind TEXT NOT NULL CHECK(length(adapter_kind) BETWEEN 1 AND 128), adapter_protocol TEXT NOT NULL CHECK(length(adapter_protocol) BETWEEN 1 AND 128), recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL, UNIQUE(runtime_adapter_id,payload_sha256));
INSERT INTO runtime_adapter_profiles_v34(sequence_id,runtime_adapter_id,payload_sha256,payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason) SELECT sequence_id,runtime_adapter_id,payload_sha256,payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason FROM runtime_adapter_profiles ORDER BY sequence_id;
DROP TABLE runtime_adapter_profiles;
ALTER TABLE runtime_adapter_profiles_v34 RENAME TO runtime_adapter_profiles;
CREATE UNIQUE INDEX runtime_adapter_profile_ref_idx ON runtime_adapter_profiles(runtime_adapter_id,payload_sha256);
CREATE TRIGGER runtime_adapter_profiles_immutable_update BEFORE UPDATE ON runtime_adapter_profiles BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER runtime_adapter_profiles_immutable_delete BEFORE DELETE ON runtime_adapter_profiles BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE adapter_enablement_events (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 event_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536),
 event_type TEXT NOT NULL CHECK(event_type IN ('ENABLED','DISABLED','REMOVED')),
 adapter_id TEXT NOT NULL,
 adapter_digest TEXT NOT NULL CHECK(adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(adapter_digest)=64),
 implementation_id TEXT NOT NULL,
 module_sha256 TEXT CHECK(module_sha256 IS NULL OR (module_sha256 NOT GLOB '*[^0-9a-f]*' AND length(module_sha256)=64)),
 conformance_event_id TEXT REFERENCES adapter_conformance_events(event_id),
 conformance_evidence_digest TEXT CHECK(conformance_evidence_digest IS NULL OR (conformance_evidence_digest NOT GLOB '*[^0-9a-f]*' AND length(conformance_evidence_digest)=64)),
 fleet_id TEXT, manifest_digest TEXT CHECK(manifest_digest IS NULL OR (manifest_digest NOT GLOB '*[^0-9a-f]*' AND length(manifest_digest)=64)),
 activation_event_id TEXT, activation_event_digest TEXT CHECK(activation_event_digest IS NULL OR (activation_event_digest NOT GLOB '*[^0-9a-f]*' AND length(activation_event_digest)=64)),
 qualification_id TEXT, qualification_digest TEXT CHECK(qualification_digest IS NULL OR (qualification_digest NOT GLOB '*[^0-9a-f]*' AND length(qualification_digest)=64)),
 benchmark_run_id TEXT,
 actor TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL,
 CHECK(event_type IN ('DISABLED','REMOVED') OR (conformance_event_id IS NOT NULL AND conformance_evidence_digest IS NOT NULL AND fleet_id IS NOT NULL AND manifest_digest IS NOT NULL AND activation_event_id IS NOT NULL AND activation_event_digest IS NOT NULL AND qualification_id IS NOT NULL AND qualification_digest IS NOT NULL)),
 FOREIGN KEY(adapter_id,adapter_digest) REFERENCES assistant_adapter_profiles(adapter_id,payload_sha256)
);
CREATE INDEX adapter_enablement_adapter_idx ON adapter_enablement_events(adapter_id,sequence_id);
CREATE TRIGGER adapter_enablement_events_gate_insert BEFORE INSERT ON adapter_enablement_events BEGIN
 SELECT RAISE(ABORT,'invalid adapter enablement transition') WHERE (NEW.event_type='ENABLED' AND IFNULL((SELECT event_type FROM adapter_enablement_events WHERE adapter_id=NEW.adapter_id ORDER BY sequence_id DESC LIMIT 1),'NONE') NOT IN ('NONE','DISABLED')) OR (NEW.event_type='DISABLED' AND IFNULL((SELECT event_type FROM adapter_enablement_events WHERE adapter_id=NEW.adapter_id ORDER BY sequence_id DESC LIMIT 1),'NONE')<>'ENABLED') OR (NEW.event_type='REMOVED' AND IFNULL((SELECT event_type FROM adapter_enablement_events WHERE adapter_id=NEW.adapter_id ORDER BY sequence_id DESC LIMIT 1),'NONE') NOT IN ('NONE','DISABLED'));
 SELECT RAISE(ABORT,'adapter enablement requires registry conformance evidence') WHERE NEW.event_type='ENABLED' AND NOT EXISTS(SELECT 1 FROM adapter_conformance_events e JOIN adapter_conformance_intents i ON i.conformance_id=e.conformance_id WHERE e.event_id=NEW.conformance_event_id AND e.event_type='CONFORMANT' AND e.evidence_digest=NEW.conformance_evidence_digest AND i.assistant_adapter_id=NEW.adapter_id AND i.assistant_adapter_digest=NEW.adapter_digest AND i.transport_id='registry-fixture-transport-v1');
END;
CREATE TRIGGER adapter_enablement_events_immutable_update BEFORE UPDATE ON adapter_enablement_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER adapter_enablement_events_immutable_delete BEFORE DELETE ON adapter_enablement_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=34;
