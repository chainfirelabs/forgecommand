-- Immutable v1 contract ledger.  This is intentionally additive: no legacy
-- controller row is interpreted, activated, or rewritten here.
CREATE TABLE environment_specs (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, environment_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  source TEXT NOT NULL CHECK(source IN ('NATIVE','LEGACY_ADAPTER')), legacy_repository_id TEXT,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  CHECK((source='NATIVE' AND legacy_repository_id IS NULL) OR (source='LEGACY_ADAPTER' AND legacy_repository_id IS NOT NULL))
);
CREATE TABLE environment_host_bindings (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, binding_id TEXT NOT NULL UNIQUE, environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), member_id TEXT NOT NULL,
  host_path TEXT NOT NULL CHECK(substr(host_path,1,1)='/'), predecessor_binding_id TEXT,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  CHECK(predecessor_binding_id IS NULL OR predecessor_binding_id <> binding_id),
  UNIQUE(binding_id, environment_id, member_id),
  FOREIGN KEY(predecessor_binding_id, environment_id, member_id) REFERENCES environment_host_bindings(binding_id, environment_id, member_id)
);
CREATE UNIQUE INDEX environment_host_binding_one_root_idx ON environment_host_bindings(environment_id, member_id) WHERE predecessor_binding_id IS NULL;
CREATE UNIQUE INDEX environment_host_binding_one_child_idx ON environment_host_bindings(environment_id, member_id, predecessor_binding_id) WHERE predecessor_binding_id IS NOT NULL;
CREATE TABLE fleet_manifests (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, fleet_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE qualification_records (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, qualification_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  manifest_digest TEXT NOT NULL REFERENCES fleet_manifests(payload_sha256), deployment_profile_id TEXT NOT NULL,
  capability_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, suite_id TEXT NOT NULL, suite_version TEXT NOT NULL,
  result TEXT NOT NULL CHECK(result IN ('PASS','FAIL')), observed_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE UNIQUE INDEX qualification_record_pair_idx ON qualification_records(qualification_id,payload_sha256);
CREATE INDEX qualification_manifest_lookup_idx ON qualification_records(manifest_digest,capability_id,endpoint_id,suite_id,suite_version,expires_at);
CREATE TABLE qualification_events (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  event_type TEXT NOT NULL CHECK(event_type IN ('REVOKED','SUPERSEDED')), record_id TEXT NOT NULL REFERENCES qualification_records(qualification_id),
  record_payload_sha256 TEXT NOT NULL REFERENCES qualification_records(payload_sha256),
  successor_record_id TEXT, successor_payload_sha256 TEXT, occurred_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  FOREIGN KEY(record_id,record_payload_sha256) REFERENCES qualification_records(qualification_id,payload_sha256),
  FOREIGN KEY(successor_record_id,successor_payload_sha256) REFERENCES qualification_records(qualification_id,payload_sha256),
  CHECK((event_type='REVOKED' AND successor_record_id IS NULL AND successor_payload_sha256 IS NULL) OR
        (event_type='SUPERSEDED' AND successor_record_id IS NOT NULL AND successor_payload_sha256 IS NOT NULL AND successor_record_id<>record_id))
);
CREATE UNIQUE INDEX qualification_event_successor_idx ON qualification_events(record_id) WHERE event_type='SUPERSEDED';
CREATE TABLE manual_publication_records (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, publication_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), repository_id TEXT NOT NULL,
  receipt_state TEXT NOT NULL CHECK(receipt_state IN ('PENDING','RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
  observed_at TEXT NOT NULL, expires_at TEXT NOT NULL, predecessor_publication_id TEXT,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  CHECK(predecessor_publication_id IS NULL OR predecessor_publication_id<>publication_id),
  UNIQUE(publication_id, environment_id, repository_id),
  FOREIGN KEY(predecessor_publication_id, environment_id, repository_id) REFERENCES manual_publication_records(publication_id, environment_id, repository_id)
);
CREATE UNIQUE INDEX manual_publication_one_child_idx ON manual_publication_records(environment_id, repository_id, predecessor_publication_id) WHERE predecessor_publication_id IS NOT NULL;
CREATE TRIGGER environment_specs_immutable_update BEFORE UPDATE ON environment_specs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER environment_specs_immutable_delete BEFORE DELETE ON environment_specs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER environment_host_bindings_immutable_update BEFORE UPDATE ON environment_host_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER environment_host_bindings_immutable_delete BEFORE DELETE ON environment_host_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_manifests_immutable_update BEFORE UPDATE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_manifests_immutable_delete BEFORE DELETE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER qualification_records_immutable_update BEFORE UPDATE ON qualification_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER qualification_records_immutable_delete BEFORE DELETE ON qualification_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER qualification_events_immutable_update BEFORE UPDATE ON qualification_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER qualification_events_immutable_delete BEFORE DELETE ON qualification_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER manual_publication_records_immutable_update BEFORE UPDATE ON manual_publication_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER manual_publication_records_immutable_delete BEFORE DELETE ON manual_publication_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 18;
