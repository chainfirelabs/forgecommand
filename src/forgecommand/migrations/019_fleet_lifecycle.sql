-- Schema 19: controller-owned logical fleet activation and capability-only
-- override evidence.  These rows never configure, start, route, or reserve an
-- endpoint; their state is reconstructed from immutable evidence only.
CREATE UNIQUE INDEX fleet_manifests_id_digest_idx ON fleet_manifests(fleet_id,payload_sha256);

CREATE TABLE fleet_activation_events (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  event_type TEXT NOT NULL CHECK(event_type IN ('ACTIVATED','DEACTIVATED')),
  fleet_id TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  predecessor_event_id TEXT,
  predecessor_event_digest TEXT,
  plan_digest TEXT NOT NULL CHECK(plan_digest NOT GLOB '*[^0-9a-f]*' AND length(plan_digest)=64),
  deployment_profile_id TEXT NOT NULL,
  resource_snapshot_digest TEXT NOT NULL CHECK(resource_snapshot_digest NOT GLOB '*[^0-9a-f]*' AND length(resource_snapshot_digest)=64),
  qualification_snapshot_digest TEXT NOT NULL CHECK(qualification_snapshot_digest NOT GLOB '*[^0-9a-f]*' AND length(qualification_snapshot_digest)=64),
  network_posture_digest TEXT NOT NULL CHECK(network_posture_digest NOT GLOB '*[^0-9a-f]*' AND length(network_posture_digest)=64),
  confirmation_ids_json TEXT NOT NULL CHECK(json_valid(confirmation_ids_json) AND length(CAST(confirmation_ids_json AS BLOB))<=8192),
  occurred_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  FOREIGN KEY(fleet_id,manifest_digest) REFERENCES fleet_manifests(fleet_id,payload_sha256),
  -- A predecessor must be evidence from the same fleet.  The three-column
  -- reference prevents a valid event from another fleet being spliced in.
  FOREIGN KEY(fleet_id,predecessor_event_id,predecessor_event_digest) REFERENCES fleet_activation_events(fleet_id,event_id,payload_sha256),
  CHECK((predecessor_event_id IS NULL AND predecessor_event_digest IS NULL) OR
        (predecessor_event_id IS NOT NULL AND predecessor_event_digest IS NOT NULL)),
  CHECK(predecessor_event_id IS NULL OR predecessor_event_id<>event_id)
);
CREATE UNIQUE INDEX fleet_activation_event_digest_ref_idx ON fleet_activation_events(event_id,payload_sha256);
CREATE UNIQUE INDEX fleet_activation_event_chain_ref_idx ON fleet_activation_events(fleet_id,event_id,payload_sha256);
CREATE UNIQUE INDEX fleet_activation_one_child_idx ON fleet_activation_events(predecessor_event_id) WHERE predecessor_event_id IS NOT NULL;
CREATE UNIQUE INDEX fleet_activation_one_root_idx ON fleet_activation_events(fleet_id) WHERE predecessor_event_id IS NULL;
CREATE INDEX fleet_activation_head_idx ON fleet_activation_events(fleet_id,sequence_id);

CREATE TABLE fleet_override_events (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  event_type TEXT NOT NULL CHECK(event_type IN ('SET','CLEARED')),
  fleet_id TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  requested_capability_id TEXT NOT NULL,
  selected_capability_id TEXT,
  requirement_digest TEXT NOT NULL CHECK(requirement_digest NOT GLOB '*[^0-9a-f]*' AND length(requirement_digest)=64),
  predecessor_event_id TEXT,
  predecessor_event_digest TEXT,
  occurred_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  FOREIGN KEY(fleet_id,manifest_digest) REFERENCES fleet_manifests(fleet_id,payload_sha256),
  FOREIGN KEY(fleet_id,requested_capability_id,predecessor_event_id,predecessor_event_digest) REFERENCES fleet_override_events(fleet_id,requested_capability_id,event_id,payload_sha256),
  CHECK((event_type='SET' AND selected_capability_id IS NOT NULL) OR (event_type='CLEARED' AND selected_capability_id IS NULL)),
  CHECK((predecessor_event_id IS NULL AND predecessor_event_digest IS NULL) OR
        (predecessor_event_id IS NOT NULL AND predecessor_event_digest IS NOT NULL)),
  CHECK(predecessor_event_id IS NULL OR predecessor_event_id<>event_id)
);
CREATE UNIQUE INDEX fleet_override_event_digest_ref_idx ON fleet_override_events(event_id,payload_sha256);
CREATE UNIQUE INDEX fleet_override_event_chain_ref_idx ON fleet_override_events(fleet_id,requested_capability_id,event_id,payload_sha256);
CREATE UNIQUE INDEX fleet_override_one_child_idx ON fleet_override_events(fleet_id,requested_capability_id,predecessor_event_id) WHERE predecessor_event_id IS NOT NULL;
CREATE UNIQUE INDEX fleet_override_one_root_idx ON fleet_override_events(fleet_id,requested_capability_id) WHERE predecessor_event_id IS NULL;
CREATE INDEX fleet_override_head_idx ON fleet_override_events(fleet_id,requested_capability_id,sequence_id);

-- Confirmation is controller evidence, not a caller supplied string.  It is
-- bound to every fact the operator saw and is consumed by exactly one current
-- activation head.
CREATE TABLE IF NOT EXISTS fleet_confirmation_records (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  confirmation_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  actor TEXT NOT NULL, confirmation_type TEXT NOT NULL CHECK(confirmation_type IN ('FLEET_ACTIVATION','LAN_HTTP_DATA_BOUNDARY','PROFILE_CHANGE')),
  fleet_id TEXT NOT NULL, plan_digest TEXT NOT NULL, deployment_profile_id TEXT NOT NULL,
  network_posture_digest TEXT NOT NULL, expires_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_confirmation_consumptions (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  confirmation_id TEXT NOT NULL UNIQUE REFERENCES fleet_confirmation_records(confirmation_id),
  activation_event_id TEXT NOT NULL REFERENCES fleet_activation_events(event_id),
  plan_digest TEXT NOT NULL, consumed_at TEXT NOT NULL, consumed_by TEXT NOT NULL,
  UNIQUE(activation_event_id,confirmation_id)
);

CREATE TRIGGER fleet_activation_events_immutable_update BEFORE UPDATE ON fleet_activation_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_activation_events_immutable_delete BEFORE DELETE ON fleet_activation_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_override_events_immutable_update BEFORE UPDATE ON fleet_override_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_override_events_immutable_delete BEFORE DELETE ON fleet_override_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS fleet_confirmation_records_immutable_update BEFORE UPDATE ON fleet_confirmation_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS fleet_confirmation_records_immutable_delete BEFORE DELETE ON fleet_confirmation_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS fleet_confirmation_consumptions_immutable_update BEFORE UPDATE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS fleet_confirmation_consumptions_immutable_delete BEFORE DELETE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 19;
