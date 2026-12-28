-- Schema 20: task-scoped capability override intent.  Schema-19 override
-- rows remain immutable evidence, but are intentionally unbound and can never
-- become effective task override authority.
-- Schema 19 accidentally made activation_event_id globally unique, which
-- prevented the required FLEET_ACTIVATION and PROFILE_CHANGE confirmations
-- from being consumed by one activation.  Rebuild before creating task rows;
-- confirmation IDs remain individually single-use.
DROP TRIGGER IF EXISTS fleet_confirmation_consumptions_immutable_update;
DROP TRIGGER IF EXISTS fleet_confirmation_consumptions_immutable_delete;
CREATE TABLE fleet_confirmation_consumptions_schema20 (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  confirmation_id TEXT NOT NULL UNIQUE REFERENCES fleet_confirmation_records(confirmation_id),
  activation_event_id TEXT NOT NULL REFERENCES fleet_activation_events(event_id),
  plan_digest TEXT NOT NULL, consumed_at TEXT NOT NULL, consumed_by TEXT NOT NULL,
  UNIQUE(activation_event_id,confirmation_id)
);
INSERT INTO fleet_confirmation_consumptions_schema20(sequence_id,confirmation_id,activation_event_id,plan_digest,consumed_at,consumed_by)
  SELECT sequence_id,confirmation_id,activation_event_id,plan_digest,consumed_at,consumed_by FROM fleet_confirmation_consumptions;
DROP TABLE fleet_confirmation_consumptions;
ALTER TABLE fleet_confirmation_consumptions_schema20 RENAME TO fleet_confirmation_consumptions;
CREATE TRIGGER fleet_confirmation_consumptions_immutable_update BEFORE UPDATE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_confirmation_consumptions_immutable_delete BEFORE DELETE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE UNIQUE INDEX IF NOT EXISTS plan_nodes_task_override_ref_idx ON plan_nodes(plan_id,node_id,task_id);
CREATE TABLE IF NOT EXISTS task_override_requirement_snapshots (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=524288),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  plan_id TEXT NOT NULL REFERENCES objective_plans(plan_id),
  node_id TEXT NOT NULL,
  brief_id TEXT NOT NULL REFERENCES task_briefs(brief_id),
  brief_digest TEXT NOT NULL,
  plan_spec_id TEXT REFERENCES plan_specs(plan_spec_id),
  plan_spec_digest TEXT,
  policy_profile_id TEXT NOT NULL REFERENCES policy_profiles(policy_id),
  policy_profile_digest TEXT NOT NULL CHECK(policy_profile_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_profile_digest)=64),
  fleet_id TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  activation_event_id TEXT NOT NULL,
  activation_event_digest TEXT NOT NULL CHECK(activation_event_digest NOT GLOB '*[^0-9a-f]*' AND length(activation_event_digest)=64),
  requested_capability_id TEXT NOT NULL,
  requested_baseline_digest TEXT NOT NULL CHECK(requested_baseline_digest NOT GLOB '*[^0-9a-f]*' AND length(requested_baseline_digest)=64),
  requirement_digest TEXT NOT NULL CHECK(requirement_digest NOT GLOB '*[^0-9a-f]*' AND length(requirement_digest)=64),
  recorded_at TEXT NOT NULL,
  recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  UNIQUE(task_id, snapshot_id, payload_sha256),
  FOREIGN KEY(plan_id,node_id,task_id) REFERENCES plan_nodes(plan_id,node_id,task_id),
  FOREIGN KEY(fleet_id,manifest_digest) REFERENCES fleet_manifests(fleet_id,payload_sha256),
  FOREIGN KEY(fleet_id,activation_event_id,activation_event_digest) REFERENCES fleet_activation_events(fleet_id,event_id,payload_sha256)
);
CREATE UNIQUE INDEX IF NOT EXISTS task_override_snapshot_task_ref_idx ON task_override_requirement_snapshots(task_id,snapshot_id,payload_sha256);

CREATE TABLE IF NOT EXISTS task_override_events (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  event_type TEXT NOT NULL CHECK(event_type IN ('SET','CLEARED')),
  task_id TEXT NOT NULL REFERENCES tasks(task_id),
  snapshot_id TEXT NOT NULL,
  snapshot_digest TEXT NOT NULL CHECK(snapshot_digest NOT GLOB '*[^0-9a-f]*' AND length(snapshot_digest)=64),
  fleet_id TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  requested_capability_id TEXT NOT NULL,
  selected_capability_id TEXT,
  predecessor_event_id TEXT,
  predecessor_event_digest TEXT,
  occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  FOREIGN KEY(task_id,snapshot_id,snapshot_digest) REFERENCES task_override_requirement_snapshots(task_id,snapshot_id,payload_sha256),
  FOREIGN KEY(fleet_id,manifest_digest) REFERENCES fleet_manifests(fleet_id,payload_sha256),
  FOREIGN KEY(task_id,fleet_id,requested_capability_id,predecessor_event_id,predecessor_event_digest) REFERENCES task_override_events(task_id,fleet_id,requested_capability_id,event_id,payload_sha256),
  CHECK((event_type='SET' AND selected_capability_id IS NOT NULL) OR (event_type='CLEARED' AND selected_capability_id IS NULL)),
  CHECK((predecessor_event_id IS NULL AND predecessor_event_digest IS NULL) OR (predecessor_event_id IS NOT NULL AND predecessor_event_digest IS NOT NULL)),
  CHECK(predecessor_event_id IS NULL OR predecessor_event_id<>event_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS task_override_event_task_ref_idx ON task_override_events(task_id,event_id,payload_sha256);
CREATE UNIQUE INDEX IF NOT EXISTS task_override_event_chain_ref_idx ON task_override_events(task_id,fleet_id,requested_capability_id,event_id,payload_sha256);
-- A task has one immutable override history, not one independently mutable
-- history per requested capability or fleet.
CREATE UNIQUE INDEX IF NOT EXISTS task_override_one_child_idx ON task_override_events(task_id,predecessor_event_id) WHERE predecessor_event_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS task_override_one_root_idx ON task_override_events(task_id) WHERE predecessor_event_id IS NULL;

CREATE TRIGGER IF NOT EXISTS task_override_requirement_snapshots_immutable_update BEFORE UPDATE ON task_override_requirement_snapshots BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS task_override_requirement_snapshots_immutable_delete BEFORE DELETE ON task_override_requirement_snapshots BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS task_override_events_immutable_update BEFORE UPDATE ON task_override_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS task_override_events_immutable_delete BEFORE DELETE ON task_override_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 20;
