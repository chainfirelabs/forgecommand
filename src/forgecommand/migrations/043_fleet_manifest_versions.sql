-- Schema 43: Fleet manifest versions (D-016).  A Fleet id is taken only while that Fleet is active, so one id may now hold
-- several immutable manifests (versions), oldest first by sequence_id.  Schema 18 declared fleet_id UNIQUE; that is the only
-- thing this step changes about the table.  fleet_manifests is rebuilt without it, copying every row byte-for-byte (same
-- sequence_id, digest, payload, and provenance).  payload_sha256 stays UNIQUE, every CHECK and the immutability triggers are
-- recreated, and the unique (fleet_id, payload_sha256) index that activation, override, environment and qualification rows
-- reference (schemas 19, 20, 22) is recreated, so every existing composite foreign key keeps resolving to the exact version it
-- was bound to.  No qualification record, activation event, confirmation, or override is read or changed, and a qualification
-- never carries over to a later version.
--
-- The migration runner disables foreign-key enforcement before this transaction (the pragma cannot change inside one), the
-- verifier compares the copy against a pre-migration snapshot and runs PRAGMA foreign_key_check before commit, and the runner
-- re-enables enforcement.
CREATE TABLE fleet_manifests_v43 (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, fleet_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL
);
INSERT INTO fleet_manifests_v43(sequence_id,fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) SELECT sequence_id,fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason FROM fleet_manifests ORDER BY sequence_id;
DROP TABLE fleet_manifests;
ALTER TABLE fleet_manifests_v43 RENAME TO fleet_manifests;
CREATE UNIQUE INDEX fleet_manifests_id_digest_idx ON fleet_manifests(fleet_id,payload_sha256);
CREATE INDEX fleet_manifests_id_sequence_idx ON fleet_manifests(fleet_id,sequence_id);
CREATE TRIGGER fleet_manifests_immutable_update BEFORE UPDATE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_manifests_immutable_delete BEFORE DELETE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=43;
