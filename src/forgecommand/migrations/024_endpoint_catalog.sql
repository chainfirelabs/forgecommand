-- Schema 24: explicit imported endpoint intent and bounded catalog observations.
-- This ledger never creates Fleet, qualification, or dispatch authority.
CREATE TABLE endpoint_manifest_imports (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, manifest_id TEXT NOT NULL UNIQUE,
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 status TEXT NOT NULL CHECK(status='UNQUALIFIED'), imported_at TEXT NOT NULL,
 imported_by TEXT NOT NULL, reason TEXT NOT NULL, UNIQUE(manifest_id,payload_sha256)
);
CREATE TABLE endpoint_manifest_entries (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, manifest_id TEXT NOT NULL REFERENCES endpoint_manifest_imports(manifest_id),
 endpoint_id TEXT NOT NULL, target TEXT NOT NULL, target_sha256 TEXT NOT NULL CHECK(target_sha256 NOT GLOB '*[^0-9a-f]*' AND length(target_sha256)=64),
 adapter TEXT NOT NULL CHECK(adapter='openai-compatible-v1'), UNIQUE(manifest_id,endpoint_id), UNIQUE(manifest_id,target_sha256), UNIQUE(manifest_id,endpoint_id,target_sha256)
);
CREATE TABLE endpoint_catalog_observations (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, observation_id TEXT NOT NULL UNIQUE,
 manifest_id TEXT NOT NULL REFERENCES endpoint_manifest_imports(manifest_id),
 manifest_digest TEXT NOT NULL, endpoint_id TEXT NOT NULL, target_sha256 TEXT NOT NULL CHECK(target_sha256 NOT GLOB '*[^0-9a-f]*' AND length(target_sha256)=64),
 schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 outcome TEXT NOT NULL CHECK(outcome IN ('OBSERVED','UNAVAILABLE')),
 failure_class TEXT, observed_at TEXT NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 FOREIGN KEY(manifest_id,manifest_digest) REFERENCES endpoint_manifest_imports(manifest_id,payload_sha256),
 FOREIGN KEY(manifest_id,endpoint_id,target_sha256) REFERENCES endpoint_manifest_entries(manifest_id,endpoint_id,target_sha256),
 CHECK((outcome='OBSERVED' AND failure_class IS NULL) OR (outcome='UNAVAILABLE' AND failure_class IS NOT NULL))
);
CREATE INDEX endpoint_catalog_observations_manifest_idx ON endpoint_catalog_observations(manifest_id,sequence_id);
CREATE TRIGGER endpoint_manifest_imports_immutable_update BEFORE UPDATE ON endpoint_manifest_imports BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_manifest_imports_immutable_delete BEFORE DELETE ON endpoint_manifest_imports BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_manifest_entries_immutable_update BEFORE UPDATE ON endpoint_manifest_entries BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_manifest_entries_immutable_delete BEFORE DELETE ON endpoint_manifest_entries BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_catalog_observations_immutable_update BEFORE UPDATE ON endpoint_catalog_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_catalog_observations_immutable_delete BEFORE DELETE ON endpoint_catalog_observations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 24;
