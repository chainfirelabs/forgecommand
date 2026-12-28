-- Schema 21: durable, prepared-only multi-repository EnvironmentSpec sagas.
-- This is evidence of an accepted preview, not execution authority.
CREATE UNIQUE INDEX IF NOT EXISTS environment_specs_id_digest_idx ON environment_specs(environment_id,payload_sha256);
CREATE UNIQUE INDEX IF NOT EXISTS environment_host_binding_member_ref_idx ON environment_host_bindings(binding_id,environment_id,member_id);

CREATE TABLE IF NOT EXISTS environment_sagas (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  saga_id TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
  schema_version TEXT NOT NULL CHECK(schema_version='1.0'),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=524288),
  state TEXT NOT NULL CHECK(state='PREPARED'),
  environment_id TEXT NOT NULL,
  spec_digest TEXT NOT NULL CHECK(spec_digest NOT GLOB '*[^0-9a-f]*' AND length(spec_digest)=64),
  preview_id TEXT NOT NULL, preview_digest TEXT NOT NULL CHECK(preview_digest NOT GLOB '*[^0-9a-f]*' AND length(preview_digest)=64),
  inspection_digest TEXT NOT NULL CHECK(inspection_digest NOT GLOB '*[^0-9a-f]*' AND length(inspection_digest)=64),
  confirmation_digest TEXT NOT NULL CHECK(confirmation_digest NOT GLOB '*[^0-9a-f]*' AND length(confirmation_digest)=64),
  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
  FOREIGN KEY(environment_id,spec_digest) REFERENCES environment_specs(environment_id,payload_sha256),
  UNIQUE(environment_id,spec_digest)
);
CREATE TABLE IF NOT EXISTS saga_members (
  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  saga_id TEXT NOT NULL REFERENCES environment_sagas(saga_id),
  member_id TEXT NOT NULL,
  binding_id TEXT NOT NULL,
  environment_id TEXT NOT NULL,
  spec_digest TEXT NOT NULL CHECK(spec_digest NOT GLOB '*[^0-9a-f]*' AND length(spec_digest)=64),
  repository_id TEXT NOT NULL, path TEXT NOT NULL CHECK(substr(path,1,1)='/'),
  device INTEGER NOT NULL, inode INTEGER NOT NULL,
  ref TEXT NOT NULL, base_sha TEXT NOT NULL, head_sha TEXT NOT NULL, dirty INTEGER NOT NULL CHECK(dirty=0),
  context_digest TEXT NOT NULL CHECK(context_digest NOT GLOB '*[^0-9a-f]*' AND length(context_digest)=64),
  registry_digest TEXT NOT NULL CHECK(registry_digest NOT GLOB '*[^0-9a-f]*' AND length(registry_digest)=64),
  policy_digest TEXT NOT NULL CHECK(policy_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_digest)=64),
  UNIQUE(saga_id,member_id),
  UNIQUE(binding_id),
  FOREIGN KEY(environment_id,spec_digest) REFERENCES environment_specs(environment_id,payload_sha256),
  FOREIGN KEY(binding_id,environment_id,member_id) REFERENCES environment_host_bindings(binding_id,environment_id,member_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS environment_saga_preview_ref_idx ON environment_sagas(preview_id,preview_digest);
CREATE UNIQUE INDEX IF NOT EXISTS saga_members_binding_ref_idx ON saga_members(binding_id,environment_id,member_id);
CREATE TRIGGER IF NOT EXISTS environment_sagas_immutable_update BEFORE UPDATE ON environment_sagas BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS environment_sagas_immutable_delete BEFORE DELETE ON environment_sagas BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS saga_members_immutable_update BEFORE UPDATE ON saga_members BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER IF NOT EXISTS saga_members_immutable_delete BEFORE DELETE ON saga_members BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 21;
