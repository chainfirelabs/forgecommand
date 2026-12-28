-- Schema 53 (D-027, D-038, D-040, Stage 17b.2) adds stored API keys for hosted API connections: what a key is (its name, where its value is read from, the hosts it may be
-- sent to, a stated expiry), its versions, the attempts to enter one on the Admin page, and the key name and version recorded with each job route.  Nothing here is used until a
-- person adds a key: a fresh install and an upgrade end with every new table empty, no key store configured, and nothing inferred from existing configuration.
--
-- api_keys: one row per named key.  The value of a key is never a column of this table.  source says where the value is read from at every use: a systemd credential of the
-- controller's service, the controller-encrypted versions below, or a key store that speaks the OpenBao/Vault-compatible HTTP API (source_ref_json then names the secret: mount,
-- path and field; it holds no value).  hosts_json is the list of host names the key may be sent to (one to eight); a connection can use the key only for one of them.
-- current_version is the opaque id of the version in use.  refused_version/refused_at record that a provider refused that version (a 401 or 403), so the entry stays unavailable
-- until a new version is put in place.
--
-- api_key_versions: the history of a key's versions.  For the encrypted source a CURRENT or PENDING version holds the value as ciphertext (nonce, ciphertext and a tag that binds
-- the record to the key's name and version id, all under the controller key, which is never in the database or a backup).  Retiring or discarding a version wipes its ciphertext
-- (the CHECK below makes a retired version with ciphertext impossible); the metadata stays.  For the other sources a row records a version that was put in place, never a value.
--
-- api_key_entry_attempts: the attempts of a person to enter a key on the Admin page, for the limit of five per account per hour.  No value, no code and no key name.
--
-- job_route_evidence gains two nullable columns: the name and the version id of the key a hosted route used.  Rows written before this schema keep them empty.
CREATE TABLE api_keys (
    name TEXT PRIMARY KEY CHECK(length(name) BETWEEN 1 AND 48 AND substr(name,1,1) GLOB '[a-z]' AND name NOT GLOB '*[^a-z0-9-]*'),
    source TEXT NOT NULL CHECK(source IN ('systemd','encrypted','openbao')),
    source_ref_json TEXT NOT NULL CHECK(json_valid(source_ref_json) AND length(source_ref_json) <= 1000),
    hosts_json TEXT NOT NULL CHECK(json_valid(hosts_json) AND length(hosts_json) BETWEEN 5 AND 2200),
    expires_on TEXT CHECK(expires_on IS NULL OR (length(expires_on)=10 AND expires_on GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')),
    current_version TEXT CHECK(current_version IS NULL OR length(current_version) BETWEEN 1 AND 40),
    refused_version TEXT CHECK(refused_version IS NULL OR length(refused_version) BETWEEN 1 AND 40),
    refused_at TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL CHECK(length(updated_by) BETWEEN 1 AND 128),
    CHECK((refused_version IS NULL) = (refused_at IS NULL))
);

-- One key store secret (mount, path and field) belongs to at most one key: a second key cannot be bound to other hosts over a secret that another key already owns.
CREATE UNIQUE INDEX api_keys_one_secret_per_key_idx ON api_keys(source_ref_json) WHERE source='openbao';

CREATE TABLE api_key_versions (
    row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL REFERENCES api_keys(name),
    version_id TEXT NOT NULL CHECK(length(version_id) BETWEEN 1 AND 40),
    state TEXT NOT NULL CHECK(state IN ('PENDING','CURRENT','RETIRED','DISCARDED')),
    enc_version INTEGER CHECK(enc_version IS NULL OR enc_version = 1),
    nonce_hex TEXT CHECK(nonce_hex IS NULL OR length(nonce_hex) = 32),
    ciphertext_hex TEXT CHECK(ciphertext_hex IS NULL OR length(ciphertext_hex) BETWEEN 2 AND 8192),
    tag_hex TEXT CHECK(tag_hex IS NULL OR length(tag_hex) = 64),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    entered_via TEXT NOT NULL CHECK(entered_via IN ('command-line','admin-page','source')),
    presence TEXT CHECK(presence IS NULL OR presence IN ('authenticator-code','recent-sign-in','workstation')),
    activated_at TEXT,
    retired_at TEXT,
    UNIQUE(name, version_id),
    CHECK((enc_version IS NULL) = (nonce_hex IS NULL) AND (nonce_hex IS NULL) = (ciphertext_hex IS NULL) AND (nonce_hex IS NULL) = (tag_hex IS NULL)),
    CHECK(state IN ('PENDING','CURRENT') OR ciphertext_hex IS NULL)
);
CREATE UNIQUE INDEX api_key_versions_one_current_idx ON api_key_versions(name) WHERE state='CURRENT';
CREATE UNIQUE INDEX api_key_versions_one_pending_idx ON api_key_versions(name) WHERE state='PENDING';

CREATE TABLE api_key_entry_attempts (
    attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    attempted_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('ACCEPTED','REFUSED'))
);
CREATE INDEX api_key_entry_attempts_account_idx ON api_key_entry_attempts(account_id, attempted_at);

ALTER TABLE job_route_evidence ADD COLUMN key_name TEXT CHECK(key_name IS NULL OR length(key_name) BETWEEN 1 AND 48);
ALTER TABLE job_route_evidence ADD COLUMN key_version TEXT CHECK(key_version IS NULL OR length(key_version) BETWEEN 1 AND 40);
PRAGMA user_version=53;
