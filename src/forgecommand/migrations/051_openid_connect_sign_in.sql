-- Schema 51 (D-028, D-035, Stage 17a.5) adds optional sign-in with an identity provider (OpenID Connect).  Off by default; nothing here is used unless an administrator
-- configures a provider.
--
-- oidc_identities: the link between one provider subject (the issuer and the subject the provider calls the person) and one ForgeCommand account.  One row per account and
-- at most one account per (issuer, subject).  The account is created on the person's first sign-in; the link never changes afterwards (a person the provider later calls
-- by another subject is a new person).  An account with a row here has no password and no setup code: the provider decides who the person is, and their role is taken from the
-- provider's groups at each sign-in.  last_sign_in_at is the only field that changes.  A row is never deleted (an account is never deleted either; it is disabled or removed).
-- The row holds no token, no authorization code and no group list.
--
-- oidc_pending_states: one row per sign-in that was started and not yet finished.  Only the SHA-256 digest of the random state is stored (the state itself travels through the
-- person's browser and back, so the row can be found but the state cannot be read from the database).  The PKCE verifier and the nonce are kept here, server side only, because
-- the controller must send the verifier to the provider and compare the nonce; they are never sent to the browser.  A row is single use (it is deleted when the sign-in is
-- completed or refused), lasts 10 minutes (expires_at) and is bound to the network address that started it.  config_digest is the digest of the provider settings in force
-- when it was started, so a sign-in started under settings that have since changed is refused.  binding_sha256 is the digest of a random value the sign-in page keeps in the
-- person's browser tab and sends back with the callback, so a sign-in started in one browser cannot be completed in another (only the digest is kept).  Rows are transient, so they are deleted, not kept.
--
-- password_sessions: the table is rebuilt so that a sign-in session's method may also be 'oidc'.  Every row is copied unchanged (the migration verifies this), and the index and
-- the two immutable-row triggers are recreated exactly.  Nothing refers to this table, so no other table is touched.
--
-- No row holds a client secret, a code, a token or a state in the clear.
CREATE TABLE oidc_identities (
    account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
    issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 200),
    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
    linked_at TEXT NOT NULL,
    last_sign_in_at TEXT NOT NULL,
    UNIQUE(issuer, subject)
);
CREATE TRIGGER oidc_identities_immutable_fields BEFORE UPDATE ON oidc_identities
WHEN NEW.account_id IS NOT OLD.account_id OR NEW.issuer IS NOT OLD.issuer OR NEW.subject IS NOT OLD.subject OR NEW.linked_at IS NOT OLD.linked_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER oidc_identities_immutable_delete BEFORE DELETE ON oidc_identities BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE oidc_pending_states (
    state_sha256 TEXT PRIMARY KEY CHECK(length(state_sha256)=64 AND state_sha256 NOT GLOB '*[^0-9a-f]*'),
    code_verifier TEXT NOT NULL CHECK(length(code_verifier) BETWEEN 43 AND 128),
    nonce TEXT NOT NULL CHECK(length(nonce) BETWEEN 16 AND 128),
    redirect_uri TEXT NOT NULL CHECK(length(redirect_uri) BETWEEN 1 AND 300),
    config_digest TEXT NOT NULL CHECK(length(config_digest)=64 AND config_digest NOT GLOB '*[^0-9a-f]*'),
    address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 100),
    binding_sha256 TEXT NOT NULL CHECK(length(binding_sha256)=64 AND binding_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    CHECK(expires_at > created_at)
);
CREATE INDEX oidc_pending_states_address_idx ON oidc_pending_states(address, expires_at);

CREATE TABLE password_sessions_v51 (
    session_id TEXT PRIMARY KEY CHECK(length(session_id)=16 AND session_id NOT GLOB '*[^0-9a-f]*'),
    secret_sha256 TEXT NOT NULL UNIQUE CHECK(length(secret_sha256)=64 AND secret_sha256 NOT GLOB '*[^0-9a-f]*'),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    principal_id TEXT NOT NULL UNIQUE REFERENCES operator_principals(principal_id) CHECK(substr(principal_id,1,8)='session:'),
    remembered INTEGER NOT NULL CHECK(remembered IN (0,1)),
    method TEXT NOT NULL CHECK(method IN ('password','password+authenticator','oidc')),
    device_label TEXT NOT NULL CHECK(length(device_label) BETWEEN 1 AND 80),
    address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 100),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ended_at TEXT,
    ended_reason TEXT CHECK(ended_reason IS NULL OR length(ended_reason) BETWEEN 1 AND 200),
    CHECK(expires_at > created_at),
    CHECK((ended_at IS NULL) = (ended_reason IS NULL))
);
INSERT INTO password_sessions_v51(session_id,secret_sha256,account_id,principal_id,remembered,method,device_label,address,created_at,expires_at,last_seen_at,ended_at,ended_reason)
  SELECT session_id,secret_sha256,account_id,principal_id,remembered,method,device_label,address,created_at,expires_at,last_seen_at,ended_at,ended_reason
  FROM password_sessions ORDER BY rowid;
DROP TABLE password_sessions;
ALTER TABLE password_sessions_v51 RENAME TO password_sessions;
CREATE INDEX password_sessions_account_idx ON password_sessions(account_id, ended_at);
CREATE TRIGGER password_sessions_immutable_fields BEFORE UPDATE ON password_sessions
WHEN NEW.session_id IS NOT OLD.session_id OR NEW.secret_sha256 IS NOT OLD.secret_sha256 OR NEW.account_id IS NOT OLD.account_id OR NEW.principal_id IS NOT OLD.principal_id
  OR NEW.remembered IS NOT OLD.remembered OR NEW.method IS NOT OLD.method OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.ended_at IS NOT NULL AND (NEW.ended_at IS NOT OLD.ended_at OR NEW.ended_reason IS NOT OLD.ended_reason))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER password_sessions_immutable_delete BEFORE DELETE ON password_sessions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=51;
