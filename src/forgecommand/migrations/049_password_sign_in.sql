-- Schema 49 (D-035, D-028, Stage 17a.4) adds password sign-in for people: password hashes, one-time setup codes, authenticator (TOTP) records and sign-in sessions.
--
-- password_credentials: at most one row per account.  Only a salted scrypt hash and the parameters it was made with are stored, never the password, so the cost can grow
-- later without breaking old rows.  A change of password rewrites the row; a reset by an administrator deletes it (the old password stops working at once) and issues a
-- setup code.  The account it belongs to never changes.  Every change is also an audit row, and no audit row holds a password.
--
-- setup_codes: at most one pending code per account (issuing a new one replaces it).  Only the SHA-256 digest of the code is stored, never the code.  A code is single
-- use (the row is deleted when it is used) and expires after 24 hours (expires_at).  Its digest is unique, so a code names exactly one account.
--
-- authenticators: at most one per account: the encrypted seed of an authenticator-app code (TOTP).  The seed is encrypted and authenticated with a controller key kept in
-- a 0600 file in the controller's state directory, never in this database: version, a 16-byte random nonce, the ciphertext and an HMAC tag are stored.  state 'pending'
-- means the QR code was shown and one code has not yet been entered to confirm it; 'active' means a sign-in needs the code.  last_step is the newest 30-second time step
-- whose code was accepted, so a code cannot be used twice.
--
-- password_sessions: a sign-in.  The session credential (fcs1.<id>.<secret>) is returned once; only its SHA-256 is stored.  Every session is a device of the account: it has
-- a durable human principal (session:<id>, in operator_principals and attached in account_devices), so ownership, project levels, the read-only restriction and Block
-- apply to it as to any device.  A session ends when ended_at is set (sign-out, an administrator, a password change or reset, a disabled or removed account, or a limit); it
-- is never deleted, so the sign-in history stays complete.  The identity of a session never changes.
--
-- No row holds a password, a setup code, a session credential or an authenticator seed in the clear.
CREATE TABLE password_credentials (
    account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
    hash_hex TEXT NOT NULL CHECK(length(hash_hex)=64 AND hash_hex NOT GLOB '*[^0-9a-f]*'),
    salt_hex TEXT NOT NULL CHECK(length(salt_hex)=32 AND salt_hex NOT GLOB '*[^0-9a-f]*'),
    scrypt_n INTEGER NOT NULL CHECK(scrypt_n BETWEEN 16 AND 1048576 AND (scrypt_n & (scrypt_n - 1))=0),
    scrypt_r INTEGER NOT NULL CHECK(scrypt_r BETWEEN 1 AND 32),
    scrypt_p INTEGER NOT NULL CHECK(scrypt_p BETWEEN 1 AND 16),
    set_at TEXT NOT NULL,
    set_by TEXT NOT NULL CHECK(length(set_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER password_credentials_immutable_account BEFORE UPDATE ON password_credentials
WHEN NEW.account_id IS NOT OLD.account_id
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE setup_codes (
    account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
    code_sha256 TEXT NOT NULL UNIQUE CHECK(length(code_sha256)=64 AND code_sha256 NOT GLOB '*[^0-9a-f]*'),
    issued_at TEXT NOT NULL,
    issued_by TEXT NOT NULL CHECK(length(issued_by) BETWEEN 1 AND 128),
    expires_at TEXT NOT NULL,
    CHECK(expires_at > issued_at)
);
CREATE TRIGGER setup_codes_immutable_fields BEFORE UPDATE ON setup_codes BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE authenticators (
    account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
    state TEXT NOT NULL CHECK(state IN ('pending','active')),
    enc_version INTEGER NOT NULL CHECK(enc_version=2),
    nonce_hex TEXT NOT NULL CHECK(length(nonce_hex)=32 AND nonce_hex NOT GLOB '*[^0-9a-f]*'),
    ciphertext_hex TEXT NOT NULL CHECK(length(ciphertext_hex)=40 AND ciphertext_hex NOT GLOB '*[^0-9a-f]*'),
    tag_hex TEXT NOT NULL CHECK(length(tag_hex)=64 AND tag_hex NOT GLOB '*[^0-9a-f]*'),
    last_step INTEGER NOT NULL CHECK(last_step >= -1),
    created_at TEXT NOT NULL,
    activated_at TEXT
);
CREATE TRIGGER authenticators_immutable_seed BEFORE UPDATE ON authenticators
WHEN NEW.account_id IS NOT OLD.account_id OR NEW.nonce_hex IS NOT OLD.nonce_hex OR NEW.ciphertext_hex IS NOT OLD.ciphertext_hex OR NEW.tag_hex IS NOT OLD.tag_hex
  OR NEW.enc_version IS NOT OLD.enc_version OR NEW.created_at IS NOT OLD.created_at OR NEW.last_step < OLD.last_step
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE password_sessions (
    session_id TEXT PRIMARY KEY CHECK(length(session_id)=16 AND session_id NOT GLOB '*[^0-9a-f]*'),
    secret_sha256 TEXT NOT NULL UNIQUE CHECK(length(secret_sha256)=64 AND secret_sha256 NOT GLOB '*[^0-9a-f]*'),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    principal_id TEXT NOT NULL UNIQUE REFERENCES operator_principals(principal_id) CHECK(substr(principal_id,1,8)='session:'),
    remembered INTEGER NOT NULL CHECK(remembered IN (0,1)),
    method TEXT NOT NULL CHECK(method IN ('password','password+authenticator')),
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
CREATE INDEX password_sessions_account_idx ON password_sessions(account_id, ended_at);
CREATE TRIGGER password_sessions_immutable_fields BEFORE UPDATE ON password_sessions
WHEN NEW.session_id IS NOT OLD.session_id OR NEW.secret_sha256 IS NOT OLD.secret_sha256 OR NEW.account_id IS NOT OLD.account_id OR NEW.principal_id IS NOT OLD.principal_id
  OR NEW.remembered IS NOT OLD.remembered OR NEW.method IS NOT OLD.method OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.ended_at IS NOT NULL AND (NEW.ended_at IS NOT OLD.ended_at OR NEW.ended_reason IS NOT OLD.ended_reason))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER password_sessions_immutable_delete BEFORE DELETE ON password_sessions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=49;
