-- Schema 47 (D-028 addendum, Stage 17a.2) adds the emergency local admin, device restrictions and account removals.
--
-- emergency_admin: at most one row (slot 1).  The workstation's emergency administrator signs in with a long generated passphrase that is shown once
-- when it is set up; only a salted scrypt hash and its parameters are stored here, never the passphrase and never a session.  state 'ready' means
-- the passphrase may sign in; 'spent' means it was used and a new one must be set (rotate) before the next sign-in.  used_unacknowledged is 1 from a use
-- until an administrator acknowledges it (Status shows a red notice meanwhile).  The row can be updated (rotated, used, acknowledged) but its slot and
-- who first created it never change, and it is never deleted.  Every change is also an audit row.
--
-- device_restrictions: a device (a human principal of schema 39) whose tokens are limited to reading, whatever scopes they were issued with.  This is a
-- device restriction, not a role.  Making the device full again deletes the row; the audit rows keep both changes.  A row is never edited.
--
-- account_removals: an account an administrator removed.  A removed account is also disabled; it can no longer be used or enabled again, its devices'
-- tokens were revoked, and its history (requests, sharing, audit rows) stays.  A row is never edited or deleted.
--
-- No row holds a token, a passphrase or a session.
CREATE TABLE emergency_admin (
    slot INTEGER PRIMARY KEY CHECK(slot=1),
    state TEXT NOT NULL CHECK(state IN ('ready','spent')),
    hash_hex TEXT NOT NULL CHECK(length(hash_hex)=64 AND hash_hex NOT GLOB '*[^0-9a-f]*'),
    salt_hex TEXT NOT NULL CHECK(length(salt_hex)=32 AND salt_hex NOT GLOB '*[^0-9a-f]*'),
    scrypt_n INTEGER NOT NULL CHECK(scrypt_n BETWEEN 16 AND 1048576 AND (scrypt_n & (scrypt_n - 1))=0),
    scrypt_r INTEGER NOT NULL CHECK(scrypt_r BETWEEN 1 AND 32),
    scrypt_p INTEGER NOT NULL CHECK(scrypt_p BETWEEN 1 AND 16),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    rotated_at TEXT,
    last_used_at TEXT,
    used_unacknowledged INTEGER NOT NULL CHECK(used_unacknowledged IN (0,1)),
    acknowledged_at TEXT,
    acknowledged_by TEXT CHECK(acknowledged_by IS NULL OR length(acknowledged_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER emergency_admin_immutable_fields BEFORE UPDATE ON emergency_admin
WHEN NEW.slot IS NOT OLD.slot OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER emergency_admin_immutable_delete BEFORE DELETE ON emergency_admin BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE device_restrictions (
    principal_id TEXT PRIMARY KEY REFERENCES operator_principals(principal_id),
    restricted_at TEXT NOT NULL,
    restricted_by TEXT NOT NULL CHECK(length(restricted_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER device_restrictions_immutable_update BEFORE UPDATE ON device_restrictions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE account_removals (
    account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
    removed_at TEXT NOT NULL,
    removed_by TEXT NOT NULL CHECK(length(removed_by) BETWEEN 1 AND 128),
    tokens_revoked INTEGER NOT NULL CHECK(tokens_revoked >= 0)
);
CREATE TRIGGER account_removals_immutable_update BEFORE UPDATE ON account_removals BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER account_removals_immutable_delete BEFORE DELETE ON account_removals BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=47;
