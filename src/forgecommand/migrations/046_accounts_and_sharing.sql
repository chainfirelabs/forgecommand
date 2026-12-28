-- Schema 46 (D-028, D-033, Stage 17a.1) adds people, their devices and per-project sharing.
--
-- accounts: a person.  A stable generated id, a display name, a role (operator or admin) and a state (active or disabled).  A row can be
-- renamed, given another role, disabled and enabled; it can never be deleted, and its id and who created it never change.  Every change
-- is also an audit row.
--
-- account_devices: which device (a human principal of schema 39) belongs to which person.  A device is attached to at most one account
-- (the principal id is the key); an account has any number of devices.  Attaching changes no request, plan or task: ownership is resolved
-- through this table when it is read, so attaching the existing devices makes their past requests the account's.  A device can be
-- detached (the row is deleted; the audit row remains); a row is never edited.
--
-- project_grants: what a person may do on a project (a repository id) that is not theirs.  Levels, each including the ones before:
-- read < edit < review < approve.  A grant can be raised, lowered and revoked; its project, person and who first granted it never change.
--
-- project_owners: an administrator's explicit assignment of a project's owner.  Without a row the owner is the account that made the
-- project's first request.  Reassigning is allowed; the audit trail keeps every assignment.
--
-- No row holds a token, a secret or the words of a request.
CREATE TABLE accounts (
    account_id TEXT PRIMARY KEY CHECK(length(account_id)=19 AND substr(account_id,1,3)='ac-' AND substr(account_id,4) NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK(length(name) BETWEEN 1 AND 40 AND name NOT GLOB '*[^A-Za-z0-9 ._-]*'),
    role TEXT NOT NULL CHECK(role IN ('operator','admin')),
    state TEXT NOT NULL CHECK(state IN ('active','disabled')),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER accounts_immutable_fields BEFORE UPDATE ON accounts
WHEN NEW.account_id IS NOT OLD.account_id OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER accounts_immutable_delete BEFORE DELETE ON accounts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE account_devices (
    principal_id TEXT PRIMARY KEY REFERENCES operator_principals(principal_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    attached_at TEXT NOT NULL,
    attached_by TEXT NOT NULL CHECK(length(attached_by) BETWEEN 1 AND 128)
);
CREATE INDEX account_devices_account_idx ON account_devices(account_id);
CREATE TRIGGER account_devices_immutable_update BEFORE UPDATE ON account_devices BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE project_grants (
    project_id TEXT NOT NULL CHECK(length(project_id) BETWEEN 1 AND 200),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    level TEXT NOT NULL CHECK(level IN ('read','edit','review','approve')),
    granted_at TEXT NOT NULL,
    granted_by TEXT NOT NULL CHECK(length(granted_by) BETWEEN 1 AND 128),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
    PRIMARY KEY(project_id, account_id)
);
CREATE INDEX project_grants_account_idx ON project_grants(account_id);
CREATE TRIGGER project_grants_immutable_fields BEFORE UPDATE ON project_grants
WHEN NEW.project_id IS NOT OLD.project_id OR NEW.account_id IS NOT OLD.account_id OR NEW.granted_at IS NOT OLD.granted_at OR NEW.granted_by IS NOT OLD.granted_by
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE project_owners (
    project_id TEXT PRIMARY KEY CHECK(length(project_id) BETWEEN 1 AND 200),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    assigned_at TEXT NOT NULL,
    assigned_by TEXT NOT NULL CHECK(length(assigned_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER project_owners_immutable_project BEFORE UPDATE ON project_owners
WHEN NEW.project_id IS NOT OLD.project_id
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_owners_immutable_delete BEFORE DELETE ON project_owners BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=46;
