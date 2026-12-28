-- Schema 54 (D-027, D-028, D-041, Stage 17b.3a) moves the policies, the retry rules and the capacity pools into the controller and adds repository groups.
-- Nothing here is used until it is: a fresh install and an upgrade end with every new table empty.  The controller imports the shipped or live policy, retry and capacity
-- files once, as version 1 of each document, the first time it starts (audited); nothing is widened, and nothing is inferred from anything else.
--
-- policy_document_versions: the controller's three policy documents, versioned.  doc_key is 'policies' (profiles, the operating-profile catalog, the check catalog and the
-- review policies), 'retry' (the retry rules) or 'capacity' (the capacity pools).  Every change appends one immutable row holding the whole document, its digest, the version it
-- was based on, how it arrived, who changed it, when and why.  The current document is the row with the highest version of its key.  A row is never edited or deleted.  A document
-- is stored only after it passed the same validation the controller applies when it uses it (the first-start import is the one exception: it stores the file as it is, so an
-- upgrade changes nothing, and each profile that cannot be used is refused where it is used, as before).  No row holds a secret.
--
-- repository_profile_assignments: which policy profile a repository uses, as a versioned record per repository.  The newest row of a repository wins and the registry projection
-- (repositories.policy_profile) uses it; repositories.json is never rewritten.  via_group names the group an administrator chose the repositories through, for traceability only:
-- a group gives its members nothing, and a repository added to the group later is not assigned anything.
--
-- repository_group_events: a group is a named set of registered repositories that administrators define.  Creating, renaming and deleting it, and adding or removing a member, are
-- each one appended row; the newest event of a repository in a group wins, and members count only after the group's newest CREATED event.  A group grants nobody anything.
--
-- repository_group_actions: what an administrator applied to the members a group had at that moment (sharing, cloud access, a policy profile) and which repositories received it,
-- so that a repository added later can be told which of the earlier actions it did not receive.  group_created_event is the CREATED event of the group it was applied to, so a group
-- that is deleted and created again under the same id starts without the earlier group's history.  Nothing is applied again automatically.
--
-- capacity_policy_activations is rebuilt once so that a change made in the controller can be recorded with its own source ('controller'); every row is copied unchanged (the
-- migration verifies this) and the table keeps its two immutable-row triggers.  The rebuild leaves the automatic-numbering table (sqlite_sequence) exactly as it was.
CREATE TABLE policy_document_versions (
    doc_key TEXT NOT NULL CHECK(doc_key IN ('policies','retry','capacity')),
    version INTEGER NOT NULL CHECK(version >= 1),
    document_json TEXT NOT NULL CHECK(json_valid(document_json) AND length(CAST(document_json AS BLOB)) BETWEEN 2 AND 65536),
    document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    source TEXT NOT NULL CHECK(source IN ('first-start','import','workstation','admin-page')),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300),
    PRIMARY KEY(doc_key, version)
);
CREATE TRIGGER policy_document_versions_immutable_update BEFORE UPDATE ON policy_document_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER policy_document_versions_immutable_delete BEFORE DELETE ON policy_document_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE repository_profile_assignments (
    assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    version INTEGER NOT NULL CHECK(version >= 1),
    profile TEXT NOT NULL CHECK(length(profile) BETWEEN 1 AND 63),
    was_profile TEXT CHECK(was_profile IS NULL OR length(was_profile) BETWEEN 1 AND 63),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    policies_version INTEGER NOT NULL CHECK(policies_version >= 0),
    via_group TEXT CHECK(via_group IS NULL OR (length(via_group) BETWEEN 1 AND 48 AND substr(via_group,1,1) GLOB '[a-z]' AND via_group NOT GLOB '*[^a-z0-9-]*')),
    assigned_at TEXT NOT NULL,
    assigned_by TEXT NOT NULL CHECK(length(assigned_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300),
    UNIQUE(repository_id, version)
);
CREATE TRIGGER repository_profile_assignments_immutable_update BEFORE UPDATE ON repository_profile_assignments BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER repository_profile_assignments_immutable_delete BEFORE DELETE ON repository_profile_assignments BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE repository_group_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL CHECK(length(group_id) BETWEEN 1 AND 48 AND substr(group_id,1,1) GLOB '[a-z]' AND group_id NOT GLOB '*[^a-z0-9-]*'),
    event_type TEXT NOT NULL CHECK(event_type IN ('CREATED','RENAMED','DELETED','MEMBER_ADDED','MEMBER_REMOVED')),
    repository_id TEXT CHECK(repository_id IS NULL OR length(repository_id) BETWEEN 1 AND 200),
    label TEXT CHECK(label IS NULL OR length(label) BETWEEN 1 AND 80),
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    CHECK((event_type IN ('MEMBER_ADDED','MEMBER_REMOVED')) = (repository_id IS NOT NULL)),
    CHECK((event_type IN ('CREATED','RENAMED')) = (label IS NOT NULL))
);
CREATE INDEX repository_group_events_group_idx ON repository_group_events(group_id, event_id);
CREATE INDEX repository_group_events_repository_idx ON repository_group_events(repository_id, event_id);
CREATE TRIGGER repository_group_events_immutable_update BEFORE UPDATE ON repository_group_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER repository_group_events_immutable_delete BEFORE DELETE ON repository_group_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE repository_group_actions (
    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL CHECK(length(group_id) BETWEEN 1 AND 48 AND substr(group_id,1,1) GLOB '[a-z]' AND group_id NOT GLOB '*[^a-z0-9-]*'),
    group_created_event INTEGER NOT NULL CHECK(group_created_event >= 1),
    action_type TEXT NOT NULL CHECK(action_type IN ('SHARE_GRANTED','SHARE_REVOKED','CLOUD_GRANTED','CLOUD_REVOKED','PROFILE_ASSIGNED')),
    detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND length(detail_json) <= 1000),
    members_json TEXT NOT NULL CHECK(json_valid(members_json) AND length(members_json) BETWEEN 2 AND 65536),
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128)
);
CREATE INDEX repository_group_actions_group_idx ON repository_group_actions(group_id, action_id);
CREATE TRIGGER repository_group_actions_immutable_update BEFORE UPDATE ON repository_group_actions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER repository_group_actions_immutable_delete BEFORE DELETE ON repository_group_actions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TEMP TABLE _schema54_sequences AS SELECT rowid AS position,name,seq FROM sqlite_sequence;
CREATE TABLE capacity_policy_activations_v54 (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_digest TEXT NOT NULL CHECK(policy_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_digest)=64),
    state TEXT NOT NULL CHECK(state IN ('VALID','INVALID')),
    payload_json TEXT CHECK(payload_json IS NULL OR (json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536)),
    source TEXT NOT NULL CHECK(source IN ('file','builtin-default','controller')),
    reason TEXT NOT NULL,
    activated_at TEXT NOT NULL,
    activated_by TEXT NOT NULL,
    CHECK((state='VALID')=(payload_json IS NOT NULL))
);
INSERT INTO capacity_policy_activations_v54(sequence_id,policy_digest,state,payload_json,source,reason,activated_at,activated_by)
  SELECT sequence_id,policy_digest,state,payload_json,source,reason,activated_at,activated_by FROM capacity_policy_activations ORDER BY sequence_id;
DROP TABLE capacity_policy_activations;
ALTER TABLE capacity_policy_activations_v54 RENAME TO capacity_policy_activations;
CREATE INDEX capacity_policy_activations_latest_idx ON capacity_policy_activations(sequence_id);
CREATE TRIGGER capacity_policy_activations_immutable_update BEFORE UPDATE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER capacity_policy_activations_immutable_delete BEFORE DELETE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence(name,seq) SELECT name,seq FROM _schema54_sequences ORDER BY position;
DROP TABLE _schema54_sequences;
PRAGMA user_version=54;
