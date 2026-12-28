-- Schema 55 (D-041, D-042, Stage 17b.3b) records work across a repository group's repositories and the one decision for the whole set, and lets a step that depends on an
-- approved step build on the approved change while ForgeCommand is in SHADOW mode.  Nothing here is used until it is: a fresh install and an upgrade end with every new table
-- empty and the new column empty.
--
-- dependencies.approved_sha: the candidate commit of the step a person approved, written in the same transaction as the approval, so that in SHADOW mode (where an approval is an
-- audit record only and the step never becomes ACCEPTED) a step that depends on it can start from that commit.  It never changes a step's state and is ignored outside SHADOW mode.
-- The controller still checks, when it uses the value, that the approval it came from is the step's current one.
--
-- work_sets: one row per request for work across a group.  members_json is the snapshot taken at submission (the group's current members then, sorted, with the base commit each
-- was planned against); group_created_event is the CREATED event of the group at that moment, so a group deleted and created again under the same id is a different group.  A
-- repository added to the group later is never part of the set.  planner_cloud records whether the plan was made by a connection that is not on this machine.  Immutable.
--
-- work_set_members: the objective plan a member of the set is working from.  Append-only: a member that is planned again gets a new version, and the newest version of a member is
-- the one in force.  A member of the snapshot that has no steps has no row.
--
-- change_set_decisions: the person's decision on the whole set, bound to the digest of the exact state they reviewed.  round counts the rejections so far plus one.  A decision is recorded
-- once for each exact state (digest): a member planned again after an approval is a new state and can be approved again.  Immutable.
CREATE TABLE work_sets (
    set_id TEXT PRIMARY KEY CHECK(length(set_id)=20 AND substr(set_id,1,4)='set-' AND substr(set_id,5) NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT NOT NULL UNIQUE CHECK(length(request_id) BETWEEN 4 AND 64),
    group_id TEXT NOT NULL CHECK(length(group_id) BETWEEN 1 AND 48 AND substr(group_id,1,1) GLOB '[a-z]' AND group_id NOT GLOB '*[^a-z0-9-]*'),
    group_created_event INTEGER NOT NULL CHECK(group_created_event >= 1),
    members_json TEXT NOT NULL CHECK(json_valid(members_json) AND length(CAST(members_json AS BLOB)) BETWEEN 2 AND 65536),
    planner_cloud INTEGER NOT NULL CHECK(planner_cloud IN (0,1)),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128)
);
CREATE TRIGGER work_sets_immutable_update BEFORE UPDATE ON work_sets BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_sets_immutable_delete BEFORE DELETE ON work_sets BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE work_set_members (
    set_id TEXT NOT NULL REFERENCES work_sets(set_id),
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    version INTEGER NOT NULL CHECK(version >= 1),
    objective_plan_id TEXT NOT NULL UNIQUE REFERENCES objective_plans(plan_id),
    base_sha TEXT NOT NULL CHECK(length(base_sha) IN (40,64) AND base_sha NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL,
    PRIMARY KEY(set_id, repository_id, version)
);
CREATE TRIGGER work_set_members_immutable_update BEFORE UPDATE ON work_set_members BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_set_members_immutable_delete BEFORE DELETE ON work_set_members BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE change_set_decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    set_id TEXT NOT NULL REFERENCES work_sets(set_id),
    round INTEGER NOT NULL CHECK(round >= 1),
    decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
    set_digest TEXT NOT NULL CHECK(length(set_digest)=64 AND set_digest NOT GLOB '*[^0-9a-f]*'),
    rollout_mode TEXT NOT NULL CHECK(length(rollout_mode) BETWEEN 1 AND 32),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) <= 1000),
    occurred_at TEXT NOT NULL,
    UNIQUE(set_id, set_digest, decision)
);
CREATE INDEX change_set_decisions_set_idx ON change_set_decisions(set_id, decision_id);
CREATE TRIGGER change_set_decisions_immutable_update BEFORE UPDATE ON change_set_decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER change_set_decisions_immutable_delete BEFORE DELETE ON change_set_decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

ALTER TABLE dependencies ADD COLUMN approved_sha TEXT CHECK(approved_sha IS NULL OR (length(approved_sha) IN (40,64) AND approved_sha NOT GLOB '*[^0-9a-f]*'));
PRAGMA user_version=55;
