-- Schema 71 (FC-30, D-085) adds work projects: the conversation workspace that Work requests belong to.  A work project is not a repository; nothing that already exists in the code, the policies or the
-- grants under the word "project" (a repository) is renamed.  Request files stay where they are (JSON on disk); these tables only link them to a work project and keep the conversation.
--
-- work_projects: one row for each work project (id pj- plus 16 hex).  name is 1 to 120 characters and may be renamed; state is ACTIVE, COMPLETED, ENDED, ARCHIVED or DELETED (this package only creates ACTIVE
-- ones); owner_id is the member id of the person who owns it (an account id, or the principal id when there is no account).  last_activity_at is the time of the newest message and is the one column besides name, state and the close times that changes as the project is used.  The id, the owner and the creation time never change, and no row is deleted.
-- work_project_events: append-only history of work_projects (CREATED, RENAMED, STATE); every change to a work_projects row writes one in the same transaction.
-- work_project_members and work_project_member_events: who may see and act in a work project, as a role (viewer, collaborator or owner), with an append-only history.  Exactly one owner row exists for a
-- project and it names work_projects.owner_id; it can be neither changed nor removed.  A role only narrows what the repository rules already allow; it never adds repository access.
-- work_project_repositories: append-only LINKED and UNLINKED events.  The current links are the repositories whose newest event is LINKED.  A link is a record; it does not by itself let anything run.
-- work_project_requests: which work project each request file belongs to (immutable).  work_project_plans: which objective plans (and so which tasks) belong to which request and project, filled when a plan
-- is confirmed so that task events can be placed.
-- project_messages: the conversation of a work project, append-only and immutable.  seq counts from 1 for each project and is assigned in the writing transaction.  source_event makes a projection
-- idempotent.  body is kept whole; only the entry points limit its length.
-- project_projector_cursors: how far the projector has read each source.
--
-- A fresh install and an upgrade both end with the same tables.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and rolling
-- back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE work_projects (
    work_project_id TEXT PRIMARY KEY CHECK(length(work_project_id)=19 AND substr(work_project_id,1,3)='pj-' AND substr(work_project_id,4) NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
    owner_id TEXT NOT NULL CHECK(length(owner_id) BETWEEN 1 AND 200),
    state TEXT NOT NULL CHECK(state IN ('ACTIVE','COMPLETED','ENDED','ARCHIVED','DELETED')),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    last_activity_at TEXT NOT NULL CHECK(length(last_activity_at) BETWEEN 10 AND 40),
    closed_at TEXT CHECK(closed_at IS NULL OR length(closed_at) BETWEEN 10 AND 40),
    deleted_at TEXT CHECK(deleted_at IS NULL OR length(deleted_at) BETWEEN 10 AND 40),
    retention_days INTEGER NOT NULL DEFAULT 90 CHECK(retention_days BETWEEN 1 AND 3650)
);
CREATE INDEX work_projects_owner_idx ON work_projects(owner_id);
CREATE INDEX work_projects_activity_idx ON work_projects(last_activity_at, work_project_id);
CREATE TRIGGER work_projects_identity BEFORE UPDATE ON work_projects
WHEN NEW.work_project_id IS NOT OLD.work_project_id OR NEW.owner_id IS NOT OLD.owner_id OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_projects_no_delete BEFORE DELETE ON work_projects BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE work_project_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    kind TEXT NOT NULL CHECK(kind IN ('CREATED','RENAMED','STATE')),
    detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND json_type(detail_json)='object' AND length(CAST(detail_json AS BLOB)) <= 8192),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX work_project_events_project_idx ON work_project_events(work_project_id, event_id);
CREATE TRIGGER work_project_events_no_update BEFORE UPDATE ON work_project_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_events_no_delete BEFORE DELETE ON work_project_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE work_project_members (
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    member_id TEXT NOT NULL CHECK(length(member_id) BETWEEN 1 AND 200),
    role TEXT NOT NULL CHECK(role IN ('viewer','collaborator','owner')),
    granted_by TEXT NOT NULL CHECK(length(granted_by) BETWEEN 1 AND 200),
    granted_at TEXT NOT NULL CHECK(length(granted_at) BETWEEN 10 AND 40),
    PRIMARY KEY(work_project_id, member_id)
);
CREATE UNIQUE INDEX work_project_members_one_owner_idx ON work_project_members(work_project_id) WHERE role='owner';
CREATE INDEX work_project_members_member_idx ON work_project_members(member_id, work_project_id);
CREATE TRIGGER work_project_members_owner_row BEFORE INSERT ON work_project_members
WHEN (NEW.role='owner') IS NOT (NEW.member_id IS (SELECT owner_id FROM work_projects WHERE work_project_id=NEW.work_project_id))
BEGIN SELECT RAISE(ABORT,'the owner row names the project owner and nobody else'); END;
CREATE TRIGGER work_project_members_owner_fixed BEFORE UPDATE ON work_project_members
WHEN OLD.role='owner' OR NEW.role='owner' OR NEW.work_project_id IS NOT OLD.work_project_id OR NEW.member_id IS NOT OLD.member_id
BEGIN SELECT RAISE(ABORT,'the owner row cannot be changed'); END;
CREATE TRIGGER work_project_members_owner_kept BEFORE DELETE ON work_project_members WHEN OLD.role='owner'
BEGIN SELECT RAISE(ABORT,'the owner row cannot be removed'); END;
CREATE TABLE work_project_member_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    member_id TEXT NOT NULL CHECK(length(member_id) BETWEEN 1 AND 200),
    kind TEXT NOT NULL CHECK(kind IN ('GRANTED','CHANGED','REMOVED')),
    role TEXT CHECK(role IS NULL OR role IN ('viewer','collaborator','owner')),
    previous_role TEXT CHECK(previous_role IS NULL OR previous_role IN ('viewer','collaborator','owner')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    CHECK((kind='REMOVED') = (role IS NULL))
);
CREATE INDEX work_project_member_events_project_idx ON work_project_member_events(work_project_id, event_id);
CREATE TRIGGER work_project_member_events_no_update BEFORE UPDATE ON work_project_member_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_member_events_no_delete BEFORE DELETE ON work_project_member_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE work_project_repositories (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    kind TEXT NOT NULL CHECK(kind IN ('LINKED','UNLINKED')),
    source TEXT NOT NULL CHECK(source IN ('selected','request','backfill')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX work_project_repositories_project_idx ON work_project_repositories(work_project_id, repository_id, event_id);
CREATE TRIGGER work_project_repositories_no_update BEFORE UPDATE ON work_project_repositories BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_repositories_no_delete BEFORE DELETE ON work_project_repositories BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE work_project_requests (
    request_id TEXT PRIMARY KEY CHECK(length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    linked_at TEXT NOT NULL CHECK(length(linked_at) BETWEEN 10 AND 40),
    source TEXT NOT NULL CHECK(source IN ('submit','backfill'))
);
CREATE INDEX work_project_requests_project_idx ON work_project_requests(work_project_id, linked_at);
CREATE TRIGGER work_project_requests_no_update BEFORE UPDATE ON work_project_requests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_requests_no_delete BEFORE DELETE ON work_project_requests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE work_project_plans (
    plan_id TEXT PRIMARY KEY CHECK(length(plan_id) BETWEEN 1 AND 200),
    request_id TEXT NOT NULL REFERENCES work_project_requests(request_id),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    recorded_at TEXT NOT NULL CHECK(length(recorded_at) BETWEEN 10 AND 40)
);
CREATE INDEX work_project_plans_request_idx ON work_project_plans(request_id);
CREATE TRIGGER work_project_plans_no_update BEFORE UPDATE ON work_project_plans BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_plans_no_delete BEFORE DELETE ON work_project_plans BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE project_messages (
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    seq INTEGER NOT NULL CHECK(seq >= 1),
    message_id TEXT NOT NULL UNIQUE CHECK(length(message_id)=18 AND substr(message_id,1,2)='m-' AND substr(message_id,3) NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('operator','controller','controller_explained','decision','decision_answer','event')),
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 220),
    model_text INTEGER NOT NULL CHECK(model_text IN (0,1)),
    body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 100000),
    refs_json TEXT NOT NULL CHECK(json_valid(refs_json) AND json_type(refs_json)='object' AND length(CAST(refs_json AS BLOB)) <= 4096),
    source_event TEXT NOT NULL CHECK(length(source_event) BETWEEN 1 AND 200),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    PRIMARY KEY(work_project_id, seq),
    UNIQUE(work_project_id, source_event)
);
CREATE TRIGGER project_messages_no_update BEFORE UPDATE ON project_messages BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_messages_no_delete BEFORE DELETE ON project_messages BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE project_projector_cursors (
    source TEXT PRIMARY KEY CHECK(length(source) BETWEEN 1 AND 64),
    position INTEGER NOT NULL CHECK(position >= 0),
    updated_at TEXT NOT NULL CHECK(length(updated_at) BETWEEN 10 AND 40)
);
PRAGMA user_version = 71;
