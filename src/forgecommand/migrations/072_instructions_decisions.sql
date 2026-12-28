-- Schema 72 (FC-30, D-085) adds, to the work projects of schema 71: queued instructions, decisions, and a person's own preferences.  Nothing here starts work by itself; every start, answer and change still
-- goes through an intent, and a role in a work project never widens what the repository rules allow.
--
-- project_instructions: what a person asked to have done next in a work project, in order (position counts from 1 for each project).  The row never changes; its state is the newest row of
-- project_instruction_events (QUEUED, STARTED with the request it became, APPLIED when that request reached an end state, WITHDRAWN).  principal_id is who will act when it starts, and is_local says whether
-- that was the workstation; the start is judged again at that moment, like any request.  reason_code is one of a closed set: for WITHDRAWN withdrawn (a person took it back), access_lost,
-- project_inactive or refused; for APPLIED the end state of the request, in lower case.
-- decisions: a question the controller is waiting on a person for, mirrored from where it really lives (a plan waiting for confirmation, the planner's clarification questions, a live agent's
-- question; the values rejection and policy are for later packages).  source_ref is the id in that place and is unique with source.  blocks_json lists the tasks it holds up, recommended_json and
-- alternative_json are {label, action} or null, and allows_text says whether a person may answer in words.  The row never changes; decision_events is its history (PENDING, ANSWERED, APPLIED,
-- SUPERSEDED when it was settled somewhere else, EXPIRED).  An answer is written only after the action it chose succeeded.
-- account_preferences: one value for each person (account id, or principal id when there is no account) and key.  The only key is work.submit_default (queue or steer); version counts the changes.
--
-- A fresh install and an upgrade both end with the same tables.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE project_instructions (
    instruction_id TEXT PRIMARY KEY CHECK(length(instruction_id)=19 AND substr(instruction_id,1,3)='in-' AND substr(instruction_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    author_id TEXT NOT NULL CHECK(length(author_id) BETWEEN 1 AND 200),
    principal_id TEXT NOT NULL CHECK(length(principal_id) BETWEEN 1 AND 200),
    is_local INTEGER NOT NULL CHECK(is_local IN (0,1)),
    text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 20000),
    position INTEGER NOT NULL CHECK(position >= 1),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(work_project_id, position)
);
CREATE TRIGGER project_instructions_no_update BEFORE UPDATE ON project_instructions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_instructions_no_delete BEFORE DELETE ON project_instructions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE project_instruction_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    instruction_id TEXT NOT NULL REFERENCES project_instructions(instruction_id),
    state TEXT NOT NULL CHECK(state IN ('QUEUED','STARTED','APPLIED','WITHDRAWN')),
    reason_code TEXT CHECK(reason_code IS NULL OR reason_code IN ('withdrawn','access_lost','project_inactive','refused','answered','approved','published','cancelled','failed','expired')),
    request_id TEXT CHECK(request_id IS NULL OR (length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    CHECK((state IN ('QUEUED','STARTED')) = (reason_code IS NULL)),
    CHECK((state='STARTED') = (request_id IS NOT NULL) OR state='APPLIED'),
    CHECK(state<>'WITHDRAWN' OR reason_code IN ('withdrawn','access_lost','project_inactive','refused')),
    CHECK(state<>'APPLIED' OR reason_code IN ('answered','approved','published','cancelled','failed','expired'))
);
CREATE INDEX project_instruction_events_instruction_idx ON project_instruction_events(instruction_id, event_id);
CREATE TRIGGER project_instruction_events_no_update BEFORE UPDATE ON project_instruction_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_instruction_events_no_delete BEFORE DELETE ON project_instruction_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE decisions (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
);
CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at);
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE decision_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id TEXT NOT NULL REFERENCES decisions(decision_id),
    state TEXT NOT NULL CHECK(state IN ('PENDING','ANSWERED','APPLIED','SUPERSEDED','EXPIRED')),
    choice TEXT CHECK(choice IS NULL OR choice IN ('recommended','alternative','other')),
    answer_text TEXT CHECK(answer_text IS NULL OR length(answer_text) BETWEEN 1 AND 20000),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    CHECK((state IN ('ANSWERED','APPLIED')) = (choice IS NOT NULL))
);
CREATE INDEX decision_events_decision_idx ON decision_events(decision_id, event_id);
CREATE TRIGGER decision_events_no_update BEFORE UPDATE ON decision_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE account_preferences (
    member_id TEXT NOT NULL CHECK(length(member_id) BETWEEN 1 AND 200),
    key TEXT NOT NULL CHECK(key IN ('work.submit_default')),
    value TEXT NOT NULL CHECK(value IN ('queue','steer')),
    version INTEGER NOT NULL CHECK(version >= 1),
    updated_at TEXT NOT NULL CHECK(length(updated_at) BETWEEN 10 AND 40),
    PRIMARY KEY(member_id, key)
);
CREATE TRIGGER account_preferences_no_delete BEFORE DELETE ON account_preferences BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 72;
