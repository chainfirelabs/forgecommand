-- Schema 73 (FC-31.2, D-090) adds work_project_holds, the append-only ledger of a person's pause on a whole work project: the one new controller-level dispatch control behind the Pause and Resume
-- actions of a project.  While a work project is paused, no step of any task that belongs to it (through its requests and their plans) gets a new attempt, and none of its queued instructions starts.
-- What is already running finishes its current step: no worker adapter can pause a running agent, so the controller does not pretend to.
--
-- A work project is paused when its newest event (the highest event_id) is a HOLD; a RELEASE ends the pause.  The ledger is never edited: a second pause or a resume is a new row, so the whole history of
-- who paused and who resumed a project, when and why, stays on record (the triggers below refuse UPDATE and DELETE).
--   kind    HOLD or RELEASE.
--   reason  the person's words, at most 500 characters; may be empty.
--   actor   the signed-in principal that sent the intent; intent_id is the audited intent that wrote the row (work_project.pause or work_project.resume).
-- The ledger is independent of task_hold_events (schema 65): resuming a project never lifts a person's hold on one task, and releasing a task hold (or confirming a corrected plan) never lifts a pause on the
-- project.  Ending and continuing a project change work_projects.state (an existing column) and write a STATE event; they need no table.  The pause is a controller dispatch control and nothing else: it grants
-- no access and is independent of the emergency stop, pause and drain.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and rolling back means
-- restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE work_project_holds (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    kind TEXT NOT NULL CHECK(kind IN ('HOLD','RELEASE')),
    reason TEXT NOT NULL CHECK(length(reason) <= 500),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX work_project_holds_project_idx ON work_project_holds(work_project_id, event_id);
CREATE TRIGGER work_project_holds_no_update BEFORE UPDATE ON work_project_holds BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER work_project_holds_no_delete BEFORE DELETE ON work_project_holds BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 73;
