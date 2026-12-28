-- Schema 65 (FC-22.3) adds task_hold_events, the append-only ledger of a person's holds on a task: the one new controller-level dispatch control behind the Hold and Release actions of the Agent Map.
-- A hold means "no further step of this task starts".  No worker adapter can pause a running agent, so the controller does not pretend to: it refuses to start the next attempt, and the person may
-- also choose to interrupt the step that is running now (the existing interrupt, which cancels the attempt and keeps its partial work).
--
-- A task is held when its newest event (the highest event_id) is a HOLD; a RELEASE ends the hold.  The ledger is never edited: a second hold or a release is a new row, so the whole history of who
-- held and who released a task, when, in which mode and why, stays on record (the triggers below refuse UPDATE and DELETE).  A task that ends (accepted, canceled or failed) keeps its rows as history
-- and is no longer reported as held.
--   kind    HOLD or RELEASE.
--   mode    FINISH_STEP (let the running step finish; nothing further starts) or INTERRUPT (cancel the running step, keep partial work; the task is queued again and stays held).  Set on a HOLD only.
--   reason  the person's words, at most 500 characters; optional.
--   actor   the signed-in principal that sent the intent; intent_id is the audited intent that wrote the row (task.hold or task.release_hold).
-- The hold is a controller dispatch control and nothing else: it grants no access, it is independent of the emergency stop, pause and drain, and only a person (never an automation principal)
-- may release it.  The dispatch funnel in the controller reads this table (create_attempt and the queue selection); it is never a worker or a model that decides whether a held task starts.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).  A database backup carries the ledger; a settings export does not.
CREATE TABLE task_hold_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    kind TEXT NOT NULL CHECK(kind IN ('HOLD','RELEASE')),
    mode TEXT CHECK((kind='HOLD' AND mode IS NOT NULL AND mode IN ('FINISH_STEP','INTERRUPT')) OR (kind='RELEASE' AND mode IS NULL)),
    reason TEXT NOT NULL CHECK(length(reason) <= 500),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE INDEX task_hold_events_task_idx ON task_hold_events(task_id, event_id);
CREATE TRIGGER task_hold_events_immutable_update BEFORE UPDATE ON task_hold_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER task_hold_events_immutable_delete BEFORE DELETE ON task_hold_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=65;
