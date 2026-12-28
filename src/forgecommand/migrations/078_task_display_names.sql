-- Schema 78 (FC-33.2) gives every task a name a person can tell apart from its neighbors, enforced by the database, and an index that finds the newest thread message about a task.
--
-- tasks.display_name: the name shown wherever a task is named to a person (the thread, the Agent Map, the plan view, the Status page and the review page).  It is the plan step's title, or the first line
-- of its objective when there is no title, and it is made unique within one work project when the task is created: "Title", "Title (2)", "Title (3)", in creation order.  Names may repeat across work
-- projects, and a task that belongs to no work project keeps its plain name.  The column is nullable: a task written by something that does not know about it (an older release, a task of an environment
-- node) has none, and every reader falls back to the plan step's title, then the objective's first line.  The raw task id stays the identity everywhere; the name is presentation, never authority, and is always shown as text.
--
-- task_name_allocations: the database's own guarantee that two tasks of one work project never share a name.  tasks has no work-project column (a task reaches its project through its plan, the plan's request and
-- the request's link), so the claim on a name is a row keyed (work_project_id, display_name); the primary key refuses a second claim, and task_id is unique so a task claims one name.  A task is named inside the
-- transaction that creates it: the name is chosen, claimed here, and a conflict (which another writer could only cause between choosing and claiming) is retried with the next free number, a few times, before
-- the creation fails and rolls back whole.  A row is never changed, and is removed only by the purge of its work project (the guard of migration 074).  There is deliberately no foreign key: the row names
-- a task, not a project's identity, and must not stop a purge.
--
-- The backfill is done by the migration's verifier (database.py, _backfill_task_names_78) in the same transaction, with the same function a new task uses (task_names.py), in a total order: per work
-- project, (created_at, task_id).  The first task of a name keeps it and the later ones take " (2)", " (3)" and so on; every claim is written to task_name_allocations.  Nothing else in the table is touched.
--
-- project_messages_task_ref_idx finds the newest thread message that names a task (refs.task), which the Status page links to; it indexes the task reference of every message (the lookup is one indexed range
-- per task).  It can be rebuilt from the rows it covers.
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these objects.  Were it to read this file's database, it would
-- ignore the column (a nullable column no older statement names) and the table, and would show a task by its plan step's title or its objective as it always did; a task it created would have no name, which
-- the fallback above covers.  A fresh install and an upgrade both end with the same objects.
ALTER TABLE tasks ADD COLUMN display_name TEXT CHECK(display_name IS NULL OR length(display_name) BETWEEN 1 AND 200);
CREATE TABLE task_name_allocations (
    work_project_id TEXT NOT NULL CHECK(length(work_project_id) BETWEEN 1 AND 64),
    display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 200),
    task_id TEXT NOT NULL UNIQUE CHECK(length(task_id) BETWEEN 1 AND 200),
    PRIMARY KEY (work_project_id, display_name)
);
CREATE TRIGGER task_name_allocations_no_update BEFORE UPDATE ON task_name_allocations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER task_name_allocations_no_delete BEFORE DELETE ON task_name_allocations WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE INDEX project_messages_task_ref_idx ON project_messages(json_extract(refs_json,'$.task'), work_project_id, seq);
PRAGMA user_version = 78;
