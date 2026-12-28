-- Schema 75 (FC-32.1b, D-093) records what a work project was started on, and lets a person keep personal sidebar folders.
--
-- The subject of a work project (shared contract C1).  work_projects gains three nullable columns that say what the project's first request was about:
--   subject_kind        repository (an existing repository), group (a repository group) or new (a new project); empty when it is not recorded.
--   subject_ref         the repository id, the group id, or the new project's name.  Empty exactly when subject_kind is empty.
--   subject_group_event for a group, the id of the group's CREATED event: a group deleted and made again is a different group, so the project stops following it.  Empty for every other kind.
-- The columns are set once: empty to a value is allowed (when the first request is known, or when an older project is filled in from its earliest readable request), and any later change is refused
-- by a trigger.  A project whose earliest request cannot be read keeps them empty ("not recorded"); the controller never guesses a subject.  A subject is a record, not authority: it grants nothing, and
-- whoever may read the project still cannot read a group they may not see (the reads answer "A repository group" for them, with no id, label or member).  ALTER TABLE ADD COLUMN only: no table is
-- rebuilt, every existing row keeps its values, and the existing triggers are untouched.
--
-- Personal sidebar folders.  ui_layouts (schema 64) only allowed the page agent-map; a person's folders are one more page of the same table (page sidebar-folders, project_id empty), saved through the
-- same intents.  Widening a CHECK needs the table rebuilt: the rows are copied in their original order with every value unchanged (so the saved Agent Map layouts are byte-identical), the table has
-- no foreign key, index or trigger of its own beyond its primary key, and the rebuilt table has the same columns, the same other checks and the same primary key.
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a
-- schema it does not know).
ALTER TABLE work_projects ADD COLUMN subject_kind TEXT CHECK(subject_kind IS NULL OR subject_kind IN ('repository','group','new'));
ALTER TABLE work_projects ADD COLUMN subject_ref TEXT CHECK((subject_kind IS NULL AND subject_ref IS NULL) OR (subject_kind IS NOT NULL AND subject_ref IS NOT NULL AND length(subject_ref) BETWEEN 1 AND 200));
ALTER TABLE work_projects ADD COLUMN subject_group_event INTEGER CHECK((COALESCE(subject_kind,'')='group' AND subject_group_event IS NOT NULL AND subject_group_event >= 1) OR (COALESCE(subject_kind,'')<>'group' AND subject_group_event IS NULL));
CREATE TRIGGER work_projects_subject_once BEFORE UPDATE ON work_projects
WHEN OLD.subject_kind IS NOT NULL AND (NEW.subject_kind IS NOT OLD.subject_kind OR NEW.subject_ref IS NOT OLD.subject_ref OR NEW.subject_group_event IS NOT OLD.subject_group_event)
BEGIN SELECT RAISE(ABORT,'the subject of a work project is set once and never changes'); END;

CREATE TABLE ui_layouts_v75 (
    owner_id TEXT NOT NULL CHECK(length(owner_id) BETWEEN 1 AND 200),
    project_id TEXT NOT NULL CHECK(length(project_id) <= 200),
    page TEXT NOT NULL CHECK(page IN ('agent-map','sidebar-folders')),
    layout_json TEXT NOT NULL CHECK(json_valid(layout_json) AND json_type(layout_json)='object' AND length(CAST(layout_json AS BLOB)) <= 65536),
    version INTEGER NOT NULL CHECK(version >= 1),
    updated_at TEXT NOT NULL CHECK(length(updated_at) BETWEEN 10 AND 40),
    PRIMARY KEY (owner_id, project_id, page)
);
INSERT INTO ui_layouts_v75(owner_id,project_id,page,layout_json,version,updated_at) SELECT owner_id,project_id,page,layout_json,version,updated_at FROM ui_layouts ORDER BY rowid;
DROP TABLE ui_layouts;
ALTER TABLE ui_layouts_v75 RENAME TO ui_layouts;
PRAGMA user_version = 75;
