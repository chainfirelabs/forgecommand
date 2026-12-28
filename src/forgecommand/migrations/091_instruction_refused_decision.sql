-- Schema 91 (POSTM2-P12-04 part 2) lets the controller ask a person what to do when a queued instruction is refused for good and later instructions are waiting behind it.
--
-- decisions.source gains the value instruction_refused.  A CHECK cannot be widened in place, so decisions is rebuilt exactly as schemas 76 and 77 did: the rows are copied in their original order with
-- every value unchanged, and every trigger of the table is created again as schema 90 left it (decisions_no_update; decisions_no_delete and decision_events_no_delete with their purge guards).  The
-- directory-grant trigger project_path_grants_decision_matches names decisions in its body, so it is dropped and created again too (unchanged).  decision_events and project_path_grants are not touched.
-- No other table changes: the hold is the pending decision itself, and the instruction states and reason codes stay as they are.
--
-- Foreign-key enforcement is switched off for the rebuild by the migration plan, and the migration verifies that no row was lost, gained or changed.  A fresh install and an upgrade both end with the same
-- objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
DROP TRIGGER decision_events_no_delete;
DROP TRIGGER project_path_grants_decision_matches;
CREATE TABLE decisions_v91 (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy','directory_access','cloud_analysis','instruction_refused')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
);
INSERT INTO decisions_v91(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at)
  SELECT decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at FROM decisions ORDER BY rowid;
DROP TABLE decisions;
ALTER TABLE decisions_v91 RENAME TO decisions;
CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at);
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_path_grants_decision_matches BEFORE INSERT ON project_path_grants
WHEN NOT EXISTS (SELECT 1 FROM decisions d WHERE d.decision_id=NEW.decision_id AND d.work_project_id=NEW.work_project_id AND d.source='directory_access')
BEGIN SELECT RAISE(ABORT,'a directory grant needs the directory decision of the same work project'); END;
PRAGMA user_version = 91;
