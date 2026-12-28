-- Schema 77 (FC-32.3) lets a person attach files and pictures to a message in a work project, and adds the third kind of decision the controller asks a person: whether attachments the controller
-- cannot read itself may be read in the cloud.
--
-- decisions.source gains the value cloud_analysis.  A CHECK cannot be widened in place, so decisions is rebuilt exactly as schema 76 did: the rows are copied in their original order with every value
-- unchanged, and every trigger of the table is created again as schema 76 left it (decisions_no_update; decisions_no_delete and decision_events_no_delete with their purge guards from schema 74).  The
-- directory-grant trigger project_path_grants_decision_matches names decisions in its body, so it is dropped and created again too (unchanged).  decision_events and project_path_grants are not touched.
--
-- request_documents.media_type gains the word-processor type (.docx).  The same rebuild: every row is copied in its original order, the two indexes and the two triggers (the immutable fields; no delete of
-- an attached document) are created again exactly as schema 50 made them.  A document's text (text_digest, text_size, text_status, text_reason) works for a .docx exactly as it does for a PDF: the
-- text is read by a program in a sandbox with no network, stored like any other document file by its own digest, scanned and redacted like a text document.
--
-- project_instruction_documents: the files a person attached to a queued instruction.  A queued instruction can wait for a long time (a running request ahead of it, a paused project), so the files it holds
-- are not swept after 24 hours while it still waits; when it starts they are attached to its request, and when it is withdrawn they go back to the normal 24-hour sweep.  A row is written when the instruction is
-- queued and never changed; a document is held by at most one instruction.  Nothing deletes a row except the purge of its work project (migration 074's guard).  There is deliberately no foreign key to the
-- document row: the sweep removes a document that was never attached, and this record of what was held must not stop it.
--
-- Foreign-key enforcement is switched off for the rebuilds by the migration plan, and the migration verifies that no row was lost, gained or changed.  A fresh install and an upgrade both end with the same
-- objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
DROP TRIGGER decision_events_no_delete;
DROP TRIGGER project_path_grants_decision_matches;
CREATE TABLE decisions_v77 (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy','directory_access','cloud_analysis')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
);
INSERT INTO decisions_v77(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at)
  SELECT decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at FROM decisions ORDER BY rowid;
DROP TABLE decisions;
ALTER TABLE decisions_v77 RENAME TO decisions;
CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at);
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_path_grants_decision_matches BEFORE INSERT ON project_path_grants
WHEN NOT EXISTS (SELECT 1 FROM decisions d WHERE d.decision_id=NEW.decision_id AND d.work_project_id=NEW.work_project_id AND d.source='directory_access')
BEGIN SELECT RAISE(ABORT,'a directory grant needs the directory decision of the same work project'); END;

CREATE TABLE request_documents_v77 (
    document_id TEXT PRIMARY KEY CHECK(length(document_id)=20 AND substr(document_id,1,4)='doc-' AND substr(document_id,5) NOT GLOB '*[^0-9a-f]*'),
    digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 200),
    media_type TEXT NOT NULL CHECK(media_type IN ('text/plain','text/markdown','text/csv','application/json','application/pdf','image/png','image/jpeg','image/webp','image/gif','application/vnd.openxmlformats-officedocument.wordprocessingml.document')),
    size_bytes INTEGER NOT NULL CHECK(size_bytes BETWEEN 1 AND 10485760),
    uploader TEXT NOT NULL CHECK(length(uploader) BETWEEN 1 AND 128),
    uploaded_at TEXT NOT NULL,
    scan_status TEXT NOT NULL CHECK(scan_status IN ('clean','findings','not_scanned')),
    scan_summary TEXT NOT NULL CHECK(length(scan_summary) <= 1000),
    request_id TEXT CHECK(request_id IS NULL OR (length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*')),
    direction_id TEXT CHECK(direction_id IS NULL OR (length(direction_id)=20 AND substr(direction_id,1,4)='dir-' AND substr(direction_id,5) NOT GLOB '*[^0-9a-f]*')),
    attached_at TEXT,
    attached_by TEXT CHECK(attached_by IS NULL OR length(attached_by) BETWEEN 1 AND 128),
    sent_anyway INTEGER NOT NULL DEFAULT 0 CHECK(sent_anyway IN (0,1)),
    removed_at TEXT,
    removed_reason TEXT CHECK(removed_reason IS NULL OR length(removed_reason) BETWEEN 1 AND 200),
    text_digest TEXT CHECK(text_digest IS NULL OR (length(text_digest)=64 AND text_digest NOT GLOB '*[^0-9a-f]*')),
    text_size INTEGER CHECK(text_size IS NULL OR text_size BETWEEN 1 AND 2097152),
    text_status TEXT CHECK(text_status IS NULL OR text_status IN ('extracted','failed','unavailable')),
    text_reason TEXT CHECK(text_reason IS NULL OR length(text_reason) <= 200),
    CHECK((text_digest IS NULL) = (text_size IS NULL) AND (text_digest IS NULL) = (text_status IS NOT 'extracted')),
    CHECK((request_id IS NULL) = (attached_at IS NULL) AND (request_id IS NULL) = (attached_by IS NULL)),
    CHECK(direction_id IS NULL OR request_id IS NOT NULL),
    CHECK(sent_anyway=0 OR scan_status='findings'),
    CHECK((removed_at IS NULL) = (removed_reason IS NULL))
);
INSERT INTO request_documents_v77(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary,request_id,direction_id,attached_at,attached_by,sent_anyway,removed_at,removed_reason,text_digest,text_size,text_status,text_reason)
  SELECT document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary,request_id,direction_id,attached_at,attached_by,sent_anyway,removed_at,removed_reason,text_digest,text_size,text_status,text_reason FROM request_documents ORDER BY rowid;
DROP TABLE request_documents;
ALTER TABLE request_documents_v77 RENAME TO request_documents;
CREATE INDEX request_documents_request_idx ON request_documents(request_id, document_id);
CREATE INDEX request_documents_uploader_idx ON request_documents(uploader, uploaded_at);
CREATE TRIGGER request_documents_immutable_fields BEFORE UPDATE ON request_documents
WHEN NEW.document_id IS NOT OLD.document_id OR NEW.digest IS NOT OLD.digest OR NEW.name IS NOT OLD.name OR NEW.media_type IS NOT OLD.media_type
  OR NEW.size_bytes IS NOT OLD.size_bytes OR NEW.uploader IS NOT OLD.uploader OR NEW.uploaded_at IS NOT OLD.uploaded_at OR NEW.scan_status IS NOT OLD.scan_status
  OR NEW.scan_summary IS NOT OLD.scan_summary OR NEW.text_digest IS NOT OLD.text_digest OR NEW.text_size IS NOT OLD.text_size OR NEW.text_status IS NOT OLD.text_status
  OR NEW.text_reason IS NOT OLD.text_reason
  OR (OLD.request_id IS NOT NULL AND (NEW.request_id IS NOT OLD.request_id OR NEW.direction_id IS NOT OLD.direction_id OR NEW.attached_at IS NOT OLD.attached_at
      OR NEW.attached_by IS NOT OLD.attached_by OR NEW.sent_anyway IS NOT OLD.sent_anyway))
  OR (OLD.removed_at IS NOT NULL AND (NEW.removed_at IS NOT OLD.removed_at OR NEW.removed_reason IS NOT OLD.removed_reason))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER request_documents_no_delete_attached BEFORE DELETE ON request_documents WHEN OLD.request_id IS NOT NULL BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE project_instruction_documents (
    instruction_id TEXT NOT NULL REFERENCES project_instructions(instruction_id),
    document_id TEXT NOT NULL UNIQUE CHECK(length(document_id)=20 AND substr(document_id,1,4)='doc-' AND substr(document_id,5) NOT GLOB '*[^0-9a-f]*'),
    send_anyway INTEGER NOT NULL CHECK(send_anyway IN (0,1)),
    PRIMARY KEY(instruction_id, document_id)
);
CREATE TRIGGER project_instruction_documents_no_update BEFORE UPDATE ON project_instruction_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER project_instruction_documents_no_delete BEFORE DELETE ON project_instruction_documents
WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT i.work_project_id FROM project_instructions i WHERE i.instruction_id=OLD.instruction_id) AND p.finished_at IS NULL)
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 77;
