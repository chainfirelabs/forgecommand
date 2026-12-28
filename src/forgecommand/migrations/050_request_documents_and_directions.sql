-- Schema 50 (D-036, Stage 17c) adds the documents a person attaches to a request, the directions a person gives to work that is already running, and the link from a
-- confirmed plan back to its request.
--
-- request_documents: one row per uploaded file.  The file itself lives in the controller's document directory (private, named by its SHA-256 digest); this row holds only
-- metadata: the digest, the display name, the media type the controller decided from the content (never only from what the browser said), the size, who uploaded it, the
-- result of the secret scan, and the request it belongs to.  A document is attached to a request once (at submission or with a direction) and never moved.  A document that
-- is never attached is removed by the controller 24 hours after the upload (the one case where the row may be deleted).  A document that belongs to a request is never
-- deleted; when its request is finally removed, removed_at is set and the file goes, so the row stays as the record that it existed.  Documents are untrusted data: no row
-- holds content, and the scan summary is a bounded, redacted sentence without the secret it found.
--
-- A PDF's text: when the controller could extract the text of a PDF (the program is run in a sandbox with a time and size limit), the text is stored like any other document file, by its own
-- digest, and the PDF's row names it (text_digest, text_size).  text_status says what happened: extracted, failed or unavailable (the program is not installed), with a short reason.  The
-- extracted text is scanned for secrets, redacted and bounded exactly like a text document; the PDF's scan result is the result for that text.
--
-- request_directions: one row per direction ("Add direction") on a request.  The note is the person's own text (at most 20,000 characters).  The decision, who made it
-- (the person, the planner or the controller), the route that answered (for example the cloud planner, the local planner or the local answer model) and its reason are filled in once,
-- after the row is created.  A row is never edited (except to record the decision) or deleted.
--
-- request_plan_links: which request an objective plan (the plan of a confirmed request) belongs to, so a task can find its request's documents and directions.  One row per
-- plan, written when the person confirms the plan, never edited or deleted.
CREATE TABLE request_documents (
    document_id TEXT PRIMARY KEY CHECK(length(document_id)=20 AND substr(document_id,1,4)='doc-' AND substr(document_id,5) NOT GLOB '*[^0-9a-f]*'),
    digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 200),
    media_type TEXT NOT NULL CHECK(media_type IN ('text/plain','text/markdown','text/csv','application/json','application/pdf','image/png','image/jpeg','image/webp','image/gif')),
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

CREATE TABLE request_directions (
    direction_id TEXT PRIMARY KEY CHECK(length(direction_id)=20 AND substr(direction_id,1,4)='dir-' AND substr(direction_id,5) NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT NOT NULL CHECK(length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*'),
    sequence INTEGER NOT NULL CHECK(sequence >= 1),
    principal_id TEXT NOT NULL CHECK(length(principal_id) BETWEEN 1 AND 128),
    note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 20000),
    interrupt_requested INTEGER NOT NULL CHECK(interrupt_requested IN (0,1)),
    created_at TEXT NOT NULL,
    decision TEXT CHECK(decision IS NULL OR decision IN ('next_step','interrupt','replan')),
    decided_by TEXT CHECK(decided_by IS NULL OR decided_by IN ('person','planner','controller')),
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 500),
    decided_at TEXT,
    route TEXT CHECK(route IS NULL OR length(route) BETWEEN 1 AND 60),
    UNIQUE(request_id, sequence),
    CHECK((decision IS NULL) = (decided_by IS NULL) AND (decision IS NULL) = (reason IS NULL) AND (decision IS NULL) = (decided_at IS NULL)),
    CHECK(decision IS NOT NULL OR route IS NULL)
);
CREATE INDEX request_directions_request_idx ON request_directions(request_id, sequence);
CREATE TRIGGER request_directions_immutable_fields BEFORE UPDATE ON request_directions
WHEN NEW.direction_id IS NOT OLD.direction_id OR NEW.request_id IS NOT OLD.request_id OR NEW.sequence IS NOT OLD.sequence OR NEW.principal_id IS NOT OLD.principal_id
  OR NEW.note IS NOT OLD.note OR NEW.interrupt_requested IS NOT OLD.interrupt_requested OR NEW.created_at IS NOT OLD.created_at
  OR (OLD.decision IS NOT NULL AND (NEW.decision IS NOT OLD.decision OR NEW.decided_by IS NOT OLD.decided_by OR NEW.reason IS NOT OLD.reason OR NEW.decided_at IS NOT OLD.decided_at
      OR NEW.route IS NOT OLD.route))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER request_directions_immutable_delete BEFORE DELETE ON request_directions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE request_plan_links (
    objective_plan_id TEXT PRIMARY KEY CHECK(length(objective_plan_id) BETWEEN 1 AND 200),
    request_id TEXT NOT NULL CHECK(length(request_id)=19 AND substr(request_id,1,3)='rq-' AND substr(request_id,4) NOT GLOB '*[^0-9a-f]*'),
    linked_at TEXT NOT NULL
);
CREATE INDEX request_plan_links_request_idx ON request_plan_links(request_id);
CREATE TRIGGER request_plan_links_immutable_update BEFORE UPDATE ON request_plan_links BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER request_plan_links_immutable_delete BEFORE DELETE ON request_plan_links BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=50;
