-- Schema 52 (D-027, D-028, D-038, Stage 17b.1) adds configurable jobs: model connections, ordered job lists, per-job qualification of connections, the approval
-- recommender's advice, and the evidence of which entry of a list answered each call.  Nothing here is used until a person adds a connection and assigns a job: a fresh
-- install and an upgrade end with every new table empty, and nothing is inferred from existing configuration.
--
-- controller_settings_versions: rebuilt only to raise the limit on one settings document from 4,096 to 32,768 bytes (the model connections and job lists live in the
-- settings document).  Every row is copied unchanged (the migration verifies this), and the table keeps its two immutable-row triggers.  No other table refers to it.
--
-- job_qualifications: one row for each time a connection to an agent command-line tool was put through the short synthetic suite for one job (planner, reviewer,
-- approval_recommender or answerer).  A local model is qualified through the Fleet like every other role and has no row here.  The row is bound to the connection's
-- identity (kind, model name, effort, and the version the tool reported) by identity_sha256; a connection whose identity changed has no valid row, so it is skipped until it is
-- qualified again.  A row expires 30 days after it was observed.  It holds the bounded names and outcomes of the cases, never a prompt, a reply or a repository file.
--
-- approval_advice: the approval recommender's advice for one candidate of changed work (candidate_digest names the exact candidate), the route that gave it and when.
-- status NONE records that no advice could be given, with the plain reason.  The advice never changes task state; a person still approves or rejects.  Text is stored
-- bounded and is shown as text only.
--
-- job_route_evidence: for each call to a job list, which connection answered (its id, its position in the list and whether it is a cloud route), every entry that was
-- skipped before it with the reason, every entry that was tried and unavailable, and the digest of the list that was used.  History that was written before this schema
-- keeps its persisted mode values (CODEX, LOCAL_FALLBACK, LOCAL_ONLY); new rows are tied to this table instead of a provider label.
--
-- No row holds a key, a token, a prompt or a model reply.
CREATE TABLE controller_settings_versions_v52 (
    version INTEGER PRIMARY KEY CHECK(version >= 1),
    document_json TEXT NOT NULL CHECK(length(document_json) BETWEEN 2 AND 32768),
    document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
    based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)
);
INSERT INTO controller_settings_versions_v52(version,document_json,document_digest,based_on,changed_at,changed_by,reason)
  SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version;
DROP TABLE controller_settings_versions;
ALTER TABLE controller_settings_versions_v52 RENAME TO controller_settings_versions;
CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER controller_settings_versions_immutable_delete BEFORE DELETE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE job_qualifications (
    qualification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id TEXT NOT NULL CHECK(length(connection_id) BETWEEN 1 AND 40),
    job TEXT NOT NULL CHECK(job IN ('planner','reviewer','approval_recommender','answerer')),
    identity_sha256 TEXT NOT NULL CHECK(length(identity_sha256)=64 AND identity_sha256 NOT GLOB '*[^0-9a-f]*'),
    identity_json TEXT NOT NULL CHECK(length(identity_json) BETWEEN 2 AND 2000),
    result TEXT NOT NULL CHECK(result IN ('PASS','FAIL')),
    suite_id TEXT NOT NULL CHECK(length(suite_id) BETWEEN 1 AND 100),
    suite_version TEXT NOT NULL CHECK(length(suite_version) BETWEEN 1 AND 20),
    cases_json TEXT NOT NULL CHECK(length(cases_json) BETWEEN 2 AND 8000),
    observed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    CHECK(expires_at > observed_at)
);
CREATE INDEX job_qualifications_lookup_idx ON job_qualifications(connection_id, job, qualification_id);
CREATE TRIGGER job_qualifications_immutable_update BEFORE UPDATE ON job_qualifications BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER job_qualifications_immutable_delete BEFORE DELETE ON job_qualifications BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE approval_advice (
    advice_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    candidate_sha TEXT NOT NULL CHECK(length(candidate_sha)=40),
    candidate_digest TEXT NOT NULL CHECK(length(candidate_digest)=64 AND candidate_digest NOT GLOB '*[^0-9a-f]*'),
    risk_class TEXT NOT NULL CHECK(risk_class IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    status TEXT NOT NULL CHECK(status IN ('ADVICE','NONE')),
    recommendation TEXT CHECK(recommendation IN ('approve','reject','needs_changes')),
    reasons_json TEXT NOT NULL CHECK(length(reasons_json) BETWEEN 2 AND 6000),
    risks_json TEXT NOT NULL CHECK(length(risks_json) BETWEEN 2 AND 6000),
    connection_id TEXT CHECK(connection_id IS NULL OR length(connection_id) BETWEEN 1 AND 40),
    list_position INTEGER CHECK(list_position IS NULL OR list_position BETWEEN 0 AND 4),
    cloud_route INTEGER CHECK(cloud_route IS NULL OR cloud_route IN (0,1)),
    note TEXT CHECK(note IS NULL OR length(note) BETWEEN 1 AND 600),
    created_at TEXT NOT NULL,
    UNIQUE(task_id, candidate_digest),
    CHECK((status='ADVICE' AND recommendation IS NOT NULL AND connection_id IS NOT NULL AND list_position IS NOT NULL AND cloud_route IS NOT NULL)
          OR (status='NONE' AND recommendation IS NULL AND note IS NOT NULL))
);
CREATE INDEX approval_advice_task_idx ON approval_advice(task_id, advice_id);
CREATE TRIGGER approval_advice_immutable_update BEFORE UPDATE ON approval_advice BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER approval_advice_immutable_delete BEFORE DELETE ON approval_advice BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE job_route_evidence (
    evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    job TEXT NOT NULL CHECK(job IN ('planner','reviewer','approval_recommender','answerer')),
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('PLAN','STEERING','REVIEW','ENVIRONMENT_REVIEW','ADVICE','ANSWER','SORT','QUALIFICATION')),
    subject_id TEXT NOT NULL CHECK(length(subject_id) BETWEEN 1 AND 200),
    repository_id TEXT CHECK(repository_id IS NULL OR length(repository_id) BETWEEN 1 AND 200),
    outcome TEXT NOT NULL CHECK(outcome IN ('USED','NO_ROUTE')),
    connection_id TEXT CHECK(connection_id IS NULL OR length(connection_id) BETWEEN 1 AND 40),
    list_position INTEGER CHECK(list_position IS NULL OR list_position BETWEEN 0 AND 4),
    cloud_route INTEGER CHECK(cloud_route IS NULL OR cloud_route IN (0,1)),
    list_digest TEXT NOT NULL CHECK(length(list_digest)=64 AND list_digest NOT GLOB '*[^0-9a-f]*'),
    skipped_json TEXT NOT NULL CHECK(json_valid(skipped_json) AND length(skipped_json) <= 6000),
    unavailable_json TEXT NOT NULL CHECK(json_valid(unavailable_json) AND length(unavailable_json) <= 6000),
    recorded_at TEXT NOT NULL,
    CHECK((outcome='USED' AND connection_id IS NOT NULL AND list_position IS NOT NULL AND cloud_route IS NOT NULL)
          OR (outcome='NO_ROUTE' AND connection_id IS NULL AND list_position IS NULL AND cloud_route IS NULL))
);
CREATE INDEX job_route_evidence_subject_idx ON job_route_evidence(subject_kind, subject_id, evidence_id);
CREATE TRIGGER job_route_evidence_immutable_update BEFORE UPDATE ON job_route_evidence BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER job_route_evidence_immutable_delete BEFORE DELETE ON job_route_evidence BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=52;
