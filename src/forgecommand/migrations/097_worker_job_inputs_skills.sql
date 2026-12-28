-- Schema 97 (RC-S4, RC-S4b) lets worker_job_inputs hold inputs named skills and folders.
--
-- Skills are staged for a managed machine as an input called skills, and folders as an input called folders, but the table has allowed only packet, bundle and documents since schema 56, so the insert failed and a step that uses either never launched.
-- A CHECK cannot be widened in place, so the table is rebuilt the way schema 91 rebuilt decisions: the rows are copied in their original order with every value unchanged, and the two immutable triggers are created again
-- exactly as schema 94 left them (the update trigger still allows the one bundle replacement of schema 94).  Nothing else changes: the columns, the primary key and the other checks are the same.
--
-- Foreign-key enforcement is switched off for the rebuild by the migration plan, and the migration verifies the result.  A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified
-- pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
DROP TRIGGER worker_job_inputs_immutable_update;
DROP TRIGGER worker_job_inputs_immutable_delete;
CREATE TABLE worker_job_inputs_v97 (
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    name TEXT NOT NULL CHECK(name IN ('packet','bundle','documents','skills','folders')),
    sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    bytes INTEGER NOT NULL CHECK(bytes >= 1),
    prerequisites_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(prerequisites_json)),
    input_generation INTEGER NOT NULL DEFAULT 1 CHECK(input_generation IN (1,2)),
    PRIMARY KEY(job_id, name)
);
INSERT INTO worker_job_inputs_v97(job_id,name,sha256,bytes,prerequisites_json,input_generation)
  SELECT job_id,name,sha256,bytes,prerequisites_json,input_generation FROM worker_job_inputs ORDER BY rowid;
DROP TABLE worker_job_inputs;
ALTER TABLE worker_job_inputs_v97 RENAME TO worker_job_inputs;
CREATE TRIGGER worker_job_inputs_immutable_update BEFORE UPDATE ON worker_job_inputs
WHEN NOT (OLD.name='bundle' AND NEW.name='bundle' AND NEW.job_id=OLD.job_id AND OLD.input_generation=1 AND NEW.input_generation=2
          AND (SELECT state FROM worker_jobs WHERE job_id=OLD.job_id) IN ('OFFERED','GRANTED'))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_inputs_immutable_delete BEFORE DELETE ON worker_job_inputs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 97;
