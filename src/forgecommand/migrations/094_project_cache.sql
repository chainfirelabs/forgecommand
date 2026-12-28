-- Schema 94 (FC-PX-11, contract r3c W2a) is the controller side of the worker project cache, which is offered on the mutual-TLS listener only.
--
-- machine_project_bases: what the controller shipped to a machine that can hold a cache and that the machine accepted (the machine verified the bundle).  One row for each (machine, repository, base);
-- it is the controller's own record, never the machine's claim.  The controller writes it in the same transaction that accepts the job and keeps at most 16 rows for each (machine, repository).
-- The rows are hygiene, not authority: dropping them only means the next job ships a full bundle.
--
-- worker_job_inputs gains prerequisites_json (the commits an incremental bundle is cut against; [] for a full bundle) and input_generation (1, and at most 2).  Generation 2 is the one replacement a
-- job's bundle may have: the full bundle a machine asks for when its cache did not hold what the controller thought it did.  The update trigger now allows exactly that one move.
-- worker_job_input_events is the append-only record of each replacement (old and new digests and sizes, the prerequisites that were dropped, the machine's request id).
--
-- machine_identities gains enrollment_uuid (a random 128-bit value made when the machine row is made and never changed or reused; rows that exist now each get a fresh one, so their old caches stop
-- matching) and authority_epoch (a count that every machine-wide removal of access raises; it only goes up).
--
-- A fresh install and an upgrade both end with the same objects.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release
-- refuses a schema it does not know).
CREATE TABLE machine_project_bases (
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id),
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 128),
    object_format TEXT NOT NULL CHECK(object_format IN ('sha1','sha256')),
    base_sha TEXT NOT NULL CHECK(length(base_sha) IN (40,64) AND base_sha NOT GLOB '*[^0-9a-f]*'),
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    shipped_at TEXT NOT NULL,
    PRIMARY KEY(machine_id, repository_id, base_sha)
);
CREATE INDEX machine_project_bases_shipped_idx ON machine_project_bases(machine_id, repository_id, shipped_at);

ALTER TABLE worker_job_inputs ADD COLUMN prerequisites_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(prerequisites_json));
ALTER TABLE worker_job_inputs ADD COLUMN input_generation INTEGER NOT NULL DEFAULT 1 CHECK(input_generation IN (1,2));
DROP TRIGGER worker_job_inputs_immutable_update;
CREATE TRIGGER worker_job_inputs_immutable_update BEFORE UPDATE ON worker_job_inputs
WHEN NOT (OLD.name='bundle' AND NEW.name='bundle' AND NEW.job_id=OLD.job_id AND OLD.input_generation=1 AND NEW.input_generation=2
          AND (SELECT state FROM worker_jobs WHERE job_id=OLD.job_id) IN ('OFFERED','GRANTED'))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

CREATE TABLE worker_job_input_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES worker_jobs(job_id),
    from_generation INTEGER NOT NULL CHECK(from_generation=1),
    to_generation INTEGER NOT NULL CHECK(to_generation=2),
    old_sha256 TEXT NOT NULL CHECK(length(old_sha256)=64 AND old_sha256 NOT GLOB '*[^0-9a-f]*'),
    old_bytes INTEGER NOT NULL CHECK(old_bytes >= 1),
    new_sha256 TEXT NOT NULL CHECK(length(new_sha256)=64 AND new_sha256 NOT GLOB '*[^0-9a-f]*'),
    new_bytes INTEGER NOT NULL CHECK(new_bytes >= 1),
    prerequisites_json TEXT NOT NULL CHECK(json_valid(prerequisites_json)),
    rebase_request_id TEXT CHECK(rebase_request_id IS NULL OR (length(rebase_request_id)=32 AND rebase_request_id NOT GLOB '*[^0-9a-f]*')),
    at TEXT NOT NULL,
    UNIQUE(job_id, from_generation)
);
CREATE TRIGGER worker_job_input_events_no_update BEFORE UPDATE ON worker_job_input_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER worker_job_input_events_no_delete BEFORE DELETE ON worker_job_input_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;

ALTER TABLE machine_identities ADD COLUMN enrollment_uuid TEXT CHECK(enrollment_uuid IS NULL OR (length(enrollment_uuid)=32 AND enrollment_uuid NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE machine_identities ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0 CHECK(authority_epoch >= 0);
UPDATE machine_identities SET enrollment_uuid=lower(hex(randomblob(16)));
CREATE UNIQUE INDEX machine_identities_enrollment_uuid_idx ON machine_identities(enrollment_uuid) WHERE enrollment_uuid IS NOT NULL;
CREATE TRIGGER machine_identities_enrollment_uuid_new AFTER INSERT ON machine_identities WHEN NEW.enrollment_uuid IS NULL
BEGIN UPDATE machine_identities SET enrollment_uuid=lower(hex(randomblob(16))) WHERE machine_id=NEW.machine_id; END;
CREATE TRIGGER machine_identities_enrollment_uuid_once BEFORE UPDATE OF enrollment_uuid ON machine_identities
WHEN OLD.enrollment_uuid IS NOT NULL AND NEW.enrollment_uuid IS NOT OLD.enrollment_uuid
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_identities_authority_epoch_up BEFORE UPDATE OF authority_epoch ON machine_identities
WHEN NEW.authority_epoch < OLD.authority_epoch
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=94;
