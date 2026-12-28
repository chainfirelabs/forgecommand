-- Schema 84 (FC-46b) gives the controller what it needs to decide which machines it may read operating-system telemetry from (restarts, boot identity, memory pressure) when it qualifies a model on a
-- remote machine.  Only the grant and the nonces are kept here, never the readings.
--
-- machine_telemetry_grants: one row per grant an administrator gave a machine to have its telemetry read for one controller endpoint, with who gave it, when, until when and why.  A grant is not an
-- approval of the machine.  A row is never deleted and its facts never change; the only update it accepts is the one that ends it, which sets all four end columns together (when, by whom, how it
-- ended -- REVOKED, EXPIRED or MACHINE_ENDED -- and why) on a row that was open.  A machine has at most one open grant (ended_at is NULL); after one ends, a new grant gets a new grant_id.  Whether an
-- open grant is still active (not expired) is judged by the controller's code, not by this table.
--
-- machine_telemetry_challenges: the nonces the controller issued to a machine so that a telemetry report can show it was sampled after a given moment, with the machine and the time of issue.  A row is
-- never updated; it may be deleted (the controller keeps a bounded number per machine, and the evidence of a run keeps the nonce and its issue time itself).
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these objects.  A fresh install and an upgrade both end with the same objects.
CREATE TABLE machine_telemetry_grants (
    grant_id TEXT PRIMARY KEY CHECK(length(grant_id) BETWEEN 1 AND 128),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id) CHECK(length(machine_id) BETWEEN 1 AND 63),
    endpoint_id TEXT NOT NULL CHECK(length(endpoint_id) BETWEEN 1 AND 128),
    granted_by TEXT NOT NULL CHECK(length(granted_by) BETWEEN 1 AND 200),
    granted_at TEXT NOT NULL CHECK(length(granted_at) BETWEEN 10 AND 40),
    expires_at TEXT NOT NULL CHECK(length(expires_at) BETWEEN 10 AND 40),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 1000),
    ended_at TEXT CHECK(ended_at IS NULL OR length(ended_at) BETWEEN 10 AND 40),
    ended_by TEXT CHECK(ended_by IS NULL OR length(ended_by) BETWEEN 1 AND 200),
    end_kind TEXT CHECK(end_kind IS NULL OR end_kind IN ('REVOKED','EXPIRED','MACHINE_ENDED')),
    end_reason TEXT CHECK(end_reason IS NULL OR length(end_reason) BETWEEN 1 AND 1000),
    CHECK(expires_at > granted_at),
    CHECK((ended_at IS NULL)=(ended_by IS NULL) AND (ended_at IS NULL)=(end_kind IS NULL) AND (ended_at IS NULL)=(end_reason IS NULL))
);
CREATE UNIQUE INDEX machine_telemetry_grants_one_open ON machine_telemetry_grants(machine_id) WHERE ended_at IS NULL;
CREATE TRIGGER machine_telemetry_grants_no_delete BEFORE DELETE ON machine_telemetry_grants BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER machine_telemetry_grants_end_only BEFORE UPDATE ON machine_telemetry_grants
WHEN OLD.ended_at IS NOT NULL OR OLD.ended_by IS NOT NULL OR OLD.end_kind IS NOT NULL OR OLD.end_reason IS NOT NULL
  OR NEW.ended_at IS NULL OR NEW.ended_by IS NULL OR NEW.end_kind IS NULL OR NEW.end_reason IS NULL
  OR NEW.grant_id<>OLD.grant_id OR NEW.machine_id<>OLD.machine_id OR NEW.endpoint_id<>OLD.endpoint_id OR NEW.granted_by<>OLD.granted_by
  OR NEW.granted_at<>OLD.granted_at OR NEW.expires_at<>OLD.expires_at OR NEW.reason<>OLD.reason
BEGIN SELECT RAISE(ABORT,'immutable ledger row: a telemetry grant is only ended, once'); END;

CREATE TABLE machine_telemetry_challenges (
    nonce TEXT PRIMARY KEY CHECK(length(nonce)=64 AND nonce NOT GLOB '*[^0-9a-f]*'),
    machine_id TEXT NOT NULL REFERENCES machine_identities(machine_id) CHECK(length(machine_id) BETWEEN 1 AND 63),
    issued_at TEXT NOT NULL CHECK(length(issued_at) BETWEEN 10 AND 40)
);
CREATE INDEX machine_telemetry_challenges_idx ON machine_telemetry_challenges(machine_id, issued_at);
CREATE TRIGGER machine_telemetry_challenges_no_update BEFORE UPDATE ON machine_telemetry_challenges BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 84;
