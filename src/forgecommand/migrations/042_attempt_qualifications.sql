-- Schema 42: the per-attempt qualification record (D-013).  Exactly one append-only row says whether the capability an
-- attempt was dispatched to held a valid qualification at dispatch, which one (id, digest, kind, Fleet epoch), which
-- controller build was running, and whether the effective policy required qualified dispatch.  The row is written in the same
-- transaction that creates the attempt and can never be changed or removed.
--
-- Trust invariant: output from an UNQUALIFIED attempt is never trusted, never eligible for automated review, never auto-accepted
-- (not even a NO_CHANGE result), and always stops at a human.  An attempt created before this schema has no row.  A missing
-- row is read as UNQUALIFIED ("legacy attempt, pre-042"): the fail-closed choice, so upgrade can never turn work whose
-- qualification was not recorded into trusted work.  Such an attempt is simply human-gated; nothing is rewritten or stranded.
CREATE TABLE attempt_qualifications (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
    capability_id TEXT NOT NULL CHECK(length(capability_id) BETWEEN 1 AND 256),
    status TEXT NOT NULL CHECK(status IN ('QUALIFIED','UNQUALIFIED')),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 128),
    qualification_id TEXT CHECK(qualification_id IS NULL OR length(qualification_id) BETWEEN 1 AND 128),
    qualification_digest TEXT CHECK(qualification_digest IS NULL OR (length(qualification_digest)=64 AND qualification_digest NOT GLOB '*[^0-9a-f]*')),
    kind TEXT CHECK(kind IS NULL OR kind IN ('QUICK','STANDARD','EXTENDED')),
    fleet_id TEXT CHECK(fleet_id IS NULL OR length(fleet_id) BETWEEN 1 AND 128),
    manifest_digest TEXT CHECK(manifest_digest IS NULL OR (length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*')),
    activation_event_id TEXT CHECK(activation_event_id IS NULL OR length(activation_event_id) BETWEEN 1 AND 128),
    controller_build TEXT NOT NULL CHECK(length(controller_build)=64 AND controller_build NOT GLOB '*[^0-9a-f]*'),
    policy_required INTEGER NOT NULL CHECK(policy_required IN (0,1)),
    recorded_at TEXT NOT NULL,
    CHECK(status='UNQUALIFIED' OR (qualification_id IS NOT NULL AND qualification_digest IS NOT NULL AND kind IS NOT NULL AND fleet_id IS NOT NULL AND manifest_digest IS NOT NULL AND activation_event_id IS NOT NULL))
);
CREATE TRIGGER attempt_qualifications_immutable_update BEFORE UPDATE ON attempt_qualifications BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER attempt_qualifications_immutable_delete BEFORE DELETE ON attempt_qualifications BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=42;
