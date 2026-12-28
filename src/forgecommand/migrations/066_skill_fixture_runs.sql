-- Schema 66 (FC-23.3) adds skill_fixture_runs, the append-only evidence of behavioural fixture checks of skills.  A skill package may carry fixtures: small throwaway repositories with an objective and an expected
-- outcome.  An administrator may run one against the configured agent tool at the controller's command line; the agent does the work in a throwaway root under the normal sandbox and controller pipeline, and the
-- result is judged only by the controller's own verification of the work plus the fixture's declared assertions.  Each run leaves one row here.
--
-- The row is keyed by what was checked and with what: subject_digest names what the agent tool received from the skill (the format adapter's id, version and output digest, with the tools and programs declared for the
-- skill, the same digest the skill lint uses), adapter_kind and adapter_id/adapter_version name the agent tool kind and the format adapter, adapter_identity is the digest of the installed agent program (a new build is a
-- new identity), fixture_name and fixture_digest name the fixture (its fixture.json and seed files), and suite_version is the version of this check.  result is PASS (the controller reached the human gate on verified work
-- that satisfies every declared expectation), FAIL (the controller judged the work and it does not) or ERROR (the check could not be judged: the skill was not placed, the agent did not finish in time, the controller
-- stopped the work, or the world could not be built).  outcome_json is the normalized outcome (the result, the controller-verified changed files, which assertions passed, the behaviour check result and the terminal
-- controller state; never model text and never file contents, at most 16 KiB) and outcome_digest its SHA-256.  evidence_ref names the evidence file kept under the runtime directory and evidence_sha256 its digest, which
-- is checked again whenever the row is read.  Two rows for different adapter kinds with the same outcome digest are equivalence evidence for a person who approves a derived variant; they never change a skill's status,
-- a setting, a lint verdict or any permission.
--
-- The ledger is never edited: a later run is a new row (the triggers below refuse UPDATE and DELETE).  A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no
-- stored row; the upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).  A database backup carries the ledger; the
-- evidence files live under the runtime directory and are not part of it.
CREATE TABLE skill_fixture_runs (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL UNIQUE CHECK(length(run_id) BETWEEN 8 AND 80),
    skill_id TEXT NOT NULL CHECK(length(skill_id) BETWEEN 1 AND 48),
    package_digest TEXT NOT NULL CHECK(length(package_digest)=64 AND package_digest NOT GLOB '*[^0-9a-f]*'),
    subject_digest TEXT NOT NULL CHECK(length(subject_digest)=64 AND subject_digest NOT GLOB '*[^0-9a-f]*'),
    adapter_kind TEXT NOT NULL CHECK(length(adapter_kind) BETWEEN 1 AND 48),
    adapter_id TEXT NOT NULL CHECK(length(adapter_id) BETWEEN 1 AND 48),
    adapter_version INTEGER NOT NULL CHECK(adapter_version >= 1),
    adapter_identity TEXT NOT NULL CHECK(length(adapter_identity)=64 AND adapter_identity NOT GLOB '*[^0-9a-f]*'),
    fixture_name TEXT NOT NULL CHECK(length(fixture_name) BETWEEN 1 AND 48),
    fixture_digest TEXT NOT NULL CHECK(length(fixture_digest)=64 AND fixture_digest NOT GLOB '*[^0-9a-f]*'),
    suite_version INTEGER NOT NULL CHECK(suite_version >= 1),
    result TEXT NOT NULL CHECK(result IN ('PASS','FAIL','ERROR')),
    outcome_digest TEXT NOT NULL CHECK(length(outcome_digest)=64 AND outcome_digest NOT GLOB '*[^0-9a-f]*'),
    outcome_json TEXT NOT NULL CHECK(json_valid(outcome_json) AND json_type(outcome_json)='object' AND length(CAST(outcome_json AS BLOB)) <= 16384),
    evidence_ref TEXT NOT NULL CHECK(length(evidence_ref) BETWEEN 1 AND 300),
    evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64 AND evidence_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128)
);
CREATE INDEX skill_fixture_runs_skill_idx ON skill_fixture_runs(skill_id, fixture_name, adapter_kind, sequence_id);
CREATE TRIGGER skill_fixture_runs_immutable_update BEFORE UPDATE ON skill_fixture_runs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER skill_fixture_runs_immutable_delete BEFORE DELETE ON skill_fixture_runs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=66;
