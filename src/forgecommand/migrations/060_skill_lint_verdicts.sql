-- Schema 60 (FC-20.5a) adds the cached verdicts of the skill lint.  A skill package is checked, locally and deterministically, against the agent tool that would use it (its format, the programs
-- and tools it declares, the platform it names and any secret in its files); the verdict is kept here so that it is not worked out again on every load.
--
-- skill_lint_verdicts: one row for each (what was checked, the kind of agent tool, that tool's identity, the version of the checks).  skill_digest names what was checked: the package together with
-- the programs and tools the registry entry declares for it.  adapter_identity is a digest of the installed agent program (its reported build and the digest of its file), so a new version of the
-- program is a new identity and the skill is checked again.  verdict is PASS or FAIL; findings_json is the bounded list of plain-words findings (at most 16 KiB).  Evidence, appended and never
-- edited or deleted: a changed package, program or set of checks is a new row.  A verdict is operational evidence, not authority: it never changes a skill's status or any setting.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE skill_lint_verdicts (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    skill_digest TEXT NOT NULL CHECK(length(skill_digest)=64 AND skill_digest NOT GLOB '*[^0-9a-f]*'),
    adapter_kind TEXT NOT NULL CHECK(length(adapter_kind) BETWEEN 1 AND 48),
    adapter_identity TEXT NOT NULL CHECK(length(adapter_identity)=64 AND adapter_identity NOT GLOB '*[^0-9a-f]*'),
    linter_version INTEGER NOT NULL CHECK(linter_version >= 1),
    verdict TEXT NOT NULL CHECK(verdict IN ('PASS','FAIL')),
    findings_json TEXT NOT NULL CHECK(json_valid(findings_json) AND json_type(findings_json)='array' AND length(CAST(findings_json AS BLOB)) <= 16384),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),
    UNIQUE(skill_digest, adapter_kind, adapter_identity, linter_version)
);
CREATE INDEX skill_lint_verdicts_skill_idx ON skill_lint_verdicts(skill_digest, sequence_id);
CREATE TRIGGER skill_lint_verdicts_immutable_update BEFORE UPDATE ON skill_lint_verdicts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER skill_lint_verdicts_immutable_delete BEFORE DELETE ON skill_lint_verdicts BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=60;
