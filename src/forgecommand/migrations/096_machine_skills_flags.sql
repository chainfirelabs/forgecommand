-- Schema 96 (RC-S3b) keeps, for each machine, how many times in a row the machine could not place the skills it was sent, and whether skill steps are kept off it.
--
-- machine_skills_flags: one row for a machine the first time it fails to place skills.
-- consecutive_failures: the skills mismatches in a row; a step that was sent skills and finished sets it back to 0.
-- flagged: 1 once there are two in a row.  While it is 1 the controller does not send skills to the machine, and a step that uses a skill stays on this machine.
-- flagged_at and flag_reason: when and why the flag was set.  They stay after a clear, as the record of the last time.
-- cleared_by, cleared_at, clear_reason: who took the flag off, when, and what they said.  The administrator command that writes them comes later; the three are null or all set.
--
-- No existing row is changed.  The upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE machine_skills_flags (
    machine_id TEXT PRIMARY KEY CHECK(length(machine_id) BETWEEN 1 AND 128),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_failures >= 0),
    flagged INTEGER NOT NULL DEFAULT 0 CHECK(flagged IN (0,1)),
    flagged_at TEXT CHECK(flagged_at IS NULL OR length(flagged_at) BETWEEN 10 AND 40),
    flag_reason TEXT CHECK(flag_reason IS NULL OR length(flag_reason) BETWEEN 1 AND 500),
    last_failure_at TEXT CHECK(last_failure_at IS NULL OR length(last_failure_at) BETWEEN 10 AND 40),
    cleared_by TEXT CHECK(cleared_by IS NULL OR length(cleared_by) BETWEEN 1 AND 200),
    cleared_at TEXT CHECK(cleared_at IS NULL OR length(cleared_at) BETWEEN 10 AND 40),
    clear_reason TEXT CHECK(clear_reason IS NULL OR length(clear_reason) BETWEEN 1 AND 500),
    CHECK((flagged = 0) OR (flagged_at IS NOT NULL AND flag_reason IS NOT NULL)),
    CHECK((cleared_by IS NULL) = (cleared_at IS NULL) AND (cleared_by IS NULL) = (clear_reason IS NULL))
);

PRAGMA user_version = 96;
