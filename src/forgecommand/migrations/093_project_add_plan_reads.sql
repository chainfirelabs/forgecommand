-- Schema 93 (FC-M2P2-PX1h-2b-R1b, contract F5r15) keeps the "60 add plans per account per hour" limit in the database, so a controller restart or a second process does not give an account a fresh
-- hour.  (No existing table fits: api_key_entry_attempts is the key-entry limit and records an outcome that has no meaning here.)
--
-- project_add_plan_reads: one row for each counted plan read of "add a project" (the plan read and the intent's precondition).  account_id is the person who asked; read_at is the wall-clock time of
-- the read in seconds since the epoch (a wall clock, because it must mean the same thing after a restart).  A row holds no path, no project id and nothing the person typed.  Rows older than an hour
-- are deleted by the next counted read, in the same transaction, so the table stays about as small as the limit allows; the table has no delete trigger for that reason.
--
-- A fresh install and an upgrade both end with the same objects.  No existing row is changed; the upgrade writes the verified pre-upgrade backup first, and rolling back means restoring that backup
-- (an older release refuses a schema it does not know).
CREATE TABLE project_add_plan_reads (
    read_id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    read_at REAL NOT NULL CHECK(read_at >= 0)
);
CREATE INDEX project_add_plan_reads_account_idx ON project_add_plan_reads(account_id, read_at);
PRAGMA user_version=93;
