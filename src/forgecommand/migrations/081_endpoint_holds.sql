-- Schema 81 (FC-43c1) is the durable record that keeps new work away from a model server whose identity changed or cannot be confirmed, and the per-attempt end check that says whether an attempt's server still looked
-- the same when the attempt ended.  Only digests and plain codes are kept here, never the contents a server or its files returned.
--
-- endpoint_holds: one row per configured inference endpoint that has ever been held (endpoint_id).  While released_at is NULL the hold is active and dispatch refuses the endpoint (ENDPOINT_HELD).  reason_code names why
-- (1 to 64 characters of capital letters, digits and underscore), source is who set it: the change watch, an attempt's end check, or a person.  set_by and released_by are the actor.  A hold narrows dispatch only: it stops
-- no running work and writes no configuration, and releasing it qualifies nothing.  The row is the current state; the history is endpoint_hold_events.
--
-- endpoint_hold_events: what happened to a hold, append only (SET or RELEASED), with the actor and a small JSON of digests and field names (at most 64 KiB; never contents).
--
-- attempt_end_checks: one row per attempt dispatched from this schema on (attempt_id, a foreign key to the attempt).  The row is written PENDING in the same transaction that records the attempt's qualification; the end
-- check settles it once, to MATCH, CHANGED or UNCONFIRMED (a trigger refuses any later change), and the trust rule refuses output whose row is PENDING, UNCONFIRMED or CHANGED.  An attempt with no row predates this schema.
-- observed_json holds only identity digests (valid JSON, at most 64 KiB) once the check has observed the server.  A row is never removed.
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside these tables.  A fresh install and an upgrade both end with the same objects.
CREATE TABLE endpoint_holds (
    endpoint_id TEXT PRIMARY KEY CHECK(length(endpoint_id) BETWEEN 1 AND 128),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64 AND reason_code NOT GLOB '*[^A-Z0-9_]*'),
    source TEXT NOT NULL CHECK(source IN ('watch','end_check','person')),
    set_at TEXT NOT NULL CHECK(length(set_at) BETWEEN 10 AND 40),
    set_by TEXT NOT NULL CHECK(length(set_by) BETWEEN 1 AND 128),
    released_at TEXT CHECK(released_at IS NULL OR length(released_at) BETWEEN 10 AND 40),
    released_by TEXT CHECK(released_by IS NULL OR length(released_by) BETWEEN 1 AND 128),
    CHECK((released_at IS NULL) = (released_by IS NULL))
);
CREATE TRIGGER endpoint_holds_no_delete BEFORE DELETE ON endpoint_holds BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE endpoint_hold_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id TEXT NOT NULL REFERENCES endpoint_holds(endpoint_id),
    event TEXT NOT NULL CHECK(event IN ('SET','RELEASED')),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64 AND reason_code NOT GLOB '*[^A-Z0-9_]*'),
    source TEXT NOT NULL CHECK(source IN ('watch','end_check','person')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND length(CAST(detail_json AS BLOB)) <= 65536),
    occurred_at TEXT NOT NULL CHECK(length(occurred_at) BETWEEN 10 AND 40)
);
CREATE INDEX endpoint_hold_events_endpoint_idx ON endpoint_hold_events(endpoint_id, event_id);
CREATE TRIGGER endpoint_hold_events_no_update BEFORE UPDATE ON endpoint_hold_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER endpoint_hold_events_no_delete BEFORE DELETE ON endpoint_hold_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE attempt_end_checks (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
    outcome TEXT NOT NULL CHECK(outcome IN ('PENDING','MATCH','CHANGED','UNCONFIRMED')),
    observed_json TEXT CHECK(observed_json IS NULL OR (json_valid(observed_json) AND length(CAST(observed_json AS BLOB)) <= 65536)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    settled_at TEXT CHECK(settled_at IS NULL OR length(settled_at) BETWEEN 10 AND 40),
    CHECK((outcome = 'PENDING') = (settled_at IS NULL))
);
CREATE TRIGGER attempt_end_checks_settle_once BEFORE UPDATE ON attempt_end_checks WHEN OLD.outcome <> 'PENDING' BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER attempt_end_checks_no_delete BEFORE DELETE ON attempt_end_checks BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 81;
