-- Work-request cloud choices are append-only and never repository-wide grants.
CREATE TABLE request_cloud_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL CHECK(length(request_id)=19 AND request_id GLOB 'rq-*'),
    repository_id TEXT NOT NULL CHECK(length(repository_id) BETWEEN 1 AND 200),
    choice TEXT NOT NULL CHECK(choice IN ('ALLOW','LOCAL','REVOKED')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200),
    actor_account_id TEXT REFERENCES accounts(account_id),
    is_local INTEGER NOT NULL CHECK(is_local IN (0,1)),
    is_human INTEGER NOT NULL CHECK(is_human IN (0,1)),
    prospective INTEGER NOT NULL CHECK(prospective IN (0,1)),
    repository_event INTEGER NOT NULL CHECK(repository_event>=0),
    group_json TEXT CHECK(group_json IS NULL OR (json_valid(group_json) AND json_type(group_json)='object' AND length(group_json)<=8192)),
    occurred_at TEXT NOT NULL
);
CREATE INDEX request_cloud_events_request ON request_cloud_events(request_id,event_id);
CREATE TRIGGER request_cloud_events_no_update BEFORE UPDATE ON request_cloud_events
BEGIN SELECT RAISE(ABORT,'request cloud events are immutable'); END;
CREATE TRIGGER request_cloud_events_no_delete BEFORE DELETE ON request_cloud_events
BEGIN SELECT RAISE(ABORT,'request cloud events are immutable'); END;
-- Controller-classified origin prevents a missing Work link from borrowing a legacy repository grant.
CREATE TABLE plan_cloud_origins (
    objective_plan_id TEXT PRIMARY KEY REFERENCES objective_plans(plan_id),
    origin TEXT NOT NULL CHECK(origin IN ('WORK','STANDALONE')),
    request_id TEXT CHECK(request_id IS NULL OR (length(request_id)=19 AND request_id GLOB 'rq-*')),
    recorded_at TEXT NOT NULL,
    CHECK((origin='WORK' AND request_id IS NOT NULL) OR (origin='STANDALONE' AND request_id IS NULL))
);
CREATE TRIGGER plan_cloud_origins_no_update BEFORE UPDATE ON plan_cloud_origins
BEGIN SELECT RAISE(ABORT,'plan cloud origins are immutable'); END;
CREATE TRIGGER plan_cloud_origins_no_delete BEFORE DELETE ON plan_cloud_origins
BEGIN SELECT RAISE(ABORT,'plan cloud origins are immutable'); END;
PRAGMA user_version = 69;
