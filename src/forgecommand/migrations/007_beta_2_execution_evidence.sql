ALTER TABLE plan_nodes ADD COLUMN execution_profile_id TEXT;
ALTER TABLE attempts ADD COLUMN verification_json TEXT;

PRAGMA user_version = 7;
