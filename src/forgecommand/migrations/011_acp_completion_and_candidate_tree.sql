-- Bind a prepared controller candidate to the exact staged Git tree before
-- its candidate ref advances. Existing result snapshots remain untouched.

ALTER TABLE candidate_finalizations ADD COLUMN expected_tree_sha TEXT;

PRAGMA user_version = 11;
