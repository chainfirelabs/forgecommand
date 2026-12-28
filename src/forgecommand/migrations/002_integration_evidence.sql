ALTER TABLE integration_jobs ADD COLUMN branch_name TEXT;
ALTER TABLE integration_jobs ADD COLUMN worktree_path TEXT;
ALTER TABLE integration_jobs ADD COLUMN integration_sha TEXT;
ALTER TABLE integration_jobs ADD COLUMN verification_json TEXT;

ALTER TABLE documentation_jobs ADD COLUMN result_commit_sha TEXT;
ALTER TABLE documentation_jobs ADD COLUMN verification_json TEXT;

PRAGMA user_version = 2;
