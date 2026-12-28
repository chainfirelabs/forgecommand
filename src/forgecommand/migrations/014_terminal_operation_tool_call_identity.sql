-- Terminal permissions are scoped to an ACP tool call.  The preceding
-- controller migration rebuilds the historical command-digest uniqueness key
-- while preserving every existing operation record.
PRAGMA user_version = 14;
