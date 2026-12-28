-- Schema-9 builds released before the final ACP terminal contract may have a
-- terminal_operations table without request_digest even when user_version was
-- later advanced. Database.migrate adds that column conditionally before this
-- version marker; SQLite has no portable ADD COLUMN IF NOT EXISTS form.

PRAGMA user_version = 12;
