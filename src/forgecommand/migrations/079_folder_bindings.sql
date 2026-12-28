-- Schema 79 (FC-37.13b) ties a person's own folder to the managed repository the controller made from it.
--
-- folder_bindings: one row per imported folder.  repository_id is the managed repository (local/folder- followed by 16 hex digits taken from the folder's path), path is the folder as the administrator listed it
-- (writable_folders in controller.json) and as it was opened without following any link, device and inode are the folder's identity when it was bound (decimal text, because an inode can be larger than a signed
-- 64-bit integer), account is the one account the folder belongs to (NULL: the workstation only), created_at is when it was bound.  A row is never changed and never removed: the binding is the controller's
-- record that this path is this repository, so a folder that was replaced by another with the same name is noticed (device or inode differs) and refused instead of being written to.  There is deliberately no
-- foreign key: the registry of repositories is a file, not a table.
--
-- Rolling back means restoring the verified pre-upgrade backup: an older release refuses a schema it does not know, so it never runs beside this table.  A fresh install and an upgrade both end with the same objects.
CREATE TABLE folder_bindings (
    repository_id TEXT PRIMARY KEY CHECK(length(repository_id)=29 AND substr(repository_id,1,13)='local/folder-' AND substr(repository_id,14) NOT GLOB '*[^0-9a-f]*'),
    path TEXT NOT NULL UNIQUE CHECK(length(path) BETWEEN 1 AND 400 AND substr(path,1,1)='/'),
    device TEXT NOT NULL CHECK(length(device) BETWEEN 1 AND 20 AND device NOT GLOB '*[^0-9]*'),
    inode TEXT NOT NULL CHECK(length(inode) BETWEEN 1 AND 20 AND inode NOT GLOB '*[^0-9]*'),
    account TEXT CHECK(account IS NULL OR length(account) BETWEEN 1 AND 80),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)
);
CREATE TRIGGER folder_bindings_no_update BEFORE UPDATE ON folder_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER folder_bindings_no_delete BEFORE DELETE ON folder_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version = 79;
