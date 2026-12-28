-- Schema 64 (FC-22.2) adds ui_layouts, where a person's saved arrangement of a page is kept: today only the Agent Map, where a person drags nodes to where they want them.
-- It is presentation data and nothing else.  It holds where the person put each node on their own screen; it never holds, grants or changes any work, setting, permission or secret, and no part
-- of the controller reads it to decide anything.  That is why, unlike the plan templates (schema 62) and the jobs (schema 63), it is a plain table that is updated in place and not an
-- append-only ledger.  Every save and every reset is still audited, through the intent pipeline that sends it (ui.layout.save and ui.layout.reset).
--
-- One row for each person, project and page.  owner_id is the account id when the signed-in principal belongs to an account (so a person sees the same arrangement from every device they own), and
-- otherwise the principal id; the controller always works it out from who is signed in and never accepts it as a parameter, so one person can never read or write another person's layout.
-- project_id is the repository id the map was filtered to, or the empty text for the view of all projects.  page names the page; agent-map is the only page for now.
-- layout_json is one JSON object {node id: {"x": number, "y": number}}, at most 64 KiB and 600 positions (the controller checks the positions; the table keeps the size and the shape).
-- version starts at 1 and goes up by one with every save; it lets a second window that holds an older arrangement be told so instead of silently overwriting the newer one.
-- Deleting the row is how a layout is reset.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).  A settings export does not carry layouts; a database backup does.
CREATE TABLE ui_layouts (
    owner_id TEXT NOT NULL CHECK(length(owner_id) BETWEEN 1 AND 200),
    project_id TEXT NOT NULL CHECK(length(project_id) <= 200),
    page TEXT NOT NULL CHECK(page IN ('agent-map')),
    layout_json TEXT NOT NULL CHECK(json_valid(layout_json) AND json_type(layout_json)='object' AND length(CAST(layout_json AS BLOB)) <= 65536),
    version INTEGER NOT NULL CHECK(version >= 1),
    updated_at TEXT NOT NULL CHECK(length(updated_at) BETWEEN 10 AND 40),
    PRIMARY KEY (owner_id, project_id, page)
);
PRAGMA user_version=64;
