-- Schema 61 (FC-20.5b) adds the health rows of the controller-side tool-server probe.  The controller can ask a registered address-reached tool-server connection (external-http) which tools it
-- lists (the protocol steps initialize, initialized and tools/list; never a tool call, a resource or a prompt) and keeps what it found here.
--
-- mcp_probe_results: one row for each probe.  connection_id names the registry entry; url_digest is a digest of the address that was probed, so a result is never read as the health of another
-- address; probed_at and probed_by say when and by whom; outcome is a short code and words the plain-words sentence for it ("could not reach", "authentication refused", "not a tool server",
-- "timed out", "refused by the cloud policy" and the few more the probe can tell apart).  tool_count is the number of tools the server listed and tool_names_json the (at most 500, at most
-- 32 KiB) plain names the controller kept; descriptions and input schemas are never stored.  tools_digest is a digest of the kept names and exists exactly for a probe that succeeded.
-- Evidence, appended and never edited or deleted: a new probe is a new row.  A health row is evidence about an address, not authority: it never changes a setting.
--
-- A fresh install and an upgrade both end with the same table.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first, and
-- rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE mcp_probe_results (
    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id TEXT NOT NULL CHECK(length(connection_id) BETWEEN 1 AND 48 AND connection_id NOT GLOB '*[^a-z0-9-]*'),
    url_digest TEXT NOT NULL CHECK(length(url_digest)=64 AND url_digest NOT GLOB '*[^0-9a-f]*'),
    probed_at TEXT NOT NULL,
    probed_by TEXT NOT NULL CHECK(length(probed_by) BETWEEN 1 AND 128),
    outcome TEXT NOT NULL CHECK(length(outcome) BETWEEN 1 AND 32 AND outcome NOT GLOB '*[^a-z_]*'),
    words TEXT NOT NULL CHECK(length(words) BETWEEN 1 AND 600),
    tool_count INTEGER NOT NULL CHECK(tool_count BETWEEN 0 AND 500),
    tool_names_json TEXT NOT NULL CHECK(json_valid(tool_names_json) AND json_type(tool_names_json)='array' AND length(CAST(tool_names_json AS BLOB)) <= 32768 AND json_array_length(tool_names_json) <= tool_count),
    tools_digest TEXT CHECK(tools_digest IS NULL OR (length(tools_digest)=64 AND tools_digest NOT GLOB '*[^0-9a-f]*')),
    CHECK((outcome='ok') = (tools_digest IS NOT NULL))
);
CREATE INDEX mcp_probe_results_connection_idx ON mcp_probe_results(connection_id, sequence_id);
CREATE TRIGGER mcp_probe_results_immutable_update BEFORE UPDATE ON mcp_probe_results BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER mcp_probe_results_immutable_delete BEFORE DELETE ON mcp_probe_results BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=61;
