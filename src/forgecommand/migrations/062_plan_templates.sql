-- Schema 62 (FC-21.1) adds the ledger of pre-approved plan templates.  An automation principal that holds the scope job:submit may later start bounded work without a person confirming each plan, but
-- only inside a template that a person with the approve level on the project confirmed once.  A confirmed template is an authority grant, so it lives in an append-only ledger here and never in the
-- settings document (a settings export and import must never be a way to carry a confirmed grant).
--
-- plan_templates: one immutable row for each confirmed version.  template_id names the template (pt- and 16 hex characters) and version counts up from 1: a change is a new version that needs a new
-- confirmation, and a version is superseded by the existence of a higher one.  principal_id is the automation principal the template is for (that it is of kind automation is checked by the
-- controller and is part of the confirmed digest).  target_kind and target_id name the one registered repository or the one repository group the template covers; member_ids_json holds the sorted
-- repository ids it covered when it was confirmed (a repository's own id for a repository), so a group that changed since is noticed.  spec_json is the canonical specification (sorted keys, at
-- most 16 KiB) and spec_sha256 its digest.  expires_at ends the grant.  confirmed_at, confirmed_by (the confirming principal) and confirmed_by_account (the person's account, or NULL for the
-- workstation operator) say who confirmed it, and intent_id correlates it with the audit trail.
-- plan_template_events: immutable events about a version; REVOKED is the only one.  The newest version of a template is the one that can be used, and a revoked version is never usable again.
--
-- A fresh install and an upgrade both end with the same two tables.  No existing table is touched, so an upgrade changes no stored row; the upgrade writes the verified pre-upgrade backup first,
-- and rolling back means restoring that backup (an older release refuses a schema it does not know).
CREATE TABLE plan_templates (
    template_id TEXT NOT NULL CHECK(length(template_id)=19 AND substr(template_id,1,3)='pt-' AND substr(template_id,4) NOT GLOB '*[^0-9a-f]*'),
    version INTEGER NOT NULL CHECK(version >= 1),
    principal_id TEXT NOT NULL REFERENCES operator_principals(principal_id),
    target_kind TEXT NOT NULL CHECK(target_kind IN ('repository','group')),
    target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 200),
    member_ids_json TEXT NOT NULL CHECK(json_valid(member_ids_json) AND json_type(member_ids_json)='array' AND json_array_length(member_ids_json) BETWEEN 1 AND 200 AND length(CAST(member_ids_json AS BLOB)) <= 65536),
    spec_json TEXT NOT NULL CHECK(json_valid(spec_json) AND json_type(spec_json)='object' AND length(CAST(spec_json AS BLOB)) <= 16384),
    spec_sha256 TEXT NOT NULL CHECK(length(spec_sha256)=64 AND spec_sha256 NOT GLOB '*[^0-9a-f]*'),
    expires_at TEXT NOT NULL CHECK(length(expires_at) BETWEEN 10 AND 40),
    confirmed_at TEXT NOT NULL CHECK(length(confirmed_at) BETWEEN 10 AND 40),
    confirmed_by TEXT NOT NULL CHECK(length(confirmed_by) BETWEEN 1 AND 128),
    confirmed_by_account TEXT CHECK(confirmed_by_account IS NULL OR (length(confirmed_by_account)=19 AND substr(confirmed_by_account,1,3)='ac-' AND substr(confirmed_by_account,4) NOT GLOB '*[^0-9a-f]*')),
    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),
    PRIMARY KEY (template_id, version)
);
CREATE INDEX plan_templates_principal_idx ON plan_templates(principal_id, template_id);
CREATE TRIGGER plan_templates_immutable_update BEFORE UPDATE ON plan_templates BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER plan_templates_immutable_delete BEFORE DELETE ON plan_templates BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TABLE plan_template_events (
    template_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    event_type TEXT NOT NULL CHECK(event_type IN ('REVOKED')),
    occurred_at TEXT NOT NULL CHECK(length(occurred_at) BETWEEN 10 AND 40),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),
    PRIMARY KEY (template_id, version, event_type),
    FOREIGN KEY (template_id, version) REFERENCES plan_templates(template_id, version)
);
CREATE TRIGGER plan_template_events_immutable_update BEFORE UPDATE ON plan_template_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER plan_template_events_immutable_delete BEFORE DELETE ON plan_template_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
PRAGMA user_version=62;
