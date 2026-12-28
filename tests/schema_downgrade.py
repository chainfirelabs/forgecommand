"""Test helpers: remove exactly the objects schemas 31/32 added, as a genuine older file would lack them."""
from __future__ import annotations

import sqlite3

# Exact public object names added by the current three additive migrations (68 to 70). Historical fixture-shape checks accept only these known additions.
SCHEMA68_70_OBJECTS = frozenset({
    "job_callback_registrations", "job_callback_registrations_no_delete", "job_callback_secrets", "job_callback_secrets_principal_idx", "job_callback_secrets_no_delete",
    "job_callbacks", "job_callbacks_open_idx", "job_callbacks_no_delete", "job_callback_deliveries", "job_callback_deliveries_due_idx", "job_callback_deliveries_no_delete",
    "job_callback_deliveries_identity",
    "runtime_questions", "runtime_questions_pending_idx", "runtime_questions_task_idx",
    "request_cloud_events", "request_cloud_events_request", "request_cloud_events_no_update", "request_cloud_events_no_delete",
    "plan_cloud_origins", "plan_cloud_origins_no_update", "plan_cloud_origins_no_delete",
})

# Exact public object names added by every migration after schema 70: schema 71 (FC-30, work projects) and each schema since, oldest first below.  Every new
# migration that adds an object adds its names here; tests/test_work_project_migration.py compares this set with what the migrations really create on top of
# schema 70, and tests/test_hygiene_package.py checks the same, so a missed edit fails there.  (FC-37.4, D-107: this set was named SCHEMA71_72_OBJECTS when it held
# only schemas 71 and 72; that name is kept below as an alias because older tests import it.)
OBJECTS_ADDED_AFTER_SCHEMA_70 = frozenset({
    "work_projects", "work_projects_owner_idx", "work_projects_activity_idx", "work_projects_identity", "work_projects_no_delete",
    "work_project_events", "work_project_events_project_idx", "work_project_events_no_update", "work_project_events_no_delete",
    "work_project_members", "work_project_members_one_owner_idx", "work_project_members_member_idx", "work_project_members_owner_row", "work_project_members_owner_fixed",
    "work_project_members_owner_kept", "work_project_member_events", "work_project_member_events_project_idx", "work_project_member_events_no_update", "work_project_member_events_no_delete",
    "work_project_repositories", "work_project_repositories_project_idx", "work_project_repositories_no_update", "work_project_repositories_no_delete",
    "work_project_requests", "work_project_requests_project_idx", "work_project_requests_no_update", "work_project_requests_no_delete",
    "work_project_plans", "work_project_plans_request_idx", "work_project_plans_no_update", "work_project_plans_no_delete",
    "project_messages", "project_messages_no_update", "project_messages_no_delete", "project_projector_cursors",
    # schema 72
    "project_instructions", "project_instructions_no_update", "project_instructions_no_delete", "project_instruction_events", "project_instruction_events_instruction_idx",
    "project_instruction_events_no_update", "project_instruction_events_no_delete", "decisions", "decisions_project_idx", "decisions_no_update", "decisions_no_delete",
    "decision_events", "decision_events_decision_idx", "decision_events_no_update", "decision_events_no_delete", "account_preferences", "account_preferences_no_delete",
    # schema 73 (FC-31.2): the work-project hold ledger
    "work_project_holds", "work_project_holds_project_idx", "work_project_holds_no_update", "work_project_holds_no_delete",
    # schema 74 (FC-32.1a): the purge ledger and its triggers (the recreated delete refusals keep their names, so they add none)
    "work_project_purges", "work_project_purges_no_delete", "work_project_purges_finish_once", "work_project_purges_only_when_due", "work_projects_purged_final",
    # schema 75 (FC-32.1b): the set-once trigger on the subject columns (the columns and the rebuilt ui_layouts add no object name)
    "work_projects_subject_once",
    # schema 76 (FC-32.2): the directory grant ledger, its indexes and triggers (the rebuilt decisions table keeps every name it had)
    "project_path_grants", "project_path_grants_project_idx", "project_path_grants_live_path_idx", "project_path_grants_no_delete", "project_path_grants_revoke_once", "project_path_grants_open_project",
    "project_path_grants_decision_matches", "project_path_grants_decision_allowed", "project_path_grants_limit",
    # schema 77 (FC-32.3): the record of the files a queued instruction holds, with its two triggers (the rebuilt decisions and request_documents tables keep every name they had)
    "project_instruction_documents", "project_instruction_documents_no_update", "project_instruction_documents_no_delete",
    # schema 78 (FC-33.2): the name claims and their two triggers, and the thread-lookup index (the tasks table gains a column; its name is not a new object)
    "task_name_allocations", "task_name_allocations_no_update", "task_name_allocations_no_delete", "project_messages_task_ref_idx",
    # schema 79 (FC-37.13b): the bindings of a person's folder to its managed repository, with its two triggers
    "folder_bindings", "folder_bindings_no_update", "folder_bindings_no_delete",
    # schema 80 (FC-37.13d1): the record of writing an approved result to a person's folder and its events, with their indexes and triggers
    "folder_writes", "folder_writes_repository_idx", "folder_writes_no_update", "folder_writes_no_delete",
    "folder_write_events", "folder_write_events_write_idx", "folder_write_events_started_once", "folder_write_events_ended_once", "folder_write_events_no_update", "folder_write_events_no_delete",
    # schema 81 (FC-43c1): the endpoint holds, their events and the per-attempt end checks, with the index and the triggers
    "endpoint_holds", "endpoint_holds_no_delete", "endpoint_hold_events", "endpoint_hold_events_endpoint_idx", "endpoint_hold_events_no_update", "endpoint_hold_events_no_delete",
    "attempt_end_checks", "attempt_end_checks_settle_once", "attempt_end_checks_no_delete",
    # schema 83 (FC-43g2): the end identities a machine showed at the end of a job, and the per-machine endpoint baselines with their events
    "machine_endpoint_baselines", "machine_endpoint_baselines_no_delete", "machine_endpoint_baselines_replace_only", "machine_endpoint_baseline_events",
    "machine_endpoint_baseline_events_idx", "machine_endpoint_baseline_events_no_update", "machine_endpoint_baseline_events_no_delete", "worker_job_end_identities",
    "worker_job_end_identities_no_update", "worker_job_end_identities_no_delete",
    # schema 84 (FC-46b): the telemetry grants and challenges, with the index and the triggers
    "machine_telemetry_grants", "machine_telemetry_grants_one_open", "machine_telemetry_grants_no_delete", "machine_telemetry_grants_end_only",
    "machine_telemetry_challenges", "machine_telemetry_challenges_idx", "machine_telemetry_challenges_no_update",
    # schema 85 (FC-40.1c1): the user documents, their versions and the sync runs, with the indexes and the triggers
    "user_documents", "user_documents_author_idx", "user_documents_no_update", "user_documents_no_delete",
    "user_document_versions", "user_document_versions_no_delete", "user_document_versions_prune_only",
    "docs_sync_runs", "docs_sync_runs_started_idx", "docs_sync_runs_no_update",
    # schema 88 (FC-20.4b2b1): the tool gateway record, with its index and its two triggers
    "tool_gateway_calls", "tool_gateway_calls_attempt_idx", "tool_gateway_calls_immutable_update", "tool_gateway_calls_immutable_delete",
    # schema 90 (QF-6e1): the insert trigger that ties a renewal key to an unattended job
    "fleet_requalify_jobs_renewal_key_insert",
    # schema 92 (FC-M2P2-PX1h-2a): the add journal, its two indexes and its three triggers (the owner table's delete trigger is changed, not added)
    "project_adds", "project_adds_in_flight_idx", "project_adds_state_idx", "project_adds_immutable_fields", "project_adds_legal_steps", "project_adds_no_delete",
    # schema 93 (FC-M2P2-PX1h-2b-R1b): the durable plan-read counter and its index
    "project_add_plan_reads", "project_add_plan_reads_account_idx",
    # schema 94 (FC-PX-11 W2a): the machine project record, the input replacement events, and the enrollment-epoch index and triggers (the input and identity columns are not objects)
    "machine_project_bases", "machine_project_bases_shipped_idx", "worker_job_input_events", "worker_job_input_events_no_update", "worker_job_input_events_no_delete",
    "machine_identities_enrollment_uuid_idx", "machine_identities_enrollment_uuid_new", "machine_identities_enrollment_uuid_once", "machine_identities_authority_epoch_up",
    # schema 95 (RC-F0-GRANT-NAME-AND-CONSENT): the live-name index of the grant ledger (the five columns are not objects; the revoke trigger is changed, not added)
    "project_path_grants_live_name_idx",
    # schema 96 (RC-S3b): the per-machine skills mismatch count and flag
    "machine_skills_flags",
    # schema 99 (RC-F3d): the per-machine folders mismatch count and flag
    "machine_folders_flags",
})
# The old name of OBJECTS_ADDED_AFTER_SCHEMA_70 (kept so older imports keep working; both names are one object).
SCHEMA71_72_OBJECTS = OBJECTS_ADDED_AFTER_SCHEMA_70
SCHEMA71_TABLES = ("work_projects", "work_project_events", "work_project_members", "work_project_member_events", "work_project_repositories", "work_project_requests",
                   "work_project_plans", "project_messages", "project_projector_cursors")
SCHEMA72_TABLES = ("project_instructions", "project_instruction_events", "decisions", "decision_events", "account_preferences")
SCHEMA73_TABLES = ("work_project_holds",)
SCHEMA74_TABLES = ("work_project_purges",)
SCHEMA76_TABLES = ("project_path_grants",)
SCHEMA77_TABLES = ("project_instruction_documents",)
SCHEMA78_TABLES = ("task_name_allocations",)
SCHEMA79_TABLES = ("folder_bindings",)
SCHEMA80_TABLES = ("folder_writes", "folder_write_events")
SCHEMA81_TABLES = ("endpoint_holds", "endpoint_hold_events", "attempt_end_checks")
SCHEMA84_TABLES = ("machine_telemetry_grants", "machine_telemetry_challenges")
SCHEMA85_TABLES = ("user_documents", "user_document_versions", "docs_sync_runs")
SCHEMA88_TABLES = ("tool_gateway_calls",)
SCHEMA92_TABLES = ("project_adds", "project_add_plan_reads", "machine_project_bases", "worker_job_input_events", "machine_skills_flags", "machine_folders_flags")      # (and schema 99's folders flag table, schema 96's skills flag table, and schema 93's plan-read counter: the chain's helper for schema 92 takes both off, so the older migration tests see one set)
SCHEMA83_TABLES = ("worker_job_end_identities", "machine_endpoint_baselines", "machine_endpoint_baseline_events")
TABLES_ADDED_AFTER_SCHEMA_70 = SCHEMA71_TABLES + SCHEMA72_TABLES + SCHEMA73_TABLES + SCHEMA74_TABLES + SCHEMA76_TABLES + SCHEMA77_TABLES + SCHEMA78_TABLES + SCHEMA79_TABLES + SCHEMA80_TABLES + SCHEMA81_TABLES + SCHEMA83_TABLES + SCHEMA84_TABLES + SCHEMA85_TABLES + SCHEMA88_TABLES + SCHEMA92_TABLES
SCHEMA71_72_TABLES = TABLES_ADDED_AFTER_SCHEMA_70      # (the old name; see OBJECTS_ADDED_AFTER_SCHEMA_70)
# Every object added by schemas 68 and later (68 to 70 and everything after 70): the historical shape checks of the older migration tests accept exactly these additions.
# (Its name says 68 to 72 because it was made when 72 was the newest schema; it keeps that spelling for the tests that import it.)
SCHEMA68_72_OBJECTS = SCHEMA68_70_OBJECTS | OBJECTS_ADDED_AFTER_SCHEMA_70

SCHEMA31_TABLES = ("machine_readiness_observations", "machine_manifest_imports")
SCHEMA31_INDEXES = (
    "leases_one_live_per_task_idx", "runtime_runs_machine_session_idx", "capability_claims_machine_idx",
    "leases_machine_state_idx", "machine_manifest_imports_machine_idx", "machine_readiness_observations_latest_idx",
)
SCHEMA31_COLUMN_TABLES = ("worker_capabilities", "capability_claims", "workers", "leases", "runtime_runs")


SCHEMA32_TABLES = ("result_transfer_events", "result_transfers")


RUNTIME_PROFILE_COLUMNS = "sequence_id,runtime_adapter_id,payload_sha256,payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason"


SCHEMA37_COLUMN_TABLES = ("attempts", "retry_decisions", "review_decisions", "integration_jobs", "environment_publication_intents")


SCHEMA38_COLUMNS = ("project_id", "dispatch_id", "lease_id", "machine_id", "runner_id", "capability_id", "review_decision_id",
                    "integration_job_id", "publication_intent_id", "effective_policy_digest", "outcome_class")


SCHEMA58_TABLES = ("machine_commands", "service_restarts", "declared_services", "ssh_sessions", "ssh_checks", "ssh_machine_configs")
SCHEMA57_TABLES = ("cluster_events", "cluster_pods", "pod_job_tokens", "cluster_checks", "cluster_configs")
SCHEMA56_TABLES = ("activity_events", "activity_streams", "recovered_work", "worker_job_commands", "worker_job_artifacts", "worker_job_inputs", "worker_jobs",
                   "machine_certificates", "machine_identity_events", "machine_identities", "enrollment_codes")


# The delete refusals as schemas 71 to 73 created them (schema 74 recreates each with a purge guard): (trigger, table, the text between the table and BEGIN, message).
_UNGUARDED_DELETE_TRIGGERS = tuple((f"{table}_no_delete", table, " ", "immutable ledger row") for table in (
    "work_project_repositories", "work_project_requests", "work_project_plans", "project_messages", "project_instructions", "project_instruction_events", "decisions", "decision_events",
    "work_project_holds", "work_project_events", "work_project_member_events")) + (("work_project_members_owner_kept", "work_project_members", " WHEN OLD.role='owner'\n", "the owner row cannot be removed"),)


# The triggers whose text differs between schema 73 and schema 74 (a comparison of a downgraded file with a fresh one leaves these out and checks the downgraded ones apart).
SCHEMA74_TRIGGER_KEYS = frozenset(("trigger", name) for name, _table, _when, _message in _UNGUARDED_DELETE_TRIGGERS) | {("trigger", "work_projects_purged_final")}


# The objects whose text differs between schema 76 and schema 75 (decisions was rebuilt with the wider source list: the rows, columns, indexes and triggers are the same, the table text differs in that list and in the
# quoted name a rename leaves).  A comparison that leaves out schema 75's changes leaves these out too.
# (Schema 77 rebuilt decisions again and request_documents with a wider type list, so the chain that takes schema 77 off first leaves the same two tables to compare apart.)
# Schema 87 added the hold-deadline column to fleet_requalify_jobs and widened its immutable-fields trigger; the helper takes both off again, leaving text that differs from a fresh install's.
# (Schema 89 rebuilt the table again, with a wider state list and three more columns, and widened the finished trigger; the helper rebuilds it as schema 87 had it, so the same differences remain.)
SCHEMA87_CHANGED_KEYS = frozenset({("table", "fleet_requalify_jobs"), ("trigger", "fleet_requalify_jobs_immutable_fields"), ("trigger", "fleet_requalify_jobs_immutable_finished"),
                                  ("table", "decisions"), ("trigger", "project_owners_immutable_delete"),
                                  ("table", "machine_identities"), ("table", "worker_job_inputs"), ("trigger", "worker_job_inputs_immutable_update"),
                                  ("table", "project_path_grants"), ("trigger", "project_path_grants_revoke_once")})      # (and schema 95's two: the grant ledger and its revoke trigger differ in text once the name and consent columns are taken off; and schema 94's three: the machine and input tables and the input update trigger differ in text once its columns and the one allowed replacement are taken off; and project_owners_immutable_delete: schema 92 changed its text, and the chain's first helper puts the older text back; and decisions: schema 91 widened its source list, and the helpers below put the older list back)
SCHEMA76_CHANGED_KEYS = SCHEMA87_CHANGED_KEYS | frozenset({("table", "decisions"), ("table", "request_documents"), ("table", "tasks")})      # (and tasks: schema 78 added its name column, which the helper takes off again)
# What schema 76 added (as (type, name) keys of sqlite_master): the ledger, its two indexes and its five triggers.  What schema 77 added is part of the same set: the helpers below take the two off together.
# What schema 78 added (FC-33.2): the two lookup indexes (the tasks table's own text is the same once its name column is taken off again).  It is part of the same set, so the helpers below take all three off together.
# What schema 79 added (FC-37.13b): the folder bindings table and its two triggers.  It is part of the same set, so the helpers below take it off with the rest.
# What schema 80 added (FC-37.13d1): the folder writes and their events, with four indexes and four triggers.  It is part of the same set, so the helpers below take it off first.
# What schema 83 added (FC-43g2): the baselines, their events, the index and the triggers (and the end identities table).  It is part of the same set, so the helpers take it off first.
SCHEMA84_NEW_KEYS = frozenset({("table", "machine_telemetry_grants"), ("index", "machine_telemetry_grants_one_open"), ("trigger", "machine_telemetry_grants_no_delete"),
                               ("trigger", "machine_telemetry_grants_end_only"), ("table", "machine_telemetry_challenges"), ("index", "machine_telemetry_challenges_idx"),
                               ("trigger", "machine_telemetry_challenges_no_update")})
# What schema 85 added (FC-40.1c1): the user documents, their versions and the sync runs, with the indexes and the triggers.  It is part of the same set, so the helpers take it off first.
SCHEMA85_NEW_KEYS = frozenset({("table", "user_documents"), ("index", "user_documents_author_idx"), ("trigger", "user_documents_no_update"), ("trigger", "user_documents_no_delete"),
                               ("table", "user_document_versions"), ("trigger", "user_document_versions_no_delete"), ("trigger", "user_document_versions_prune_only"),
                               ("table", "docs_sync_runs"), ("index", "docs_sync_runs_started_idx"), ("trigger", "docs_sync_runs_no_update")})
# What schema 88 added (FC-20.4b2b1): the tool gateway record, with its index and its two triggers.  It is part of the same set, so the helpers take it off first.
# (And schema 90's: the renewal-key insert trigger, which the rebuild of fleet_requalify_jobs by schema 89's helper takes off with the table.)
# What schema 92 added or changed (as (type, name) keys of sqlite_master): the add journal with its two indexes and three triggers, and the owner table's delete trigger (back as schema 46 wrote it).
SCHEMA92_NEW_KEYS = frozenset({("table", "project_adds"), ("index", "project_adds_in_flight_idx"), ("index", "project_adds_state_idx"), ("trigger", "project_adds_immutable_fields"),
                               ("trigger", "project_adds_legal_steps"), ("trigger", "project_adds_no_delete"),
                               ("table", "project_add_plan_reads"), ("index", "project_add_plan_reads_account_idx"),
                               ("table", "machine_project_bases"), ("index", "machine_project_bases_shipped_idx"), ("table", "worker_job_input_events"),
                               ("trigger", "worker_job_input_events_no_update"), ("trigger", "worker_job_input_events_no_delete"), ("index", "machine_identities_enrollment_uuid_idx"),
                               ("trigger", "machine_identities_enrollment_uuid_new"), ("trigger", "machine_identities_enrollment_uuid_once"), ("trigger", "machine_identities_authority_epoch_up"),
                               ("index", "project_path_grants_live_name_idx"), ("table", "machine_skills_flags"), ("table", "machine_folders_flags")})      # (and schema 93's counter, schema 95's live-name index and schema 96's skills flag table, taken off by the same helper)
SCHEMA92_CHANGED_KEYS = SCHEMA92_NEW_KEYS | {("trigger", "project_owners_immutable_delete"), ("table", "machine_identities"), ("table", "worker_job_inputs"), ("trigger", "worker_job_inputs_immutable_update"),
                                             ("table", "project_path_grants"), ("trigger", "project_path_grants_revoke_once")}      # (the owner trigger exists before and after; its text differs, so it is a changed key, not a new one)


SCHEMA90_NEW_KEYS = frozenset({("trigger", "fleet_requalify_jobs_renewal_key_insert")}) | SCHEMA92_NEW_KEYS      # (and schema 92's: the journal, which the chain's first helper takes off)
SCHEMA88_NEW_KEYS = frozenset({("table", "tool_gateway_calls"), ("index", "tool_gateway_calls_attempt_idx"), ("trigger", "tool_gateway_calls_immutable_update"), ("trigger", "tool_gateway_calls_immutable_delete")}) | SCHEMA90_NEW_KEYS
# What schema 84 added (FC-46b): the telemetry grants and challenges, with the indexes and the triggers.  It is part of the same set, so the helpers take it off first.
SCHEMA83_NEW_KEYS = frozenset({("table", "worker_job_end_identities"), ("trigger", "worker_job_end_identities_no_update"), ("trigger", "worker_job_end_identities_no_delete"),
                               ("table", "machine_endpoint_baselines"), ("trigger", "machine_endpoint_baselines_no_delete"), ("trigger", "machine_endpoint_baselines_replace_only"),
                               ("table", "machine_endpoint_baseline_events"), ("index", "machine_endpoint_baseline_events_idx"), ("trigger", "machine_endpoint_baseline_events_no_update"),
                               ("trigger", "machine_endpoint_baseline_events_no_delete")}) | SCHEMA84_NEW_KEYS | SCHEMA85_NEW_KEYS | SCHEMA88_NEW_KEYS
SCHEMA81_NEW_KEYS = frozenset({("table", "endpoint_holds"), ("trigger", "endpoint_holds_no_delete"), ("table", "endpoint_hold_events"), ("index", "endpoint_hold_events_endpoint_idx"),
                               ("trigger", "endpoint_hold_events_no_update"), ("trigger", "endpoint_hold_events_no_delete"), ("table", "attempt_end_checks"),
                               ("trigger", "attempt_end_checks_settle_once"), ("trigger", "attempt_end_checks_no_delete")}) | SCHEMA83_NEW_KEYS
SCHEMA80_NEW_KEYS = frozenset({("table", "folder_writes"), ("index", "folder_writes_repository_idx"), ("trigger", "folder_writes_no_update"), ("trigger", "folder_writes_no_delete"),
                               ("table", "folder_write_events"), ("index", "folder_write_events_write_idx"), ("index", "folder_write_events_started_once"), ("index", "folder_write_events_ended_once"),
                               ("trigger", "folder_write_events_no_update"), ("trigger", "folder_write_events_no_delete")}) | SCHEMA81_NEW_KEYS
SCHEMA79_NEW_KEYS = frozenset({("table", "folder_bindings"), ("trigger", "folder_bindings_no_update"), ("trigger", "folder_bindings_no_delete")}) | SCHEMA80_NEW_KEYS
SCHEMA78_NEW_KEYS = frozenset({("table", "task_name_allocations"), ("trigger", "task_name_allocations_no_update"), ("trigger", "task_name_allocations_no_delete"), ("index", "project_messages_task_ref_idx")}) | SCHEMA79_NEW_KEYS
SCHEMA77_NEW_KEYS = frozenset({("table", "project_instruction_documents"), ("trigger", "project_instruction_documents_no_update"), ("trigger", "project_instruction_documents_no_delete")}) | SCHEMA78_NEW_KEYS
SCHEMA76_NEW_KEYS = frozenset({("table", "project_path_grants"), ("index", "project_path_grants_project_idx"), ("index", "project_path_grants_live_path_idx")}
                              | {("trigger", f"project_path_grants_{name}") for name in ("no_delete", "revoke_once", "open_project", "decision_matches", "decision_allowed", "limit")}) | SCHEMA77_NEW_KEYS

# The objects whose text differs between schema 74 and schema 75 (work_projects gained three columns; ui_layouts was rebuilt with the folders page): a comparison of a downgraded file with a fresh one
# leaves these out, and the helper's own tests check them apart.  (Schema 76's change is left out with them: every comparison that needs the one needs the other.)
SCHEMA75_CHANGED_KEYS = frozenset({("table", "work_projects"), ("table", "ui_layouts"), ("trigger", "work_projects_subject_once")}) | SCHEMA76_CHANGED_KEYS

_PURGE_GUARD = "WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=OLD.work_project_id AND p.finished_at IS NULL) "


def drop_schema92_objects(connection: sqlite3.Connection) -> None:
    """Remove what schema 92 added (FC-M2P2-PX1h-2a): the add journal with its indexes and triggers, and the owner table's delete trigger as schema 46 wrote it.  Journal rows go with the table."""
    connection.execute("DROP TRIGGER IF EXISTS project_owners_immutable_delete")
    connection.execute("DROP TABLE IF EXISTS machine_skills_flags")      # (schema 96, RC-S3b: the skills flag rows go with the table)
    connection.execute("DROP TABLE IF EXISTS machine_folders_flags")      # (schema 99, RC-F3d: likewise the folders flag rows)
    # schema 95 (RC-F0-GRANT-NAME-AND-CONSENT): the grant's name and consent columns with the live-name index, and the revoke trigger as schema 76 wrote it (grants are kept)
    if "remote_ok" in {row[1] for row in connection.execute("PRAGMA table_info(project_path_grants)")}:
        connection.execute("DROP INDEX IF EXISTS project_path_grants_live_name_idx")
        connection.execute("DROP TRIGGER IF EXISTS project_path_grants_revoke_once")
        for column in ("remote_ok_by", "remote_ok_at", "require_memory", "remote_ok", "name"):      # (the checks of the first three name remote_ok, so it goes after them)
            connection.execute(f"ALTER TABLE project_path_grants DROP COLUMN {column}")
        connection.execute("CREATE TRIGGER project_path_grants_revoke_once BEFORE UPDATE ON project_path_grants\n"
                           "WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL OR NEW.revoke_reason IS NULL\n"
                           "  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.work_project_id IS NOT OLD.work_project_id OR NEW.path IS NOT OLD.path OR NEW.root IS NOT OLD.root\n"
                           "  OR NEW.decision_id IS NOT OLD.decision_id OR NEW.granted_by IS NOT OLD.granted_by OR NEW.granted_at IS NOT OLD.granted_at\n"
                           "BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")      # (the text as the schema-76 script writes it)
    # schema 94 (FC-PX-11 W2a): the project cache record and events, the two machine columns with their index and triggers, the two input columns with the replacement the update trigger allows
    connection.execute("DROP TABLE IF EXISTS machine_project_bases")
    connection.execute("DROP TABLE IF EXISTS worker_job_input_events")
    if "enrollment_uuid" in {row[1] for row in connection.execute("PRAGMA table_info(machine_identities)")}:
        for name in ("machine_identities_enrollment_uuid_new", "machine_identities_enrollment_uuid_once", "machine_identities_authority_epoch_up"):
            connection.execute(f"DROP TRIGGER IF EXISTS {name}")
        connection.execute("DROP INDEX IF EXISTS machine_identities_enrollment_uuid_idx")
        connection.execute("ALTER TABLE machine_identities DROP COLUMN enrollment_uuid")
        connection.execute("ALTER TABLE machine_identities DROP COLUMN authority_epoch")
    if "input_generation" in {row[1] for row in connection.execute("PRAGMA table_info(worker_job_inputs)")}:
        connection.execute("DROP TRIGGER IF EXISTS worker_job_inputs_immutable_update")
        connection.execute("ALTER TABLE worker_job_inputs DROP COLUMN prerequisites_json")
        connection.execute("ALTER TABLE worker_job_inputs DROP COLUMN input_generation")
        connection.execute("CREATE TRIGGER worker_job_inputs_immutable_update BEFORE UPDATE ON worker_job_inputs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("DROP TABLE IF EXISTS project_add_plan_reads")      # (schema 93's counter; its index goes with it)
    connection.execute("DROP TABLE IF EXISTS project_adds")      # (its indexes and triggers go with it)
    connection.execute("CREATE TRIGGER project_owners_immutable_delete BEFORE DELETE ON project_owners BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.commit()


def drop_schema91_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 92 is taken off first.  Then: remove what schema 91 added (POSTM2-P12-04 part 2): decisions goes back to the source list schema 77 gave it (an ``instruction_refused`` decision and its events go: nothing older can hold them);
    every other row is copied in its original order and every index and trigger is created again as schema 90 left it."""
    if not keep_newer:
        drop_schema92_objects(connection)
    old = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='decisions'").fetchone()[0]
    if "'instruction_refused'" not in old:
        return
    connection.execute("DROP TRIGGER IF EXISTS decision_events_no_delete")
    connection.execute("DROP TRIGGER IF EXISTS project_path_grants_decision_matches")
    connection.execute("DELETE FROM decision_events WHERE decision_id IN (SELECT decision_id FROM decisions WHERE source='instruction_refused')")
    connection.execute(old.replace('CREATE TABLE "decisions"', "CREATE TABLE decisions_v77", 1).replace(",'instruction_refused'", "", 1))
    columns = "decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at"
    connection.execute(f"INSERT INTO decisions_v77({columns}) SELECT {columns} FROM decisions WHERE source<>'instruction_refused' ORDER BY rowid")
    connection.execute("DROP TABLE decisions")
    connection.execute("ALTER TABLE decisions_v77 RENAME TO decisions")
    connection.execute("CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at)")
    connection.execute("CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions " + _PURGE_GUARD + "BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d "
                       "WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER project_path_grants_decision_matches BEFORE INSERT ON project_path_grants\nWHEN NOT EXISTS (SELECT 1 FROM decisions d WHERE d.decision_id=NEW.decision_id "
                       "AND d.work_project_id=NEW.work_project_id AND d.source='directory_access')\nBEGIN SELECT RAISE(ABORT,'a directory grant needs the directory decision of the same work project'); END")      # (the text as the script writes it)
    connection.commit()


def drop_schema90_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 91 added (and with it schema 92) is taken off first.  Then: remove what schema 90 added (QF-6e1): the renewal-key column and its insert trigger of fleet_requalify_jobs, with the immutable-fields trigger back as schema 89 made it.  Rows are kept."""
    if not keep_newer:
        drop_schema91_objects(connection)
    if "renewal_key" not in {row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}:
        return
    connection.executescript("""
DROP TRIGGER fleet_requalify_jobs_renewal_key_insert;
DROP TRIGGER fleet_requalify_jobs_immutable_fields;
ALTER TABLE fleet_requalify_jobs DROP COLUMN renewal_key;
CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.hold_deadline_at IS NOT OLD.hold_deadline_at AND (OLD.hold_deadline_at IS NULL OR NEW.hold_deadline_at IS NULL OR NEW.hold_deadline_at < OLD.hold_deadline_at))
  OR NEW.trigger IS NOT OLD.trigger OR NEW.renewal_setting_version IS NOT OLD.renewal_setting_version OR NEW.renewal_enabled_by IS NOT OLD.renewal_enabled_by
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
""")
    connection.commit()


def drop_schema89_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 90 added is taken off first.  Then: remove what schema 89 added (QF-6d1): fleet_requalify_jobs is rebuilt as schema 87 left it (no NEEDS_PERSON state, none of the three renewal columns).  Rows are copied; a NEEDS_PERSON job cannot be kept and is refused."""
    if not keep_newer:
        drop_schema90_objects(connection)
    if "trigger" not in {row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}:
        return
    connection.executescript("""
CREATE TABLE fleet_requalify_jobs_v87 (
    job_id TEXT PRIMARY KEY CHECK(length(job_id)=19 AND substr(job_id,1,3)='rj-' AND substr(job_id,4) NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING','ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED')),
    fleet_id TEXT NOT NULL CHECK(length(fleet_id) BETWEEN 1 AND 128),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    activation_event_id TEXT CHECK(activation_event_id IS NULL OR length(activation_event_id) BETWEEN 1 AND 128),
    cause TEXT NOT NULL CHECK(length(cause) BETWEEN 1 AND 64),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 160),
    owner_pid INTEGER CHECK(owner_pid IS NULL OR owner_pid>0),
    owner_start_ticks INTEGER CHECK(owner_start_ticks IS NULL OR owner_start_ticks>=0),
    dispatch_before_json TEXT NOT NULL CHECK(json_valid(dispatch_before_json) AND length(CAST(dispatch_before_json AS BLOB))<=1024),
    dispatch_changed_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(dispatch_changed_json) AND length(CAST(dispatch_changed_json AS BLOB))<=1024),
    dispatch_restored_at TEXT,
    endpoints_json TEXT NOT NULL CHECK(json_valid(endpoints_json) AND length(CAST(endpoints_json AS BLOB))<=131072),
    plan_json TEXT CHECK(plan_json IS NULL OR (json_valid(plan_json) AND length(CAST(plan_json AS BLOB))<=262144)),
    plan_digest TEXT CHECK(plan_digest IS NULL OR (length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*')),
    message TEXT NOT NULL DEFAULT '' CHECK(length(message)<=2000),
    cancel_requested_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT,
    hold_deadline_at TEXT CHECK(hold_deadline_at IS NULL OR length(hold_deadline_at) BETWEEN 20 AND 40),
    CHECK((state IN ('ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED'))=(finished_at IS NOT NULL)),
    CHECK(state NOT IN ('READY_TO_ACTIVATE','ACTIVATING','ACTIVATED') OR (plan_json IS NOT NULL AND plan_digest IS NOT NULL)),
    CHECK((cause='FIRST_ACTIVATION')=(activation_event_id IS NULL))
);
INSERT INTO fleet_requalify_jobs_v87 SELECT job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,dispatch_changed_json,dispatch_restored_at,endpoints_json,
    plan_json,plan_digest,message,cancel_requested_at,created_at,updated_at,finished_at,hold_deadline_at FROM fleet_requalify_jobs ORDER BY rowid;
DROP TABLE fleet_requalify_jobs;
ALTER TABLE fleet_requalify_jobs_v87 RENAME TO fleet_requalify_jobs;
CREATE UNIQUE INDEX fleet_requalify_jobs_one_active_idx ON fleet_requalify_jobs((1)) WHERE state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING');
CREATE INDEX fleet_requalify_jobs_created_idx ON fleet_requalify_jobs(created_at, job_id);
CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.hold_deadline_at IS NOT OLD.hold_deadline_at AND (OLD.hold_deadline_at IS NULL OR NEW.hold_deadline_at IS NULL OR NEW.hold_deadline_at < OLD.hold_deadline_at))
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_requalify_jobs_immutable_finished BEFORE UPDATE ON fleet_requalify_jobs
WHEN OLD.state IN ('ACTIVATED','DECLINED','FAILED','CANCELED','INTERRUPTED')
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER fleet_requalify_jobs_immutable_delete BEFORE DELETE ON fleet_requalify_jobs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
""")
    connection.commit()


def drop_schema88_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 89 is taken off first.  Then: remove exactly what schema 88 added (FC-20.4b2b1): the tool gateway record (the table takes its index and triggers with it)."""
    if not keep_newer:
        drop_schema89_objects(connection)
    connection.execute("DROP TABLE IF EXISTS tool_gateway_calls")
    connection.commit()


def drop_schema87_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 88 is taken off first.  Then: remove exactly what schema 87 added (QTA-d1b): the hold-deadline column of fleet_requalify_jobs, with the immutable-fields trigger back as schema 82 made it."""
    if not keep_newer:
        drop_schema88_objects(connection)
    if "hold_deadline_at" not in {row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}:
        return
    connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
    connection.execute("ALTER TABLE fleet_requalify_jobs DROP COLUMN hold_deadline_at")
    connection.execute("""CREATE TRIGGER fleet_requalify_jobs_immutable_fields BEFORE UPDATE ON fleet_requalify_jobs
WHEN NEW.job_id IS NOT OLD.job_id OR NEW.fleet_id IS NOT OLD.fleet_id OR NEW.manifest_digest IS NOT OLD.manifest_digest OR NEW.activation_event_id IS NOT OLD.activation_event_id
  OR NEW.cause IS NOT OLD.cause OR NEW.actor IS NOT OLD.actor OR NEW.dispatch_before_json IS NOT OLD.dispatch_before_json OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END""")
    connection.commit()


def drop_schema85_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 87 is taken off first.  Then: remove exactly what schema 85 added (FC-40.1c1): the sync runs, the document versions, then the documents (each table takes its indexes and triggers with it)."""
    if not keep_newer:
        drop_schema87_objects(connection)
    connection.execute("DROP TABLE IF EXISTS docs_sync_runs")
    connection.execute("DROP TABLE IF EXISTS user_document_versions")
    connection.execute("DROP TABLE IF EXISTS user_documents")
    connection.commit()


def drop_schema84_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 85 is taken off first.  Then: remove exactly what schema 84 added (FC-46b): the telemetry challenges and the telemetry grants (each table takes its index and triggers with it)."""
    if not keep_newer:
        drop_schema85_objects(connection)
    connection.execute("DROP TABLE IF EXISTS machine_telemetry_challenges")
    connection.execute("DROP TABLE IF EXISTS machine_telemetry_grants")
    connection.commit()


def drop_schema83_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 84 is taken off first.  Then: remove exactly what schema 83 added (FC-43g2): the baseline events, the baselines and the end identities (each table takes its index and triggers with it)."""
    if not keep_newer:
        drop_schema84_objects(connection)
    connection.execute("DROP TABLE IF EXISTS machine_endpoint_baseline_events")
    connection.execute("DROP TABLE IF EXISTS machine_endpoint_baselines")
    connection.execute("DROP TABLE IF EXISTS worker_job_end_identities")
    connection.commit()


def drop_schema81_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 83 added is taken off first.  Then: remove exactly what schema 81 added (FC-43c1): the attempt end checks, the endpoint hold events, then the endpoint holds (each table takes its index and triggers with it)."""
    if not keep_newer:
        drop_schema83_objects(connection)
    connection.execute("DROP TABLE IF EXISTS attempt_end_checks")
    connection.execute("DROP TABLE IF EXISTS endpoint_hold_events")
    connection.execute("DROP TABLE IF EXISTS endpoint_holds")
    connection.commit()


def drop_schema80_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 81 added is taken off first.  Then: remove exactly what schema 80 added (FC-37.13d1): the folder write events, then the folder writes (each table takes its indexes and triggers with it)."""
    if not keep_newer:
        drop_schema81_objects(connection)
    connection.execute("DROP TABLE IF EXISTS folder_write_events")
    connection.execute("DROP TABLE IF EXISTS folder_writes")
    connection.commit()


def drop_schema79_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 80 is taken off first.  Then: remove exactly what schema 79 added (FC-37.13b): the folder bindings (the table takes its two triggers with it)."""
    if not keep_newer:
        drop_schema80_objects(connection)
    connection.execute("DROP TABLE IF EXISTS folder_bindings")
    connection.commit()


def drop_schema78_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 79 added is taken off first.  Then: remove exactly what schema 78 added (FC-33.2): the name claims, the thread-lookup index and the task name column (the table text is what it was before the column was added)."""
    if not keep_newer:
        drop_schema79_objects(connection)
    connection.execute("DROP TABLE IF EXISTS task_name_allocations")
    connection.execute("DROP INDEX IF EXISTS project_messages_task_ref_idx")
    if any(row[1] == "display_name" for row in connection.execute("PRAGMA table_info(tasks)")):
        connection.execute("ALTER TABLE tasks DROP COLUMN display_name")
    connection.commit()


def drop_schema77_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Unless ``keep_newer``, what schema 78 added is taken off first.  Then: remove exactly what schema 77 added (the record of the files a queued instruction holds) and put decisions and request_documents back with the lists schema 76 and schema 50 gave them: every row that
    has one of the older values is copied in its original order (a cloud_analysis decision and its events go, and so does a word-processor document: nothing older can hold them).  Every index and trigger is
    created again as it was."""
    if not keep_newer:
        drop_schema78_objects(connection)
    connection.execute("DROP TABLE IF EXISTS project_instruction_documents")
    connection.execute("DROP TRIGGER IF EXISTS decision_events_no_delete")
    connection.execute("DROP TRIGGER IF EXISTS project_path_grants_decision_matches")
    connection.execute("""CREATE TABLE decisions_v76 (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy','directory_access')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
)""")
    connection.execute("DELETE FROM decision_events WHERE decision_id IN (SELECT decision_id FROM decisions WHERE source='cloud_analysis')")
    connection.execute("INSERT INTO decisions_v76(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) "
                       "SELECT decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at FROM decisions WHERE source<>'cloud_analysis' ORDER BY rowid")
    connection.execute("DROP TABLE decisions")
    connection.execute("ALTER TABLE decisions_v76 RENAME TO decisions")
    connection.execute("CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at)")
    connection.execute("CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions " + _PURGE_GUARD + "BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d "
                       "WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER project_path_grants_decision_matches BEFORE INSERT ON project_path_grants WHEN NOT EXISTS (SELECT 1 FROM decisions d WHERE d.decision_id=NEW.decision_id "
                       "AND d.work_project_id=NEW.work_project_id AND d.source='directory_access') BEGIN SELECT RAISE(ABORT,'a directory grant needs the directory decision of the same work project'); END")
    # request_documents: the nine types of schema 50; a word-processor document goes (its row cannot be deleted while it is attached, so the delete trigger is set aside for it)
    connection.execute("DROP TRIGGER IF EXISTS request_documents_no_delete_attached")
    connection.execute("DELETE FROM request_documents WHERE media_type='application/vnd.openxmlformats-officedocument.wordprocessingml.document'")
    old = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='request_documents'").fetchone()[0]
    widened = ",'application/vnd.openxmlformats-officedocument.wordprocessingml.document'"
    assert widened in old
    connection.execute(old.replace('CREATE TABLE "request_documents"', 'CREATE TABLE request_documents_v50', 1).replace(widened, "", 1))
    columns = "document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary,request_id,direction_id,attached_at,attached_by,sent_anyway,removed_at,removed_reason,text_digest,text_size,text_status,text_reason"
    connection.execute(f"INSERT INTO request_documents_v50({columns}) SELECT {columns} FROM request_documents ORDER BY rowid")
    triggers = [row[0] for row in connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name='request_documents'")]
    connection.execute("DROP TABLE request_documents")
    connection.execute("ALTER TABLE request_documents_v50 RENAME TO request_documents")
    connection.execute("CREATE INDEX request_documents_request_idx ON request_documents(request_id, document_id)")
    connection.execute("CREATE INDEX request_documents_uploader_idx ON request_documents(uploader, uploaded_at)")
    for sql in triggers:
        connection.execute(sql)
    connection.execute("CREATE TRIGGER request_documents_no_delete_attached BEFORE DELETE ON request_documents WHEN OLD.request_id IS NOT NULL BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.commit()


def drop_schema76_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly what schema 76 added (the directory grant ledger with its indexes and triggers) and put decisions back with the five-value source list schema 72 gave it, copying every row that has one of
    those five sources in its original order (a directory_access decision and its events go: nothing older can hold them).  The table's triggers are created again as schema 74 left them.  Unless ``keep_newer``,
    what schema 77 added is taken off first."""
    if not keep_newer:
        drop_schema77_objects(connection)
    connection.execute("DROP TABLE IF EXISTS project_path_grants")
    connection.execute("DROP TRIGGER IF EXISTS decision_events_no_delete")
    connection.execute("""CREATE TABLE decisions_v72 (
    decision_id TEXT PRIMARY KEY CHECK(length(decision_id)=19 AND substr(decision_id,1,3)='dc-' AND substr(decision_id,4) NOT GLOB '*[^0-9a-f]*'),
    work_project_id TEXT NOT NULL REFERENCES work_projects(work_project_id),
    source TEXT NOT NULL CHECK(source IN ('plan_confirmation','clarification','agent_question','rejection','policy')),
    source_ref TEXT NOT NULL CHECK(length(source_ref) BETWEEN 1 AND 200),
    blocks_json TEXT NOT NULL CHECK(json_valid(blocks_json) AND json_type(blocks_json)='array' AND length(CAST(blocks_json AS BLOB)) <= 4096),
    prompt TEXT NOT NULL CHECK(length(prompt) BETWEEN 1 AND 8000),
    recommended_json TEXT CHECK(recommended_json IS NULL OR (json_valid(recommended_json) AND json_type(recommended_json)='object' AND length(CAST(recommended_json AS BLOB)) <= 1024)),
    alternative_json TEXT CHECK(alternative_json IS NULL OR (json_valid(alternative_json) AND json_type(alternative_json)='object' AND length(CAST(alternative_json AS BLOB)) <= 1024)),
    allows_text INTEGER NOT NULL CHECK(allows_text IN (0,1)),
    created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40),
    UNIQUE(source, source_ref)
)""")
    connection.execute("DELETE FROM decision_events WHERE decision_id IN (SELECT decision_id FROM decisions WHERE source='directory_access')")
    connection.execute("INSERT INTO decisions_v72(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) "
                       "SELECT decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at FROM decisions WHERE source<>'directory_access' ORDER BY rowid")
    connection.execute("DROP TABLE decisions")
    connection.execute("ALTER TABLE decisions_v72 RENAME TO decisions")
    connection.execute("CREATE INDEX decisions_project_idx ON decisions(work_project_id, created_at)")
    connection.execute("CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions " + _PURGE_GUARD + "BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.execute("CREATE TRIGGER decision_events_no_delete BEFORE DELETE ON decision_events WHEN NOT EXISTS (SELECT 1 FROM work_project_purges p WHERE p.work_project_id=(SELECT d.work_project_id FROM decisions d "
                       "WHERE d.decision_id=OLD.decision_id) AND p.finished_at IS NULL) BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
    connection.commit()


def drop_schema75_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly what schema 75 added (the set-once trigger and the three subject columns of work_projects) and put ui_layouts back with the page list schema 64 gave it (the saved folders go; the
    Agent Map rows are copied unchanged, in their original order); unless ``keep_newer``, what schema 76 added first."""
    if not keep_newer:
        drop_schema76_objects(connection)
    connection.execute("DROP TRIGGER IF EXISTS work_projects_subject_once")
    for column in ("subject_group_event", "subject_ref", "subject_kind"):      # (the later columns' checks name the earlier ones, so they go first)
        if column in {row[1] for row in connection.execute("PRAGMA table_info(work_projects)")}:
            connection.execute(f"ALTER TABLE work_projects DROP COLUMN {column}")
    connection.execute("DELETE FROM ui_layouts WHERE page<>'agent-map'")
    connection.execute("""CREATE TABLE ui_layouts_v64 (
    owner_id TEXT NOT NULL CHECK(length(owner_id) BETWEEN 1 AND 200),
    project_id TEXT NOT NULL CHECK(length(project_id) <= 200),
    page TEXT NOT NULL CHECK(page IN ('agent-map')),
    layout_json TEXT NOT NULL CHECK(json_valid(layout_json) AND json_type(layout_json)='object' AND length(CAST(layout_json AS BLOB)) <= 65536),
    version INTEGER NOT NULL CHECK(version >= 1),
    updated_at TEXT NOT NULL CHECK(length(updated_at) BETWEEN 10 AND 40),
    PRIMARY KEY (owner_id, project_id, page)
)""")
    connection.execute("INSERT INTO ui_layouts_v64(owner_id,project_id,page,layout_json,version,updated_at) SELECT owner_id,project_id,page,layout_json,version,updated_at FROM ui_layouts ORDER BY rowid")
    connection.execute("DROP TABLE ui_layouts")
    connection.execute("ALTER TABLE ui_layouts_v64 RENAME TO ui_layouts")
    connection.commit()      # (the copy above is a data change, which opens a transaction; the helpers that follow only run statements that change the schema, and they must not be rolled back with it)


def drop_schema74_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly what schema 74 added (the purge ledger and its triggers, the work_projects tombstone guard) and put back the delete refusals as they were before it (and, unless ``keep_newer``, what schema 75 added)."""
    if not keep_newer:
        drop_schema75_objects(connection)
    connection.execute("DROP TABLE IF EXISTS work_project_purges")
    connection.execute("DROP TRIGGER IF EXISTS work_projects_purged_final")
    for name, table, when, message in _UNGUARDED_DELETE_TRIGGERS:
        connection.execute(f"DROP TRIGGER IF EXISTS {name}")
        connection.execute(f"CREATE TRIGGER {name} BEFORE DELETE ON {table}{when}BEGIN SELECT RAISE(ABORT,'{message}'); END")


def drop_schema73_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly the work-project hold ledger added in 73 (and, unless ``keep_newer``, what schema 74 added); its index and triggers go with it."""
    if not keep_newer:
        drop_schema74_objects(connection)
    connection.execute("DROP TABLE IF EXISTS work_project_holds")


def drop_schema72_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly the instruction, decision and preference tables added in 72 (the events first: they name the rows), and, unless ``keep_newer``, the schema-73 ledger; indexes and triggers go with them."""
    if not keep_newer:
        drop_schema73_objects(connection)
    for table in ("account_preferences", "decision_events", "decisions", "project_instruction_events", "project_instructions"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema71_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly the work-project tables added in 71 (and, unless ``keep_newer``, the schema-72 tables, which name them): the messages and the links that name a project or a request, then the members, the project events and the projects; indexes and triggers go with them."""
    if not keep_newer:
        drop_schema72_objects(connection)
    for table in ("project_projector_cursors", "project_messages", "work_project_plans", "work_project_requests", "work_project_repositories", "work_project_member_events",
                  "work_project_members", "work_project_events", "work_projects"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema70_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly the job-completion callback tables added in 70 (and, unless ``keep_newer``, the schema-71 work-project tables): the deliveries first (they name the per-job rows), then the per-job rows, the secrets and the registrations; indexes and triggers go with them."""
    if not keep_newer:
        drop_schema71_objects(connection)
    for table in ("job_callback_deliveries", "job_callbacks", "job_callback_secrets", "job_callback_registrations"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema69_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove exactly the scoped-cloud receipts and controller-classified plan provenance added in 69 (and, unless ``keep_newer``, the schema-70 callback tables, which name older tables)."""
    if not keep_newer:
        drop_schema70_objects(connection)
    connection.execute("DROP TABLE IF EXISTS request_cloud_events")
    connection.execute("DROP TABLE IF EXISTS plan_cloud_origins")


def drop_schema68_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Remove live runtime questions; a genuine older file also lacks schema-69 tables."""
    if not keep_newer:
        drop_schema69_objects(connection)
    connection.execute("DROP TABLE IF EXISTS runtime_questions")


def drop_schema67_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 67 (to a file with no assessment steps): the events table goes first (it names the tasks and attempts), then the steps table; their indexes and triggers go with them."""
    if not keep_newer:
        drop_schema68_objects(connection)
    connection.execute("DROP TABLE IF EXISTS assessment_run_events")
    connection.execute("DROP TABLE IF EXISTS task_assessment_steps")


def drop_schema66_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 66 (and so 67; to a file with no skill fixture runs): the one ledger table goes; its index and triggers go with it.  ``keep_newer`` leaves the schema-67 tables alone."""
    if not keep_newer:
        drop_schema67_objects(connection)
    connection.execute("DROP TABLE IF EXISTS skill_fixture_runs")


def drop_schema65_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 65 (and so 66; to a file with no task holds): the one ledger table goes; its index and triggers go with it.  ``keep_newer`` leaves the schema-66 table alone."""
    if not keep_newer:
        drop_schema66_objects(connection)
    connection.execute("DROP TABLE IF EXISTS task_hold_events")


def drop_schema64_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 64 (and so 65 and 66; to a file with no saved layouts): the one table goes.  ``keep_newer`` leaves the schema-65 and 66 tables alone."""
    if not keep_newer:
        drop_schema65_objects(connection)
    connection.execute("DROP TABLE IF EXISTS ui_layouts")


def drop_schema63_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 63 (and so 64, 65 and 66; to a file with no external jobs): the events table goes first (it names the jobs), then the jobs table; their indexes and triggers go with them.
    ``keep_newer`` leaves the schema-64, 65 and 66 tables alone."""
    if not keep_newer:
        drop_schema64_objects(connection)
    connection.execute("DROP TABLE IF EXISTS external_job_events")
    connection.execute("DROP TABLE IF EXISTS external_jobs")


def drop_schema62_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 62 (and so 63, 64, 65 and 66; to a file with no plan templates): the events table goes first (it names the templates), then the templates table; their index and triggers go with them.
    ``keep_newer`` leaves the schema-63, 64, 65 and 66 objects alone."""
    if not keep_newer:
        drop_schema63_objects(connection)
    connection.execute("DROP TABLE IF EXISTS plan_template_events")
    connection.execute("DROP TABLE IF EXISTS plan_templates")


def drop_schema61_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 61 (and so 62, 63, 64, 65 and 66; to a file with no tool-server probe results): the results table and its index and triggers go.  ``keep_newer`` leaves the schema-62, 63, 64, 65 and 66 objects alone."""
    if not keep_newer:
        drop_schema62_objects(connection)
    connection.execute("DROP TABLE IF EXISTS mcp_probe_results")


def drop_schema60_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 60 (and so 61, 62, 63, 64, 65 and 66; to a file with no cached skill lint verdicts): the verdict table and its index and triggers go.  ``keep_newer`` leaves the schema-61, 62, 63, 64, 65 and 66 objects alone."""
    if not keep_newer:
        drop_schema61_objects(connection)
    connection.execute("DROP TABLE IF EXISTS skill_lint_verdicts")


def drop_schema59_objects(connection: sqlite3.Connection, *, keep_newer: bool = False) -> None:
    """Downgrade past schema 59 (and so 60; to a file whose settings table holds documents of at most 32,768 characters): the table gets its schema-52 limit back (every version is copied; a document
    that could not have been stored in a schema-58 file makes the copy refuse).  ``keep_newer`` leaves the schema-60 and 61 objects alone (a file that says it is at the current schema but holds the old
    settings table)."""
    if not keep_newer:
        drop_schema60_objects(connection)
    if connection.execute("SELECT 1 FROM controller_settings_versions WHERE length(document_json) > 32768 LIMIT 1").fetchone() is not None:
        raise AssertionError("a settings document larger than 32,768 characters cannot be downgraded to schema 58")
    connection.executescript("""
        BEGIN;
        CREATE TABLE controller_settings_versions_v58 (
            version INTEGER PRIMARY KEY CHECK(version >= 1),
            document_json TEXT NOT NULL CHECK(length(document_json) BETWEEN 2 AND 32768),
            document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
            based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
            changed_at TEXT NOT NULL,
            changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)
        );
        INSERT INTO controller_settings_versions_v58 SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version;
        DROP TABLE controller_settings_versions;
        ALTER TABLE controller_settings_versions_v58 RENAME TO controller_settings_versions;
        CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        CREATE TRIGGER controller_settings_versions_immutable_delete BEFORE DELETE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        COMMIT;
    """)


def drop_schema58_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 58 (and so 59; to a file with no SSH machines or declared services): those tables go.  The SSH kind of a machine goes with the table that carries it when schema 56 is dropped as well;
    a downgrade that keeps schema 56 is not needed by any test."""
    drop_schema59_objects(connection)
    for table in SCHEMA58_TABLES:
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    connection.execute("DROP TRIGGER IF EXISTS api_keys_purpose_fixed")
    connection.execute("DROP TRIGGER IF EXISTS machine_certificates_not_for_ssh")
    if "purpose" in {row[1] for row in connection.execute("PRAGMA table_info(api_keys)")}:
        connection.execute("ALTER TABLE api_keys DROP COLUMN purpose")


def drop_schema57_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 57 (and so 58; to a file that has no clusters): the cluster tables go.  The kind of a machine, the isolation of a job and the job of a certificate go with the
    tables that carry them when schema 56 is dropped as well; a downgrade that keeps schema 56 is not needed by any test."""
    drop_schema58_objects(connection)
    for table in SCHEMA57_TABLES:
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema56_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 56 (and so 57): the machine identities, certificates, enrollment codes, worker jobs and the activity feed go."""
    drop_schema57_objects(connection)
    for table in SCHEMA56_TABLES:
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema55_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 55 (and so 56): the work sets, their members and the set decisions go, and dependencies loses the approved commit column."""
    drop_schema56_objects(connection)
    for table in ("change_set_decisions", "work_set_members", "work_sets"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    if "approved_sha" in {row[1] for row in connection.execute("PRAGMA table_info(dependencies)")}:
        connection.execute("ALTER TABLE dependencies DROP COLUMN approved_sha")


def drop_schema54_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 54 (and so 55): the controller-held policy documents, the profile assignments and the group tables go, and the capacity activation table gets its schema-33 source check back
    (every row is copied; an activation whose source is 'controller' could not exist in a schema-53 file, so the copy refuses one)."""
    drop_schema55_objects(connection)
    for table in ("repository_group_actions", "repository_group_events", "repository_profile_assignments", "policy_document_versions"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    if connection.execute("SELECT 1 FROM capacity_policy_activations WHERE source='controller' LIMIT 1").fetchone() is not None:
        raise AssertionError("a capacity activation made in the controller cannot be downgraded to schema 53")
    connection.executescript("""
        BEGIN;
        CREATE TABLE capacity_policy_activations_v53 (
            sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_digest TEXT NOT NULL CHECK(policy_digest NOT GLOB '*[^0-9a-f]*' AND length(policy_digest)=64),
            state TEXT NOT NULL CHECK(state IN ('VALID','INVALID')),
            payload_json TEXT CHECK(payload_json IS NULL OR (json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=65536)),
            source TEXT NOT NULL CHECK(source IN ('file','builtin-default')),
            reason TEXT NOT NULL,
            activated_at TEXT NOT NULL,
            activated_by TEXT NOT NULL,
            CHECK((state='VALID')=(payload_json IS NOT NULL))
        );
        INSERT INTO capacity_policy_activations_v53 SELECT sequence_id,policy_digest,state,payload_json,source,reason,activated_at,activated_by FROM capacity_policy_activations ORDER BY sequence_id;
        DROP TABLE capacity_policy_activations;
        ALTER TABLE capacity_policy_activations_v53 RENAME TO capacity_policy_activations;
        CREATE INDEX capacity_policy_activations_latest_idx ON capacity_policy_activations(sequence_id);
        CREATE TRIGGER capacity_policy_activations_immutable_update BEFORE UPDATE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        CREATE TRIGGER capacity_policy_activations_immutable_delete BEFORE DELETE ON capacity_policy_activations BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        COMMIT;
    """)


def drop_schema53_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 53 (and so 54): the stored keys, their versions and the entry attempts go, and job_route_evidence loses the two key columns."""
    drop_schema54_objects(connection)
    for table in ("api_key_entry_attempts", "api_key_versions", "api_keys"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    for column in ("key_version", "key_name"):
        if column in {row[1] for row in connection.execute("PRAGMA table_info(job_route_evidence)")}:
            connection.execute(f"ALTER TABLE job_route_evidence DROP COLUMN {column}")


def drop_schema52_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 52 (and so 53): the job qualifications, approval advice and route evidence go, and the settings table gets its schema-48 document limit (4,096 bytes) back
    (every version is copied; a document that could not have been stored in a schema-51 file makes the copy refuse)."""
    drop_schema53_objects(connection)
    for table in ("job_route_evidence", "approval_advice", "job_qualifications"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    if connection.execute("SELECT 1 FROM controller_settings_versions WHERE length(document_json) > 4096 LIMIT 1").fetchone() is not None:
        raise AssertionError("a settings document larger than 4,096 bytes cannot be downgraded to schema 51")
    connection.executescript("""
        BEGIN;
        CREATE TABLE controller_settings_versions_v51 (
            version INTEGER PRIMARY KEY CHECK(version >= 1),
            document_json TEXT NOT NULL CHECK(length(document_json) BETWEEN 2 AND 4096),
            document_digest TEXT NOT NULL CHECK(length(document_digest)=64 AND document_digest NOT GLOB '*[^0-9a-f]*'),
            based_on INTEGER NOT NULL CHECK(based_on >= 0 AND based_on < version),
            changed_at TEXT NOT NULL,
            changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)
        );
        INSERT INTO controller_settings_versions_v51 SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version;
        DROP TABLE controller_settings_versions;
        ALTER TABLE controller_settings_versions_v51 RENAME TO controller_settings_versions;
        CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        CREATE TRIGGER controller_settings_versions_immutable_delete BEFORE DELETE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        COMMIT;
    """)


def drop_schema51_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 51 (and so 52): the identity-provider links and pending sign-ins go, and the sign-in session table gets its schema-50 method check back (every row is copied;
    a session whose method is 'oidc' could not exist in a schema-50 file, so the copy refuses one)."""
    drop_schema52_objects(connection)
    for table in ("oidc_pending_states", "oidc_identities"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    if connection.execute("SELECT 1 FROM password_sessions WHERE method='oidc' LIMIT 1").fetchone() is not None:
        raise AssertionError("a sign-in session made through an identity provider cannot be downgraded to schema 50")
    connection.executescript("""
        BEGIN;
        CREATE TABLE password_sessions_v50 (
            session_id TEXT PRIMARY KEY CHECK(length(session_id)=16 AND session_id NOT GLOB '*[^0-9a-f]*'),
            secret_sha256 TEXT NOT NULL UNIQUE CHECK(length(secret_sha256)=64 AND secret_sha256 NOT GLOB '*[^0-9a-f]*'),
            account_id TEXT NOT NULL REFERENCES accounts(account_id),
            principal_id TEXT NOT NULL UNIQUE REFERENCES operator_principals(principal_id) CHECK(substr(principal_id,1,8)='session:'),
            remembered INTEGER NOT NULL CHECK(remembered IN (0,1)),
            method TEXT NOT NULL CHECK(method IN ('password','password+authenticator')),
            device_label TEXT NOT NULL CHECK(length(device_label) BETWEEN 1 AND 80),
            address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 100),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            ended_at TEXT,
            ended_reason TEXT CHECK(ended_reason IS NULL OR length(ended_reason) BETWEEN 1 AND 200),
            CHECK(expires_at > created_at),
            CHECK((ended_at IS NULL) = (ended_reason IS NULL))
        );
        INSERT INTO password_sessions_v50 SELECT session_id,secret_sha256,account_id,principal_id,remembered,method,device_label,address,created_at,expires_at,last_seen_at,ended_at,ended_reason
          FROM password_sessions ORDER BY rowid;
        DROP TABLE password_sessions;
        ALTER TABLE password_sessions_v50 RENAME TO password_sessions;
        CREATE INDEX password_sessions_account_idx ON password_sessions(account_id, ended_at);
        CREATE TRIGGER password_sessions_immutable_fields BEFORE UPDATE ON password_sessions
        WHEN NEW.session_id IS NOT OLD.session_id OR NEW.secret_sha256 IS NOT OLD.secret_sha256 OR NEW.account_id IS NOT OLD.account_id OR NEW.principal_id IS NOT OLD.principal_id
          OR NEW.remembered IS NOT OLD.remembered OR NEW.method IS NOT OLD.method OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
          OR (OLD.ended_at IS NOT NULL AND (NEW.ended_at IS NOT OLD.ended_at OR NEW.ended_reason IS NOT OLD.ended_reason))
        BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        CREATE TRIGGER password_sessions_immutable_delete BEFORE DELETE ON password_sessions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        COMMIT;
    """)


def drop_schema50_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 50 (and so 51): request documents, directions and the plan-to-request links (their triggers and indexes go with them)."""
    drop_schema51_objects(connection)
    for table in ("request_plan_links", "request_directions", "request_documents"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema49_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 49 (and so 50): password hashes, setup codes, authenticator records and sign-in sessions (their triggers and index go with them)."""
    drop_schema50_objects(connection)
    for table in ("password_sessions", "authenticators", "setup_codes", "password_credentials"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema48_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 48 (and so 49): the versioned controller settings and the repository cloud access ledger (their triggers and index go with them)."""
    drop_schema49_objects(connection)
    for table in ("repository_cloud_events", "controller_settings_versions"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema47_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 47 (and so 48): the emergency admin record, device restrictions and account removals (their triggers go with them)."""
    drop_schema48_objects(connection)
    for table in ("account_removals", "device_restrictions", "emergency_admin"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema46_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 46 (and so 47): people, their devices and per-project sharing (their triggers and indexes go with them).  Children first."""
    drop_schema47_objects(connection)
    for table in ("project_owners", "project_grants", "account_devices", "accounts"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema45_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 45 (and so 46): the Fleet requalification job record and the append-only token scope grants (their triggers and indexes go with them)."""
    drop_schema46_objects(connection)
    for table in ("fleet_requalify_jobs", "operator_token_scope_grants"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema43_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 43 (and so 45): Fleet ids hold versions.  Rebuild fleet_manifests with the schema-18 UNIQUE fleet_id (every row copied).

    Refuses when an id already holds more than one version, since such a file could not exist before schema 43.  Foreign keys are
    off on a plain test connection, so the parent table can be rebuilt under its own name (as the migration itself does).
    """
    drop_schema45_objects(connection)
    if connection.execute("SELECT 1 FROM fleet_manifests GROUP BY fleet_id HAVING COUNT(*)>1 LIMIT 1").fetchone() is not None:
        raise AssertionError("a Fleet id with several versions cannot be downgraded to schema 42")
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.executescript("""
        BEGIN;
        CREATE TABLE fleet_manifests_v42 (
          sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, fleet_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
          schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
          recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL
        );
        INSERT INTO fleet_manifests_v42(sequence_id,fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason) SELECT sequence_id,fleet_id,payload_sha256,schema_version,payload_json,recorded_at,recorded_by,reason FROM fleet_manifests ORDER BY sequence_id;
        DROP TABLE fleet_manifests;
        ALTER TABLE fleet_manifests_v42 RENAME TO fleet_manifests;
        CREATE UNIQUE INDEX fleet_manifests_id_digest_idx ON fleet_manifests(fleet_id,payload_sha256);
        CREATE TRIGGER fleet_manifests_immutable_update BEFORE UPDATE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        CREATE TRIGGER fleet_manifests_immutable_delete BEFORE DELETE ON fleet_manifests BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
        COMMIT;
    """)


def drop_schema42_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 42 (and so 43): the per-attempt qualification ledger (its triggers go with the table)."""
    drop_schema43_objects(connection)
    connection.execute("DROP TABLE IF EXISTS attempt_qualifications")


def drop_schema41_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 41 (and so 42): the lookup indexes and the attempt-unique benchmark trial index it added."""
    drop_schema42_objects(connection)
    for name in ("audit_events_event_type_task_idx", "audit_events_presentation_dedupe_idx", "environment_publication_intents_task_idx",
                 "result_transfers_task_idx", "benchmark_trials_attempt_unique_idx"):
        connection.execute(f"DROP INDEX IF EXISTS {name}")


def drop_schema40_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 40 (and so 41): the three append-only operations ledgers (their triggers go with them)."""
    drop_schema41_objects(connection)
    for table in ("cleanup_ledger", "backup_records", "upgrade_records"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema39_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 39: the operator/intent tables (their triggers and indexes go with them) and audit_events.intent_id.

    The schema-38 audit immutability triggers are left in place (schema 38 owns them).
    """
    drop_schema40_objects(connection)
    connection.execute("DROP INDEX IF EXISTS audit_events_intent_id_idx")
    if any(row[1] == "intent_id" for row in connection.execute("PRAGMA table_info(audit_events)")):
        connection.execute("ALTER TABLE audit_events DROP COLUMN intent_id")
    for table in ("controller_intents", "operator_token_events", "operator_tokens", "operator_principals"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema38_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 38 (and so 39): the audit immutability triggers, correlation indexes, and correlation columns."""
    drop_schema39_objects(connection)
    for operation in ("update", "delete"):
        connection.execute(f"DROP TRIGGER IF EXISTS audit_events_immutable_{operation}")
    for name in ("machine_id", "dispatch_id", "integration_job_id"):
        connection.execute(f"DROP INDEX IF EXISTS audit_events_{name}_idx")
    for column in SCHEMA38_COLUMNS:
        if any(row[1] == column for row in connection.execute("PRAGMA table_info(audit_events)")):
            connection.execute(f"ALTER TABLE audit_events DROP COLUMN {column}")


def drop_schema37_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 37 (and so 38): the effective policy ledger and the nullable column it added to five tables."""
    drop_schema38_objects(connection)
    for table in SCHEMA37_COLUMN_TABLES:
        connection.execute(f"DROP INDEX IF EXISTS {table}_effective_policy_idx")
        if any(row[1] == "effective_policy_digest" for row in connection.execute(f"PRAGMA table_info({table})")):
            connection.execute(f"ALTER TABLE {table} DROP COLUMN effective_policy_digest")
    connection.execute("DROP TABLE IF EXISTS effective_policies")


def drop_schema36_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 36 (and so 37): the benchmark harness tables (indexes and triggers go with them)."""
    drop_schema37_objects(connection)
    for table in ("benchmark_annotations", "benchmark_trials", "benchmark_task_sets", "benchmark_subjects"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema35_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 35 (and so 36): the review decision ledger (its indexes and triggers go with the table)."""
    drop_schema36_objects(connection)
    connection.execute("DROP TABLE IF EXISTS review_decisions")


def drop_schema34_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 34 (and so 35): drop the enablement ledger and restore the pre-34 runtime profile table shape."""
    drop_schema35_objects(connection)
    connection.execute("DROP TABLE IF EXISTS adapter_enablement_events")
    if "CHECK(adapter_kind='omp-acp')" in "".join(str(connection.execute("SELECT sql FROM sqlite_master WHERE name='runtime_adapter_profiles'").fetchone()[0]).split()):
        return
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("CREATE TABLE runtime_adapter_profiles_pre34 (sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, runtime_adapter_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64), payload_json TEXT NOT NULL CHECK(json_valid(payload_json)), schema_version TEXT NOT NULL CHECK(schema_version='1.0'), adapter_kind TEXT NOT NULL CHECK(adapter_kind='omp-acp'), adapter_protocol TEXT NOT NULL CHECK(adapter_protocol='acp-1'), recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL, UNIQUE(runtime_adapter_id,payload_sha256))")
    connection.execute(f"INSERT INTO runtime_adapter_profiles_pre34({RUNTIME_PROFILE_COLUMNS}) SELECT {RUNTIME_PROFILE_COLUMNS} FROM runtime_adapter_profiles ORDER BY sequence_id")
    connection.execute("DROP TABLE runtime_adapter_profiles")
    connection.execute("ALTER TABLE runtime_adapter_profiles_pre34 RENAME TO runtime_adapter_profiles")
    connection.execute("CREATE UNIQUE INDEX runtime_adapter_profile_ref_idx ON runtime_adapter_profiles(runtime_adapter_id,payload_sha256)")
    for operation in ("update", "delete"):
        connection.execute(f"CREATE TRIGGER runtime_adapter_profiles_immutable_{operation} BEFORE {operation.upper()} ON runtime_adapter_profiles BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")


def drop_schema33_objects(connection: sqlite3.Connection) -> None:
    drop_schema34_objects(connection)
    connection.execute("DROP TABLE IF EXISTS capacity_policy_activations")
    for column in ("dimension_vector_json", "capacity_policy_digest"):
        if any(row[1] == column for row in connection.execute("PRAGMA table_info(capability_claims)")):
            connection.execute(f"ALTER TABLE capability_claims DROP COLUMN {column}")


def drop_schema32_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 32, which necessarily removes schema 33 as well."""
    drop_schema33_objects(connection)
    for table in SCHEMA32_TABLES:  # dropping a table drops its indexes and triggers
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def drop_schema31_objects(connection: sqlite3.Connection) -> None:
    """Downgrade past schema 31, which necessarily removes schema 32 as well."""
    drop_schema32_objects(connection)
    for table in SCHEMA31_TABLES:
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    for index in SCHEMA31_INDEXES:
        connection.execute(f"DROP INDEX IF EXISTS {index}")
    for table in SCHEMA31_COLUMN_TABLES:
        if any(row[1] == "machine_id" for row in connection.execute(f"PRAGMA table_info({table})")):
            connection.execute(f"ALTER TABLE {table} DROP COLUMN machine_id")
