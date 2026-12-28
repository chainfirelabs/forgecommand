"""The Controller facade keeps its full method set while the behavior lives in mixin modules (FR-43).

``OWNERS`` records, for every attribute a Controller instance resolves (public and private, including class constants and
``__init__``), the module that defines it in the MRO.  A rename, a dropped method, a method that quietly changes owner, or a
new attribute fails here, so the decomposition can neither lose nor shadow behavior without the change being visible in review.
When a method is added or moved on purpose, update ``OWNERS`` in the same change.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import controller_seams
from forgecommand.controller import Controller

SKIP = {"__module__", "__dict__", "__weakref__", "__doc__", "__qualname__", "__firstlineno__", "__static_attributes__", "__annotations__"}
PACKAGE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
# module -> every Controller attribute that module defines (first definition in the MRO wins)
OWNERS: dict[str, tuple[str, ...]] = {
    "controller": (
        "MAX_ENVIRONMENT_REVIEW_REQUEST_BYTES", "MAX_ENVIRONMENT_REVIEW_RESPONSE_BYTES", "MAX_REVIEW_DIFF_PREVIEW_BYTES",
        "__init__", "_abandon_integration_jobs", "_activation_dispatch_grade", "_append_presentation_event", "_assign_unassigned_plan_nodes",
        "_capabilities", "_controller_file_digest", "_finish_repo_adds", "_machine_snapshots", "_persist_brief", "_project_origins", "_publish_registry", "_record_direct_task_transition",   # FC-41.4 NF3e2: _controller_file_digest, _project_origins and apply_live_settings
        "_refresh_dispatch_configuration", "_remove_unused_record", "_sync_configuration", "_task_presentation", "_transition_in_transaction",
        "activate_fleet", "active_fleet_id", "add_planned_repository", "add_task", "add_task_from_brief", "append_environment_spec", "append_fleet_manifest",
        "append_manual_publication_record", "apply_live_settings", "append_qualification_event", "append_qualification_record", "bind_planner_draft",
        "clear_capability_override", "confirm_fleet_activation", "contract_ledger_replay", "contract_publication_receipt",
        "contract_qualification_status", "deactivate_fleet", "decide_operation_approval", "fleet_list", "fleet_status", "from_root",
        "import_fleet_manifest", "list_capabilities", "objective_summary", "persist_objective", "plan_agent_tool_rollback", "plan_capability_override", "plan_fleet_activation", "fleet_required_confirmation_types",
        "pane_runtime_healthy", "prepare_objective", "qualification_status", "record_fleet_confirmation", "record_qualification", "refresh_capabilities", "register_repository",
        "resolve_capability_override", "revoke_qualification", "set_capability_override", "submit_objective",
        "supersede_qualification", "transition", "usable_fleet_records",
        "worker_listener_addresses",   # P10-03: the running worker listener's addresses, recorded by serve for the Admin enrollment command
    ),
    "environment_publication": (
        "_approve_environment_publication_local_locked", "_publication_exact_ref_observer", "_publication_facts",
        "_publication_get_url_argv", "_publication_git_read", "_publication_probe_argv", "_publication_repository_lock",
        "_publication_scan_gate", "_publication_successor", "_publication_transaction_recheck",
        "_registered_local_bare_publication_authority", "approve_environment_publication_local",
        "attest_environment_publication", "environment_publication_commands", "environment_publication_plan",
        "environment_publication_status", "verify_environment_publication",
    ),
    "environment_saga": (
        "_REVIEW_ROLES", "_append_environment_event", "_append_environment_terminal_events", "_cancel_dependents_of_canceled_parts","_default_environment_review_runner", "_environment_reviewer_list",
        "_environment_authority_export_on_connection", "_environment_dependency_evidence",
        "_environment_immutable_required_checks", "_environment_review_adapter", "_environment_review_evidence",
        "_evaluate_environment_on_connection", "_fail_environment_prepared", "_handle_environment_failure",
        "_persist_environment_review", "_prepare_environment_root", "_launch_environment_remote", "_qualified_reviewer_bundle", "_qualified_reviewer_intent",
        "_qualified_reviewer_profile", "_reconcile_environment_attempt", "_reconcile_unowned_environment_worktree",
        "_record_environment_secret_gate", "advance_environment_checks", "perform_environment_advance_requests", "_environment_checkout_moved", "_environment_description", "_environment_integration_check_running", "_review_environment_candidate", "_reviewer_execution_projection",
        "_reviewer_model_independent", "_reviewer_qualification_binding", "_select_environment_reviewer",
        "_stop_environment_for_human", "_stop_environment_for_human_on", "append_environment_host_binding", "environment_advance",
        "environment_authority_export", "environment_eligibility", "environment_execution_status", "execute_environment_saga",
        "import_legacy_repository_environment", "prepare_environment_saga",
    ),
    "dispatch": (
        "_acp_agent_tool", "_acp_dispatch_tool", "_record_agent_tool_refusal", "_dispatch_verdict", "_remote_agent_tool", "_verdict_agent_tool", "_active_fleet_binding", "_observe_before_claim", "_check_machine_before_claim", "_acquire_capability_claim", "_assigned_machine_id", "_capability_endpoint_id", "_capacity_refusal_details",
        "_claim_attempt_for_dispatch", "_dependencies_hold", "_dependency_entries", "_dependency_problem", "_refuse_stale_attempt", "_refuse_missing_pane_launch_files", "_sandbox_binds_descriptors", "_withdraw_ready_task", "_attempts_used", "_record_attempt_limit_reached", "_bound_line_base", "_line_problem", "_plan_defect_in_transaction", "maintain_project_lines", "_sweep_unbuilt_line_steps", "_cleanup_line_references", "_dispatch_base", "_dispatch_claimed_attempt", "_dispatch_task", "_enforce_group_membership", "_json_equal", "_machine_claim_refusal",
        "_dispatch_capability_id", "_enforce_plan_runnable", "_requalify_command", "_planned_role", "_qualification_verdict", "_record_capacity_refusal", "_record_dispatch_deferral", "_record_plan_defect",
        "_agent_configuration_for", "_machine_display_name", "_record_capability_unavailable", "_start_failure_book", "_start_waiting", "_clear_start_failures", "_note_start_failure", "_record_configuration_incompatible", "_record_dispatch_refusal", "_record_failure_in_transaction", "_record_qualification_exclusions", "_record_qualified_refusal", "_record_selection_exclusions", "_SELECTION_EXCLUSION_LIMIT", "_LOCAL_WAIT_REASONS", "_local_can_take_later", "needs_this_machine", "_step_uses", "_pre_claim_refusal", "_local_still_eligible","_SELECTION_REASON_LIMIT",
        "_refresh_request_context", "_regate_created_attempt", "_reclaim_unowned_worktree", "_release_attempt_dispatch_claim", "_release_capability_claim", "_request_context", "_selected_capability_for_task", "_without_reference_files", "apply_due_retries",
        "create_attempt", "dispatch_plan_ready", "dispatch_ready", "_dispatch_in_order", "_passed_over", "dispatch_task", "plan_ready_roots", "record_failure",
        "refresh_ready", "_takes_copy",
    ),
    "acp_runtime_controller": (
        "_DECLARABLE_STATES", "_acp_restart_proven_row", "_current_boot_id", "_leftover_process_ids", "_runner_end_recorded",   # P9-01: declare a run ended, previous-boot runs
        "FINALIZED_VERIFICATION_PER_TICK", "verify_finalized_results",
        "declare_run_ended", "declared_end_assessment", "end_runs_from_previous_boot",
        "_acp_failure_projection", "_acp_failure_shutdown_proven", "_agent_start_failure", "_acp_prelaunch_spawn_failure_proven",
        "_acp_natives_mount", "_acp_process_and_terminals_stopped", "_acp_runner_directory", "_acp_runtime_shutdown_proven",
        "_acp_verification_ready", "_active_runtime_rows", "_failed_acp_runtime_rows", "_keep_launched_supervisor", "_load_acp_runner_token",
        "_reconcile_authenticated_failed_acp_runtimes", "_record_release_withheld",
        "_release_acp_result_ownership_for_verification", "_release_rejected_acp_ownership",
        "_release_result_pending_acp_ownership", "_run_failed_outside_scope", "_stall_active_lease", "_start_acp_runtime", "_tui_pane_release_proof",
        "expire_stale_leases", "reap_acp_runner_directories", "reap_launched_supervisors", "reconcile_runtime", "sweep_runner_directories",
    ),
    "remote_dispatch": (
        "_active_remote_rows", "_cancel_remote", "_dispatch_remote", "_finalize_remote_cancel", "_inspect_remote",
        "_remote_adapter", "_remote_stage_inputs", "_remote_write_lease_rows", "_remote_launch",      # RC-E1: the three steps of a remote launch
        "_remote_record_running",      # FUN-01: the launched run recorded in one transaction (a reused session id is caught around it)

        "_resolve_remote_lease", "_suspend_remote_lease", "_task_targets_remote_machine", "reconcile_remote_machines",
        "refresh_machine_readiness", "register_machine_capability",
        "INTERRUPT_WAIT_SECONDS", "_AUTO_TRANSFER_PAUSE_SECONDS", "_perform_owed_interrupt_retry", "_reconcile_one_remote", "_reconcile_remote_row", "_auto_transfer_remote_result", "_continue_after_remote_transfer", "_continue_transferred_results", "_finalize_remote_interrupt", "_interrupt_remote",
        "_job_stop_kind", "_silent_for_too_long", "_stall_silent_machine", "_space_marker", "_space_stop_ran", "space_refused_uncharged", "_released_by_access_removal", "_never_accepted_proof", "_cache_release_marker", "cache_released_uncharged", "prerequisite_failed_uncharged",
    ),
    "results": (
        "_audit_result_normalization", "_awaits_controller_candidate_finalization", "_bound_result_path", "_candidate_finalization_lock",
        "_capture_cancel_requested_result", "_finalize_candidate_locked", "_load_bound_result_packet",
        "_observe_end_check", "_open_bound_result_packet", "_reject_or_defer_result", "_reject_result_artifact", "_require_result_commit_sha_shape", "_settle_end_check",
        "_validate_result_dispatch_binding", "finalize_candidate", "ingest_result",
    ),
    "review_pipeline": (
        "_DECISION_FIELDS", "_attempt_trust_refusal", "_automated_review_context", "_decision_record", "_derived_risk", "_escalate_automated_review",
        "_finish_model_review", "_insert_review_decision", "_model_review", "_needs_automated_review",
        "_persist_automated_review", "_prove_independence", "_redacted_request", "_repository_policy_profile", "_review_escalation",
        "_review_evidence", "_review_router", "_review_with_adapter", "_reviewer_configuration", "approval_advice", "assessment_runs", "check_runs", "job_routes", "_reviewer_allowlist_refusal", "_reviewer_context", "request_material_cloud_ok", "_reviewer_fallback", "_reviewer_routes_read_images",
        "_router_accepts", "_thaw_review_output", "_unreviewed_review", "continue_automated_pipeline", "run_automated_review",
        "_POST_VERIFICATION_REVIEW_STATES", "_candidate_still_held", "_controller_failure_words", "_escalate_after_controller_failure", "_evidence_digest",
        "_recover_controller_rejected_review", "_recover_controller_rejected_reviews", "_apply_recorded_review_decision", "_recover_stranded_review_rework", "_verified_candidate_intact",
    ),
    "verification_flow": (
        "_candidate_scan_evidence", "_checks_for_depth", "_classify_structured_failure", "_continue_post_verification",
        "_recover_interrupted_verification", "_verification_evidence_status", "_check_job_step", "advance_verifications", "dispatch_documentation", "verify_attempt",
        "verify_documentation", "_documentation_runtime_available", "_record_documentation_skipped", "_runtime_row_available", "_skip_stranded_documentation",
        "_require_current_attempt",   # REL-01: the current-attempt check inside each write
    ),
    "integration": (
        "integrate_ready", "integrate_task", "advance_integrations", "_integration_check_step", "_stop_integration_job", "_stop_integration_jobs_of_task",
        "_UNREVIEWED_WORDS", "_lacks_required_review", "_review_evidence_for_attempt", "_send_unreviewed_to_person",   # REL-01: review evidence for the attempt integrated
    ),
    "lifecycle_ops": (
        "_declare_ended_hint",   # P9-01
        "_requeue_after_reject",   # HO-WEB-15: a person's reject re-queues the step in the reject's own transaction
        "_settle_ended_pending_end_checks", "_REVIEW_DECISION_SOURCES", "_abandon_orphaned_integration_jobs", "_apply_approval", "_approval_merge_refusal", "_unmerged_base_refusal",
        "_finalize_interrupted_intents", "_metadata_flag", "_remote_action_policy_refusal", "_reset_interrupted_dispatches", "_sweep_cancelled_runner_directory",
        "_cancel_task_recorded", "_stop_check_job_for_cancel",   # FC-37.15f f1: cancel_task wraps it to count the stopped assessment runs
        "cancel_task", "gc_candidates", "interrupt_task", "pause_repository", "recover", "remote_action", "review_task", "set_switch",
        "task_detail",
    ),
    "capacity_controller": (
        "_capacity_admission", "_capacity_vector", "_enforce_dispatch_policy", "_sync_capacity_policy",
        "_task_capacity_demand", "abandon_machine", "capacity_report",
    ),
    "effective_policy_controller": (
        "_attempt_effective_policy", "_attempt_effective_policy_standalone", "_compose_repository_policy", "_correlation",
        "_load_recorded_effective_policy", "_record_effective_policy",
    ),
    "phase_faults": (
        "_note_open_fault", "carry_open_faults", "isolated_phase", "open_faults", "record_phase_fault", "record_row_fault",
    ),
    "policy_documents_controller": (
        "_init_policy_documents", "_policy_document", "_policy_heads", "_policy_object", "current_policy_versions", "policy", "policy_body", "registry",
        "repository_policy_profile", "retry_policy", "retry_policy_body",
    ),
    "cluster_machines": (
        "_advance_cluster_retest", "_cluster_approval_extra", "_cluster_cutoff", "_cluster_never_started", "_cluster_offer_patience", "_cluster_store", "_cluster_summary", "_judge_cluster_test", "_kube_adapter",
        "_record_cluster_test", "cluster_test_image_refusal",
        "cluster_add", "cluster_change", "cluster_check", "cluster_policy", "cluster_rbac", "cluster_show", "clusters", "reconcile_clusters",
    ),
    "ssh_machines": (
        "_advance_ssh_retest", "_record_ssh_test", "_ssh_approval_extra", "_ssh_client_override", "_ssh_key_store", "_ssh_store", "_ssh_test_version", "reconcile_ssh_machines", "ssh_add",
        "ssh_authorized_key", "ssh_change", "ssh_check", "ssh_connector", "ssh_machines", "ssh_sessions_manager", "ssh_show",
    ),
    "service_restart": (
        "_advance_commanded", "_advance_restart", "_advance_restarted", "_advance_testing", "_advance_waiting", "_declared_rows", "_finish_restart", "_interrupt_running", "_restart_checks",
        "_switch_words", "_update_restart", "_using_the_endpoint", "_worker_lists", "cancel_restart", "declare_service", "declared_service", "held_endpoints", "reconcile_service_restarts",
        "request_restart", "restart_preview", "service_restarts_enabled", "services_overview", "withdraw_service",
    ),
    "worker_machines": (
        "_advance_machine_test", "_begin_machine_test", "_enrollment", "_import_recovered_work", "_machine_manifest", "_machine_test_failed", "_refresh_machine_capabilities",
        "_refresh_machine_readiness_evidence", "_repository_known", "approve_machine", "complete_machine_approval", "create_enrollment_code", "enrollment", "reconcile_worker_machines",
        "refuse_machine", "revoke_machine",
    ),
    "result_transfer_controller": (
        "MAX_RESULT_BUNDLE_BYTES", "MAX_RESULT_PACKET_BYTES", "_ensure_transfer_worktree", "_fetch_artifact", "_materialize_transfer_documents",
        "_quarantine_and_ingest", "_read_transfer_packet", "_reject_transfer", "_result_transfer_lock", "_sent_back_by_end_check",
        "_result_transfer_runtime_dir", "_run_result_transfer", "_set_transfer_state", "_transfer_context", "_transfer_event",
        "MAX_TRANSIENT_TRANSFER_REJECTIONS", "alert_transfer_needs_person", "settle_transfer_outcome", "transfer_command", "transient_rejection_count", "_transfer_id", "_transfer_result_locked", "_transfer_row", "_transfer_rows", "_transfer_summary",
        "_write_quarantined_tree", "ingest_remote_result", "reconcile_result_transfers", "show_result_transfer",
        "transfer_result",
    ),
}
# The mixin modules extracted from controller.py; none of them may import the facade (the seams resolve it lazily instead).
EXTRACTED = (
    "environment_publication", "environment_saga", "dispatch", "acp_runtime_controller", "remote_dispatch", "results",
    "review_pipeline", "verification_flow", "integration", "lifecycle_ops",
)
SEAMS = (
    "endpoint_healthy", "netbird_available", "process_absent", "process_identity", "process_matches", "run_checks",
    "write_omp_acp_configuration", "HTTPConnection",
)


def resolved_owners() -> dict[str, str]:
    found: dict[str, str] = {}
    for klass in Controller.__mro__[:-1]:
        for name in vars(klass):
            if name not in SKIP and name not in found:
                found[name] = klass.__module__.removeprefix("forgecommand.")
    return found


class ControllerFacadeTests(unittest.TestCase):
    def test_every_attribute_resolves_to_the_recorded_module(self) -> None:
        expected = {name: module for module, names in OWNERS.items() for name in names}
        self.assertEqual(sum(len(names) for names in OWNERS.values()), len(expected), "an attribute is listed under two modules")
        actual = resolved_owners()
        self.assertEqual(sorted(set(expected) - set(actual)), [], "attributes the facade no longer resolves")
        self.assertEqual(sorted(set(actual) - set(expected)), [], "attributes missing from OWNERS (add them deliberately)")
        self.assertEqual({}, {name: (expected[name], actual[name]) for name in expected if expected[name] != actual[name]},
                         "an attribute resolves in a different module than recorded: (recorded, actual)")

    def test_public_and_private_method_sets_are_unchanged_by_the_decomposition(self) -> None:
        methods = {name for name, module in resolved_owners().items() if callable(getattr(Controller, name, None))}
        self.assertGreaterEqual(len(methods), 200)
        self.assertTrue({"dispatch_task", "verify_attempt", "integrate_task", "cancel_task", "recover", "ingest_result", "from_root",
                         "_dispatch_claimed_attempt", "_start_acp_runtime", "_finalize_candidate_locked", "_prepare_environment_root",
                         "_publication_facts", "_thaw_review_output", "gc_candidates"} <= methods)

    def test_facade_class_body_defines_only_the_recorded_facade_members(self) -> None:
        own = {name for name in vars(Controller) if name not in SKIP}
        self.assertEqual(set(OWNERS["controller"]), own)

    def test_extracted_modules_do_not_import_the_facade(self) -> None:
        for module in EXTRACTED:
            tree = ast.parse((PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertNotEqual("controller", node.module, f"{module} imports the facade")
                    self.assertFalse(node.level and node.module is None and any(a.name == "controller" for a in node.names), f"{module} imports the facade")

    def test_extracted_modules_reach_patchable_collaborators_only_through_the_seams(self) -> None:
        """A direct import would silently ignore a replacement made at ``forgecommand.controller.<name>``."""
        for module in EXTRACTED:
            tree = ast.parse((PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module != "controller_seams":
                    self.assertEqual([], [a.name for a in node.names if a.name in SEAMS], f"{module} imports a seam directly from {node.module}")

    def test_seams_forward_to_whatever_forgecommand_controller_currently_holds(self) -> None:
        import forgecommand.controller as facade
        for name in SEAMS:
            self.assertTrue(hasattr(facade, name), f"forgecommand.controller must keep {name} so it can be replaced there")
            sentinel = object()
            def replacement(*args, **kwargs):
                return (sentinel, args, tuple(sorted(kwargs)))
            with patch.object(facade, name, replacement):
                self.assertEqual((sentinel, (1, 2), ("k",)), getattr(controller_seams, name)(1, 2, k=3))


if __name__ == "__main__":
    unittest.main()
