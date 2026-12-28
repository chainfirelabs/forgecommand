from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import weakref
from contextlib import nullcontext
import dataclasses
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from pathlib import Path
from collections.abc import Sequence
from typing import Any, Callable

from . import __version__, carried_source, task_names
from .approval_gate import ApprovalContext, ApprovalDecision, OperationApprovalGate
from .adapter_contracts import AdapterRegistry, AssistantAdapterProfile
from .assistant_cancellation import AssistantCancellationLedger
from .assistant_invocations import AssistantInvocationRunner
from .assistant_lifecycle import AssistantLifecycleController
from .beta_execution_policy import BetaExecutionPolicy
from .capabilities import CapabilityRequirement, WorkerCapability, select_capability
from .config import Settings, load_object
from .contracts import TaskBrief
from .database import Database, ReadOnlyDatabase, utc_now
from .machines import LOCAL_MACHINE_ID, MachineAdapter, MachineRegistry, load_machine_snapshot
from .desktop_notifications import EVENT_TYPE as PRESENTATION_EVENT, REASON as PRESENTATION_REASON, presentation_details
from .contract_ledger import ContractLedger
from .fleet_lifecycle import FleetLifecycle
from .environment_contracts import EnvironmentSpec, FleetManifest, ManualPublicationRecord, QualificationEvent, QualificationRecord, canonical_json_bytes
from .errors import ConfigurationError, ConductorError
from .gitops import GitCoordinator
from .leases import LeaseManager
from .network import endpoint_healthy, netbird_available
from .orchestration import PlanSpec, create_minimal_plan, create_plan_from_spec, validate_plan_spec
from .scope import validate_scope_patterns
from .acp_runtime_controller import AcpRuntimeMixin
from .capacity_controller import CapacityMixin
from .dispatch import DispatchMixin
from .environment_publication import EnvironmentPublicationMixin
from .environment_saga import EnvironmentSagaMixin
from .integration import IntegrationMixin
from .lifecycle_ops import LifecycleOpsMixin
from .remote_dispatch import RemoteDispatchMixin
from .results import ResultsMixin
from .review_pipeline import ReviewPipelineMixin
from .verification_flow import VerificationFlowMixin
from .cluster_machines import ClusterMachineMixin
from .service_restart import ServiceRestartMixin
from .ssh_machines import SshMachineMixin
from .worker_machines import WorkerMachineMixin
from .controller_support import failure_class_for_exception, new_id
from .effective_policy_controller import EffectivePolicyMixin
from .operator_state import objective_effective_status, task_presentation
from .phase_faults import PhaseFaultMixin
from .policy_documents_controller import PolicyDocumentsMixin
from .policy_store import project_profiles
from .repositories import RepositoryRegistry
from .result_transfer_controller import ResultTransferMixin
from .repository_context import get_or_scan_context
from .runtime.herdr import HerdrRuntime
from .runtime.acp import ACPProcessRunner, OMPACPLaunch, RuntimeRunStore, process_absent, process_identity, process_matches, installed_omp_version, write_omp_acp_configuration
from .runtime.omp import OMPRuntime, adapter_id_spellings, canonical_capability_id, transport_adapter_id
from .states import TaskState, validate_transition
from .legacy_translation import environment_reviewer_supervisor_type, inspect_cli_identity
from .agent_routing import ReviewRouter
from .structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER
from .verification import run_checks


def _bounded(items: list[Any], *, limit: int = 20, width: int = 200) -> list[Any]:
    """A short copy of a list for an audit record: at most ``limit`` entries, each cut to ``width`` characters, and a count when more were left out."""
    kept = [item if not isinstance(item, (str, dict)) else (item[:width] if isinstance(item, str) else {str(k)[:width]: (v[:width] if isinstance(v, str) else v) for k, v in item.items()}) for item in items[:limit]]
    return kept + ([f"... and {len(items) - limit} more"] if len(items) > limit else [])


@dataclass(frozen=True)
class PreparedObjective:
    """An objective that passed every check and is ready to be written (``Controller.prepare_objective``); ``existing_plan_id`` is set instead when it already exists."""
    existing_plan_id: str | None = None
    brief: Any = None
    risk_class: str = "MEDIUM"
    documentation_policy: str = "auto"
    priority: int = 100
    attempt_limit: int = 3
    plan_spec: Any = None
    structured_invocation: Any = None
    run_intent: Any = None
    execution_profiles: Any = None
    context: Any = None
    plan: Any = None
    selections: Any = None


# Patchable seams: endpoint_healthy, netbird_available, process_absent, process_identity, process_matches, run_checks,
# write_omp_acp_configuration and HTTPConnection (imported above).  The mixins call them through forgecommand.controller_seams, which
# looks each one up on THIS module at call time, so replacing one here (as the deterministic tests do) takes effect for every mixin.
# Several are imported only for that purpose and are not used in this file; do not remove them.
assert PRESENTATION_EVENT == "OPERATOR_PRESENTATION_EVENT"  # the literal below must match the schema-41 partial index predicate
_PRESENTATION_DEDUPE_SQL = "SELECT 1 FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT' AND details_json=? LIMIT 1"


# Behavior lives in the mixin modules (FR-43); this class is the facade that owns construction, configuration sync, task intake,
# objectives, and the contract-ledger passthroughs.  The mixins are listed before the earlier ones so that a name defined in
# Controller itself, then in any mixin, resolves exactly as it did when the code lived in this file.
LOG = logging.getLogger(__name__)


_EVIDENCE_OWNERS: "weakref.WeakSet[Any]" = weakref.WeakSet()


def _read_carried_evidence(record: Any) -> bytes | None:
    """The process-wide reader of a carried record's evidence file: asks each live controller's own run directory and returns the bytes that hash to the record's digest.
    Controllers are held weakly, so a dropped controller leaves nothing behind; no live controller, no file, or no match is None (fail closed)."""
    from .qualification_run import read_local_evidence
    try:
        want = record.envelope.payload["evidence_digest"]
        for owner in list(_EVIDENCE_OWNERS):
            data = read_local_evidence(owner.settings, record)
            if data is not None and hashlib.sha256(data).hexdigest() == want:
                return data
    except (AttributeError, KeyError, TypeError):
        pass
    return None


class Controller(
    LifecycleOpsMixin, IntegrationMixin, VerificationFlowMixin, ReviewPipelineMixin, ResultsMixin, RemoteDispatchMixin,
    DispatchMixin, AcpRuntimeMixin, EnvironmentSagaMixin, EnvironmentPublicationMixin,
    CapacityMixin, EffectivePolicyMixin, ResultTransferMixin, PhaseFaultMixin, PolicyDocumentsMixin, WorkerMachineMixin, ClusterMachineMixin, SshMachineMixin, ServiceRestartMixin,
):
    MAX_REVIEW_DIFF_PREVIEW_BYTES = 12_000
    MAX_ENVIRONMENT_REVIEW_REQUEST_BYTES = 32 * 1024
    MAX_ENVIRONMENT_REVIEW_RESPONSE_BYTES = 16 * 1024
    # P10-03: the addresses of the running worker listener, which ``serve`` records for the Admin page's enrollment command (empty: none runs; None: not served here).
    worker_listener_addresses: tuple[str, ...] | None = None

    def _append_presentation_event(self, connection: Any, *, category: str, condition: str,
                                   source_kind: str, source_id: str, repository_id: str | None = None,
                                   task_id: str | None = None, attempt_id: str | None = None) -> None:
        """Append a lossy presentation signal in the authoritative transaction."""
        details = presentation_details(category, condition, source_kind, source_id)
        # The event type is written as a literal so SQLite can use the schema-41 partial index
        # (audit_events_presentation_dedupe_idx); a bound parameter cannot prove the index predicate, which left this
        # duplicate check scanning the whole audit trail inside the write lock.
        existing = connection.execute(
            _PRESENTATION_DEDUPE_SQL, (canonical_json_bytes(details).decode(),),
        ).fetchone()
        if existing is None:
            self.db.audit(connection, actor="controller", event_type=PRESENTATION_EVENT,
                          reason=PRESENTATION_REASON, controller_version=__version__, policy_version=self.policy.version,
                          repository_id=repository_id, task_id=task_id, attempt_id=attempt_id, details=details)

    def _record_direct_task_transition(self, connection: Any, *, task_id: str, repository_id: str,
                                       attempt_id: str | None, source: TaskState, target: TaskState,
                                       reason: str) -> int:
        """Persist a direct controller state edge and its optional presentation.

        Most lifecycle transitions use :meth:`transition`; internal recovery
        paths historically update the task row directly.  They remain equally
        authoritative and therefore need the same atomic audit/source-key
        boundary for covered terminal conditions.
        """
        validate_transition(source, target)
        connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (target, utc_now(), task_id))
        if source == TaskState.INTEGRATING:
            self._stop_integration_jobs_of_task(task_id, connection=connection)       # P6-02: signal the check job first (it never writes once told); a cancel then waits for its process
            self._abandon_integration_jobs(connection, task_id, reason=reason)
        audit_id = self.db.audit(
            connection, actor="controller", event_type="TASK_STATE_CHANGED", reason=reason,
            controller_version=__version__, policy_version=self.policy.version,
            repository_id=repository_id, task_id=task_id, attempt_id=attempt_id,
            details={"from": source, "to": target},
        )
        presentation = self._task_presentation(target)
        if presentation is not None:
            self._append_presentation_event(connection, category=presentation[0], condition=presentation[1],
                                            source_kind="TASK_STATE", source_id=str(audit_id),
                                            repository_id=repository_id, task_id=task_id, attempt_id=attempt_id)
        return audit_id

    @staticmethod
    def _abandon_integration_jobs(connection: Any, task_id: str, *, reason: str) -> int:
        """Close a task's live integration jobs in the caller's transaction (FR-01).

        Every edge out of INTEGRATING other than the integration outcome itself must release the
        one-writer slot; otherwise the repository stays "busy" and recovery cannot terminate.  The
        worktree and branch are preserved; only the job record is closed.
        """
        completed = connection.execute(
            "UPDATE integration_jobs SET status='ABANDONED',completed_at=?,verification_json=? "
            "WHERE task_id=? AND status IN ('QUEUED','RUNNING','RECONCILING')",
            (utc_now(), json.dumps({"abandoned": reason[:500]}, sort_keys=True), task_id),
        )
        return int(completed.rowcount or 0)

    @staticmethod
    def _task_presentation(target: TaskState) -> tuple[str, str] | None:
        return task_presentation(str(target))

    def _activation_dispatch_grade(self, connection: Any, record: Any, manifest: Any, now: datetime) -> str | None:
        """FC-48f1: Fleet activation accepts a qualification record only if dispatch would (running build, agent tool named and, on this machine, its stored copy intact)."""
        from .build_identity import controller_build
        from .qualification_gate import CONTROLLER_MACHINE, dispatch_capability_id, endpoint_machine, record_dispatch_grade, runtime_adapter_of
        from .runtime.agent_tool_store import AgentToolStore
        endpoint_id = str(record.envelope.payload["endpoint_id"])
        adapter = runtime_adapter_of(dispatch_capability_id(self.settings, endpoint_id))
        return record_dispatch_grade(connection, record, manifest, now, controller_build=controller_build(), runtime_adapter=adapter,
                                     store_lookup=AgentToolStore(self.settings.root).lookup,
                                     on_worker=endpoint_machine(self.settings, endpoint_id) != CONTROLLER_MACHINE)   # FC-48f4: a worker machine's bytes are its own

    def __init__(self, settings: Settings, *, read_only: bool = False):
        self.settings = settings
        _EVIDENCE_OWNERS.add(self)                     # QTA-d2a: carried records are judged from this controller's run evidence (weakly held, so nothing outlives it)
        carried_source.set_evidence_reader(_read_carried_evidence)
        self._registry_lock = threading.RLock()        # one writer of the repository registry file and of ``registry`` at a time (register_repository, add_planned_repository)
        self._settings_lock = threading.Lock()         # one writer of `settings` at a time; readers take the attribute once and see an old or a new whole Settings
        self.origin_holder: Any = None                 # NF3e2b: serve sets the authenticated listener's origin holder; a live apply of api_allow_origins updates it
        self.origin_projector: Callable[[tuple[str, ...]], None] | None = None   # rewrites the listener's diagnostic record from the holder
        self.activation_release_seams: Any = None      # a test seam for the fresh observation made when an activation releases a hold
        self.read_only = read_only
        if read_only:
            # A read projection: SQLite itself refuses every write, nothing is created, migrated, or
            # synchronized, and a missing or different-schema database is refused plainly (FR-04).
            self.db = ReadOnlyDatabase(settings.database)
        else:
            self.db = Database(settings.database)
            # Takes the controller lock itself, and only when a create/upgrade is actually needed.
            self.db.migrate(explicit_upgrade=self.settings.schema_upgrade == "explicit")
        pending_repo_adds: list[tuple[Path, str]] = []
        if not read_only:  # a crash during `repo add` may have left the registry file written but not recorded: settle it before the file is read
            from .repo_register import reconcile_files
            pending_repo_adds = reconcile_files(settings)
        self.registry_body = load_object(settings.registry)
        self.registry = RepositoryRegistry(settings.registry)
        # The policies, the retry rules and the capacity pools are the controller's own versioned documents (Stage 17b.3a, D-041): the first start imports the files as version 1,
        # and ``policy_body``, ``policy``, ``retry_policy_body`` and ``retry_policy`` are always the newest version (see policy_documents_controller).
        self._init_policy_documents()
        self.contract_ledger = ContractLedger(
            self.db, audit=self.db.audit, controller_version=__version__, policy_version=self.policy.version,
        )
        self.fleet_lifecycle = FleetLifecycle(
            self.db, self.contract_ledger, audit=self.db.audit,
            controller_version=__version__, policy_version=self.policy.version, dispatch_grade=self._activation_dispatch_grade, settings_of=lambda: self.settings,
        )
        self.git = GitCoordinator()
        # The pane-based runtime is an optional legacy adapter (D-030): it is constructed only when the configuration turns it on, and nothing asks it anything otherwise.
        self.herdr = HerdrRuntime(settings.herdr_session) if settings.legacy_pane_runtime_enabled else None
        self.machines = MachineRegistry(self.db)
        # No real remote adapter ships in this release; tests and later stages
        # install one.  Without it, remote work can never be contacted or released.
        self.machine_adapter: MachineAdapter | None = None
        # FC-43b1: how the end of an attempt reads its inference endpoint; ``None`` means the production sources (tests install seams that touch nothing outside their temp directory).
        self.end_check_seams: Any = None
        self.omp = OMPRuntime(
            executable=settings.omp_executable,
            configuration_root=str(settings.omp_configuration_root),
            launch_files=settings.legacy_pane_launch_files,
        )
        self.acp_store = RuntimeRunStore(self.db)
        self._acp_runners: dict[str, tuple[ACPProcessRunner, bytes]] = {}
        self._acp_version_inspector = installed_omp_version
        self._acp_supervisor_popen = subprocess.Popen
        # Tests inject a fake router.  Constructing the real adapter has no
        # network side effect; it is invoked only by an eligible controller
        # continuation after deterministic verification.
        self.review_router: ReviewRouter | None = None
        # The default remains local and fail-closed until an explicitly
        # authorized deployment adapter is installed by its operator.
        self.environment_review_runner = self._environment_review_adapter
        # Tests inject a monotonic clock to prove that the adapter has one
        # deadline rather than a fresh timeout for each socket operation.
        self.environment_review_clock = time.monotonic
        # The qualified schema-1.1 reviewer has its own closed lifecycle
        # bundle.  These seams exist solely for deterministic fake-process
        # tests; production retains the exact reviewed construction callbacks.
        self.environment_reviewer_identity_inspector = inspect_cli_identity
        self.environment_reviewer_supervisor_factory = environment_reviewer_supervisor_type("1.1")
        self.environment_reviewer_supervisor_kwargs: dict[str, Any] = {}
        self.environment_reviewer_lifecycle_factory = AssistantLifecycleController.create
        self.environment_reviewer_cancellation_factory = AssistantCancellationLedger
        self._environment_reviewer_bundles: dict[str, tuple[AssistantAdapterProfile, AssistantLifecycleController, AdapterRegistry, AssistantInvocationRunner]] = {}
        self.leases = LeaseManager(self.db)
        if not read_only:
            self._sync_configuration()
            self._sync_capacity_policy()
            self._finish_repo_adds(pending_repo_adds)
            from . import project_adds      # FC-M2P2-PX1h-2a (F6r2): settle every add the journal does not show as finished, under the registry lock, before anything is served; reads the registry, never writes it
            with self._registry_lock:
                try:
                    for item in project_adds.recover(self.settings, self.db, self.registry, controller_version=__version__, policy_version=self.policy.version):
                        LOG.warning("Project add %s was %s at start-up and is now %s (%s).", item["add_id"], item["from"], item["to"], item["note"])
                except Exception:  # noqa: BLE001 - fail closed: the rows stay as they were and the next start tries again
                    LOG.exception("The project add journal could not be read at start-up, so no add was settled.")

    def _finish_repo_adds(self, pending: list[tuple[Path, str]]) -> None:
        """Complete each ``repo add`` that reached the registry file before a stop: the row and the audit entry in one transaction, then the record is ``published``."""
        from .repo_register import mark_record
        for directory, repository_id in pending:
            try:
                if not self.db.query("SELECT 1 FROM audit_events WHERE event_type='REPOSITORY_REGISTERED' AND repository_id=?", (repository_id,)):
                    entry = self.registry.repositories[repository_id]
                    details = {"local_checkout": str(entry.local_checkout), "policy_profile": entry.policy_profile, "source": "repo add", "recovered_at_start": True}
                    self._sync_configuration(within=lambda connection: self.db.audit(  # noqa: B023 - run inside this loop pass
                        connection, actor="controller", event_type="REPOSITORY_REGISTERED", reason="repository added with repo add (completed when the controller started)",
                        controller_version=__version__, policy_version=self.policy.version, repository_id=repository_id, details=details))
                mark_record(directory, "published")
                LOG.warning("The repository %s is now registered in the database and audited; its record %s is published.", repository_id, directory)
            except Exception:  # noqa: BLE001 - fail closed: the record stays unfinished and the next start tries again
                LOG.exception("The repository %s could not be completed at start-up, so its record %s was left unfinished.", repository_id, directory)

    @classmethod
    def from_root(cls, root: str | Path, *, read_only: bool = False) -> "Controller":
        return cls(Settings.from_root(root), read_only=read_only)

    # These narrow controller-owned methods deliberately have no CLI, query,
    # scheduler, endpoint, or publication integration in Slice 2.
    def append_environment_spec(self, item: EnvironmentSpec, *, actor: str, reason: str, source: str = "NATIVE", legacy_repository_id: str | None = None) -> EnvironmentSpec:
        return self.contract_ledger.append_environment(item, actor=actor, reason=reason, source=source, legacy_repository_id=legacy_repository_id)

    def append_fleet_manifest(self, item: FleetManifest, *, actor: str, reason: str) -> FleetManifest:
        return self.contract_ledger.append_fleet(item, actor=actor, reason=reason)

    # Schema-19 fleet actions are intentionally controller-owned logical
    # evidence.  They do not touch worker_capabilities, endpoint TOML, routing,
    # services, configuration files, or runtime processes.
    def import_fleet_manifest(self, item: FleetManifest, *, actor: str, reason: str) -> FleetManifest:
        return self.contract_ledger.append_fleet(item, actor=actor, reason=reason)

    def plan_fleet_activation(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.plan_activation(**kwargs)

    def plan_agent_tool_rollback(self, *, confirmation_ids: Sequence[str] = ()) -> dict[str, Any]:
        """FC-48f2: plan the ACTIVE Fleet's previous activation again, with that activation's own qualification snapshot.

        The one dispatch-grade check is ``plan_activation``'s; when it refuses, say that requalification is needed.  Nothing is activated here.
        """
        from . import operator_commands as oc
        life = self.fleet_lifecycle
        active = life.active_activation()
        if active is None:
            raise ConfigurationError("No Fleet is active, so there is no activation to roll back. Nothing was changed. See `forgecommand fleet list`.")
        fleet_id = str(active["fleet_id"])
        previous = life.previous_activation(fleet_id)
        records = ", ".join(sorted(str(ref["qualification_id"]) for ref in previous["qualification_snapshot"]))
        try:
            return life.plan_activation(fleet_id=fleet_id, manifest_digest=previous["manifest_digest"], qualification_snapshot=previous["qualification_snapshot"], confirmation_ids=confirmation_ids)
        except ConfigurationError as exc:
            raise ConfigurationError(
                f"Fleet {fleet_id} was not rolled back: its previous activation ({previous['event_id']}, qualification records {records}) can no longer be restored. {exc} "
                "Restoring it would show models as ready that cannot take work. Nothing was activated and the Fleet keeps running its current activation. "
                f"Requalification is needed: run `{oc.requalify_fleet_command()}`, then plan and activate the Fleet again with `forgecommand fleet plan-activate`.") from exc

    def usable_fleet_records(self, **kwargs: Any) -> dict[tuple[str, str, str, str], Any]:
        return self.fleet_lifecycle.usable_records_for_manifest(**kwargs)

    def fleet_required_confirmation_types(self, plan: dict[str, Any]) -> list[str]:
        return self.fleet_lifecycle.required_confirmation_types(plan)

    def record_fleet_confirmation(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.record_confirmation(**kwargs)

    def confirm_fleet_activation(
        self, *, plan: dict[str, Any], confirmation_id: str,
        confirmation_type: str, expires_at: str, actor: str, reason: str,
    ) -> dict[str, Any]:
        """Append only a projection of a freshly re-derived activation plan.

        A confirmation intentionally has no caller-controlled fleet/digest
        fields.  It is evidence for the exact canonical plan, never an
        alternate activation authority.
        """
        if not isinstance(plan, dict):
            raise ConfigurationError("activation confirmation plan is invalid")
        fleet_id = plan.get("fleet_id")
        if not isinstance(fleet_id, str) or not fleet_id:
            raise ConfigurationError("activation confirmation plan is invalid")
        rebuilt = self.fleet_lifecycle.plan_activation(
            fleet_id=fleet_id,
            manifest_digest=plan.get("manifest_digest"),
            qualification_snapshot=plan.get("qualification_snapshot"),
            confirmation_ids=plan.get("confirmation_ids", ()),
            selected_capability_roles=plan.get("selected_capability_roles"),
        )
        if plan != rebuilt:
            raise ConfigurationError("activation confirmation plan is stale or malformed")
        return self.fleet_lifecycle.record_confirmation(
            confirmation_id=confirmation_id,
            confirmation_type=confirmation_type,
            fleet_id=rebuilt["fleet_id"],
            manifest_digest=rebuilt["manifest_digest"],
            plan_digest=rebuilt["plan_digest"],
            deployment_profile_id=rebuilt["deployment_profile_id"],
            network_posture_digest=hashlib.sha256(
                canonical_json_bytes(rebuilt["network_posture"])
            ).hexdigest(),
            expires_at=expires_at,
            actor=actor,
            reason=reason,
        )

    def activate_fleet(self, **kwargs: Any) -> dict[str, Any]:
        event = self.fleet_lifecycle.activate(**kwargs)
        # FC-43c2b: the activation is committed; a hold on an endpoint of the new manifest is released only on a fresh matching observation (outside any transaction).
        from .endpoint_release import release_after_activation
        from .qualification_gate import load_active_fleet
        with self.db.transaction(immediate=False) as connection:
            fleet, _reason = load_active_fleet(connection)
        if fleet is None:
            return event
        holds = release_after_activation(self.db, self.settings, list(fleet.endpoints), actor=str(kwargs.get("actor", "controller")), event_id=str(event.get("event_id", kwargs.get("event_id", ""))),
                                         seams=self.activation_release_seams)
        return {**event, "holds": holds} if holds else event

    def deactivate_fleet(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.deactivate(**kwargs)

    def fleet_status(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.status(**kwargs)

    def fleet_list(self) -> dict[str, Any]:
        return self.fleet_lifecycle.list_fleets()

    def active_fleet_id(self) -> str | None:
        active = self.fleet_lifecycle.active_activation()
        return None if active is None else str(active["fleet_id"])

    def append_qualification_record(self, item: QualificationRecord, *, actor: str, reason: str) -> QualificationRecord:
        return self.contract_ledger.append_qualification(item, actor=actor, reason=reason)

    # ``declared_actor`` is the operator label typed with --actor (FR-20).  The recorded actor is always the authenticated
    # principal; a document that names the label it was signed under is accepted, one naming anybody else is not.
    def record_qualification(self, item: QualificationRecord, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationRecord:
        if item.envelope.payload["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification actor does not match recording actor")
        from .qualification_run import verify_local_evidence  # F-030: run evidence under local:qualification/ must exist and match its digest
        verify_local_evidence(self.settings, item)
        return self.contract_ledger.append_qualification(item, actor=actor, reason=reason, declared_actor=declared_actor)

    def supersede_qualification(self, successor: QualificationRecord, event: QualificationEvent, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationRecord:
        if successor.envelope.payload["actor"] not in {actor, declared_actor} or event.envelope.payload["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification supersession actor does not match recording actor")
        from .qualification_run import verify_local_evidence
        verify_local_evidence(self.settings, successor)
        return self.contract_ledger.supersede_qualification(successor, event, actor=actor, reason=reason, declared_actor=declared_actor)

    def revoke_qualification(self, event: QualificationEvent, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationEvent:
        if event.envelope.payload["event_type"] != "REVOKED":
            raise ConfigurationError("qualification revoke requires a REVOKED event")
        if event.envelope.payload["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification revoke actor does not match recording actor")
        return self.contract_ledger.append_event(event, actor=actor, reason=reason, declared_actor=declared_actor)

    def qualification_status(self, record_id: str, fleet_id: str, *, now: datetime) -> str:
        return self.contract_ledger.qualification_status(record_id, fleet_id, now=now)

    def plan_capability_override(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.plan_override(**kwargs)

    def set_capability_override(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.set_override(**kwargs)

    def clear_capability_override(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.clear_override(**kwargs)

    def resolve_capability_override(self, **kwargs: Any) -> dict[str, Any]:
        return self.fleet_lifecycle.resolve_override(**kwargs)

    def append_qualification_event(self, item: QualificationEvent, *, actor: str, reason: str) -> QualificationEvent:
        return self.contract_ledger.append_event(item, actor=actor, reason=reason)

    def append_manual_publication_record(self, item: ManualPublicationRecord, *, actor: str, reason: str) -> ManualPublicationRecord:
        return self.contract_ledger.append_publication(item, actor=actor, reason=reason)

    def contract_ledger_replay(self) -> dict[str, list[str]]:
        return self.contract_ledger.replay_contract_ledger()

    def contract_qualification_status(self, record_id: str, fleet_id: str, *, now: datetime) -> str:
        return self.contract_ledger.qualification_status(record_id, fleet_id, now=now)

    def contract_publication_receipt(self, publication_id: str) -> str:
        return self.contract_ledger.publication_receipt(publication_id)

    @staticmethod
    def bind_planner_draft(brief: TaskBrief, draft_spec: PlanSpec) -> PlanSpec:
        """Bind the one controller-designated draft placeholder to brief truth.

        This is intentionally pure: adapters may validate an untrusted draft,
        but no planner output can become a persistable PlanSpec without this
        controller-owned canonical digest operation.
        """
        if draft_spec.brief_digest != PLANNER_BRIEF_DIGEST_PLACEHOLDER:
            raise ConductorError("planner draft must contain the controller brief digest placeholder")
        body = draft_spec.to_object()
        body["brief_digest"] = brief.digest
        try:
            bound = PlanSpec.from_object(body)
            validate_plan_spec(bound, brief)
        except ConfigurationError as exc:
            raise ConductorError("planner draft cannot bind to the immutable TaskBrief") from exc
        return bound

    def _sync_configuration(self, *, within: Callable[[Any], object] | None = None) -> None:
        """Persist configured state only when its canonical value changed.

        ``within`` is run with the open connection at the end of the same transaction, so a caller's own rows (the audit of a registration) commit or roll back
        together with the repositories rows.

        Controller construction is also the setup path for the read-only
        operator service.  Rewriting rows merely to refresh ``updated_at``
        makes starting that service a hidden database mutation, which defeats
        the presentation layer's read-only guarantee and obscures genuine
        configuration changes in audit/release evidence.
        """
        now = utc_now()
        with self.db.transaction() as connection:
            project_profiles(connection, self.policy_body, now)
            for repository_id, repo in self.registry.repositories.items():
                connection.execute(
                    """INSERT INTO repositories
                       (repository_id,schema_version,provider,owner_or_namespace,remote_url,
                        authoritative_remote,local_checkout,default_branch,visibility,
                        network_requirement,credential_profile,policy_profile,
                        integration_strategy,publication_targets_json,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(repository_id) DO UPDATE SET
                        schema_version=excluded.schema_version,
                        provider=excluded.provider, owner_or_namespace=excluded.owner_or_namespace,
                        remote_url=excluded.remote_url, authoritative_remote=excluded.authoritative_remote,
                        local_checkout=excluded.local_checkout, default_branch=excluded.default_branch,
                        visibility=excluded.visibility, network_requirement=excluded.network_requirement,
                        credential_profile=excluded.credential_profile, policy_profile=excluded.policy_profile,
                        integration_strategy=excluded.integration_strategy,
                        publication_targets_json=excluded.publication_targets_json,
                        updated_at=excluded.updated_at
                       WHERE repositories.schema_version IS NOT excluded.schema_version
                          OR repositories.provider IS NOT excluded.provider
                          OR repositories.owner_or_namespace IS NOT excluded.owner_or_namespace
                          OR repositories.remote_url IS NOT excluded.remote_url
                          OR repositories.authoritative_remote IS NOT excluded.authoritative_remote
                          OR repositories.local_checkout IS NOT excluded.local_checkout
                          OR repositories.default_branch IS NOT excluded.default_branch
                          OR repositories.visibility IS NOT excluded.visibility
                          OR repositories.network_requirement IS NOT excluded.network_requirement
                          OR repositories.credential_profile IS NOT excluded.credential_profile
                          OR repositories.policy_profile IS NOT excluded.policy_profile
                          OR repositories.integration_strategy IS NOT excluded.integration_strategy
                          OR repositories.publication_targets_json IS NOT excluded.publication_targets_json""",
                    (
                        repository_id, self.registry_body["schema_version"], repo.provider,
                        repo.owner_or_namespace, repo.remote_url, repo.authoritative_remote,
                        str(repo.local_checkout), repo.default_branch, repo.visibility,
                        repo.network_requirement, repo.credential_profile, repo.policy_profile,
                        repo.integration_strategy, json.dumps(repo.publication_targets), now, now,
                    ),
                )
            metadata = {
                "controller_version": __version__, "policy_version": self.policy.version,
                "retry_policy_version": self.retry_policy.version,
                "registry_version": self.registry.version, "rollout_mode": self.settings.rollout_mode,
                "inference_harness": self.settings.inference_primary_harness,
                "inference_model_identity": self.settings.inference_primary_model_identity,
            }
            for key, value in metadata.items():
                connection.execute(
                    "INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at "
                    "WHERE controller_metadata.value IS NOT excluded.value",
                    (key, value, now),
                )
            if within is not None:
                within(connection)

    def register_repository(self, repository_id: str, entry: dict[str, Any], *, actor: str, reason: str) -> None:
        """Add one repository to the registry file and to this running controller (D-023: a confirmed request made a new local project).

        The registry file is rewritten atomically (temporary file, fsync, rename) and read back through the registry parser; if the
        result does not parse the previous file is restored and nothing changes.  An id that is already registered is refused, so a
        registered repository is never replaced.  The change is audited and the repository is synchronized into the database.
        """
        if self.read_only:
            raise ConductorError("a read-only controller cannot register a repository")
        with self._registry_lock:
            path = Path(self.settings.registry)
            original = path.read_bytes()
            body = json.loads(original.decode("utf-8"))
            repositories = body.get("repositories")
            if not isinstance(repositories, dict):
                raise ConductorError("The repository registry file is not in the expected form, so no repository was registered.")
            if repositories.get(repository_id) is not None:
                raise ConductorError(f"Repository {repository_id!r} is already registered, so nothing was changed.")
            repositories[repository_id] = entry
            body["version"] = f"{datetime.now(UTC):%Y-%m-%d}.{len(repositories)}-{repository_id.rsplit('/', 1)[-1]}"[:64]
            self._publish_registry(path, (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8"), original, repository_id, entry, actor=actor, reason=reason, source=None)

    def _publish_registry(self, path: Path, data: bytes, original: bytes | None, repository_id: str, entry: dict[str, Any], *, actor: str, reason: str, source: str | None,
                          on_state: Callable[[str], None] | None = None, before_write: Callable[[], None] | None = None, after_write: Callable[[], None] | None = None) -> None:
        """The write and publish steps both registration routes share; the caller holds ``_registry_lock``.

        ``before_write`` (PX1h-2b F3r15) runs immediately before the registry replacement and ``after_write`` immediately after it; a raise from the first writes nothing, a raise from the second puts
        the previous registry back (``rolled_back``) before it propagates.

        Atomic write keeping the file's mode, read back through the registry parser, the previous file put back (or a new file removed) when it does not load; only after the
        read-back succeeds are ``registry`` and ``registry_body`` swapped, the repositories synchronized and the event audited.  If the swap, the synchronization or the audit
        fails after the file was written, everything is compensated (file, memory and the new repository's row) and ``ConductorError`` is raised: never half.  The capability
        refresh is best effort.  ``on_state`` is told ``written`` and then ``published`` or ``rolled_back``.
        """
        from .repo_register import _write
        note = on_state or (lambda _state: None)
        mode = path.stat().st_mode & 0o777 if original is not None else 0o600
        previous_registry, previous_body = self.registry, self.registry_body

        def put_back() -> None:
            if original is not None:
                _write(path, original, mode)
            else:
                path.unlink()
        with self.db.transaction() as connection:  # a row left by an earlier registration (the id may be gone from the file but not from its history)
            cursor = connection.execute("SELECT * FROM repositories WHERE repository_id=?", (repository_id,))
            columns = [column[0] for column in cursor.description]
            found = cursor.fetchone()
        previous_row = dict(zip(columns, tuple(found), strict=True)) if found is not None else None
        if before_write is not None:
            before_write()
        _write(path, data, mode)
        note("written")
        if after_write is not None:
            try:
                after_write()
            except BaseException:
                put_back()       # the project is not registered: the registry is exactly as it was (the same restore the read-back failure uses)
                note("rolled_back")
                raise
        try:
            registry = RepositoryRegistry(path)
            if repository_id not in registry.repositories:
                raise ConfigurationError("the new entry was not read back")
        except Exception as exc:
            put_back()  # restore: the registry must never be left unreadable
            note("rolled_back")
            raise ConductorError("The repository registry would not read back after adding the project, so the previous registry was restored and nothing was registered.") from exc
        details: dict[str, Any] = {"local_checkout": entry.get("local_checkout"), "policy_profile": entry.get("policy_profile")}
        if source is not None:
            details["source"] = source
        try:
            self.registry_body = load_object(path)
            self.registry = registry
            # the repositories rows and the audit entry commit together: a stop between them can never leave a row with no audit
            self._sync_configuration(within=lambda connection: self.db.audit(connection, actor=actor, event_type="REPOSITORY_REGISTERED", reason=reason[:300],
                                     controller_version=__version__, policy_version=self.policy.version, repository_id=repository_id, details=details))
        except BaseException as exc:
            self.registry, self.registry_body = previous_registry, previous_body
            try:
                put_back()
            finally:
                try:
                    with self.db.transaction() as connection:
                        if previous_row is None:
                            connection.execute("DELETE FROM repositories WHERE repository_id=?", (repository_id,))
                        else:  # history references this row: put its earlier values back, never delete it
                            restore = [name for name in previous_row if name != "repository_id"]
                            connection.execute(f"UPDATE repositories SET {','.join(f'{name}=?' for name in restore)} WHERE repository_id=?",  # noqa: S608 - names come from the table itself
                                               (*(previous_row[name] for name in restore), repository_id))
                    self._sync_configuration()
                except Exception:  # noqa: BLE001 - best effort: the file and the memory are already back
                    LOG.exception("rolling back the registration of %s could not restore its repositories row", repository_id)
                note("rolled_back")
            raise ConductorError("The repository could not be recorded after it was written, so the previous registry was restored and nothing was registered.") from exc
        note("published")
        try:
            self.refresh_capabilities()  # workers may use the new repository from the next dispatch on
        except Exception:  # noqa: BLE001 - the maintenance cycle refreshes capabilities again; registration itself is complete
            pass

    @staticmethod
    def _remove_unused_record(directory: Path, registry: Path, current: bytes | None) -> None:
        """PX1h-2b-R3 S4: remove the record directory of an add refused before the registry write, but only when the registry file is still exactly ``current`` (``None``: still absent).

        A file that was replaced or removed since the backup was copied, or a removal that fails, keeps the directory (record marked ``rolled_back``) and says so in the log.
        """
        from . import repo_register
        try:
            try:
                now: bytes | None = registry.read_bytes()
            except FileNotFoundError:
                now = None
            if now != current:
                raise OSError("the registry file is no longer the one the backup was taken from")
            shutil.rmtree(directory)
        except OSError as exc:
            repo_register.mark_record(directory, "rolled_back")
            LOG.warning("The add was refused before the registry was written, but its record directory %s was kept with its backup (%s).", directory, exc)

    def add_planned_repository(self, expected_digest: str, replan: Callable[[], dict[str, Any]], *, actor: str, journal: Any | None = None) -> dict[str, Any]:
        """FC-REPO-ADD-LIVE D3: register the checkout a ``repo_register.build`` plan describes, while this controller runs.

        Under the registry lock (the one ``register_repository`` takes): ``replan`` is run again and a digest that is not ``expected_digest`` refuses ``PLAN_STALE``; the file's
        bytes must still be the plan's (``CHANGED``); the backup and ``record.json`` are written under ``runtime/repo-add/``; then the shared write, read-back, publish and
        compensation steps.  The controller file lock is not taken: this process already holds it.

        ``journal`` (FC-M2P2-PX1h-2b-ii, F5r2/F6r2; ``project_add.Journal``) is the add journal of ``project.add``: ``start(plan)`` is committed before the write, ``done(add_id)`` after it
        (owner row and audit), ``abandon(add_id, reason)`` when the write fails; all inside the same lock.  If ``done`` fails after the registry was written the row stays ``started`` and the
        next start-up settles it (the registry lists the project, so recovery writes ``done``).
        """
        from . import repo_register
        if self.read_only:
            raise repo_register._no("CONTROLLER_READ_ONLY", "This controller is read-only, so it cannot register a repository.", "A read-only controller never writes its registry.", "use the controller that is not read-only.")
        from .model_change import ModelChangeRefusal
        with self._registry_lock:
            plan = replan()
            held = plan.get("_held")       # PX1h-2b F3r15: the descriptors the locked replan holds on the approved folder (project.add only); closed when this call ends
            try:
                if plan["digest"] != expected_digest:
                    raise repo_register._no("PLAN_STALE", "That digest is not this change's digest.", "The registry, the checkout or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
                if held is not None:
                    held.verify("before")      # F3r17: the first identity check runs before any durable preparation (journal row, record, backup)
                add_id = journal.start(plan) if journal is not None else None
                after_failed = [False]
                before_failed = [False]

                def folder_before() -> None:
                    assert held is not None
                    try:
                        held.verify("before")
                    except BaseException:
                        before_failed[0] = True
                        raise

                def folder_after() -> None:
                    assert held is not None
                    try:
                        held.verify("after")
                    except BaseException:
                        after_failed[0] = True
                        raise
                try:
                    directory, backup, current, _status = repo_register.write_records(self.settings, plan, actor=actor)
                    try:
                        self._publish_registry(Path(self.settings.registry), plan["_after"], current, plan["repository_id"], plan["entry"], actor=actor, reason="repository added with repo add", source="repo add",
                                               on_state=lambda state: repo_register.mark_record(directory, state), before_write=folder_before if held is not None else None,
                                               after_write=folder_after if held is not None else None)
                    except ModelChangeRefusal:
                        if before_failed[0]:        # F3r17: the registry was never replaced; R3 S4: the record and its backup go only while the file is still exactly the earlier one
                            self._remove_unused_record(directory, Path(self.settings.registry), current)
                        else:
                            repo_register.mark_record(directory, "rolled_back")
                        raise
                    except ConductorError as exc:
                        raise repo_register._no("WRITE_CHECK", "The registry was put back as it was, so nothing was registered.", str(exc)[:300], f"the record is {directory}.") from None
                    except BaseException:
                        repo_register.mark_record(directory, "rolled_back")
                        raise
                except BaseException as exc:
                    if journal is not None and add_id is not None:
                        try:
                            journal.abandon(add_id, (repo_register.FOLDER_CHANGED_AFTER if after_failed[0] else repo_register.FOLDER_CHANGED_BEFORE_WRITE if before_failed[0] else "") + f"the registry write failed ({type(exc).__name__}); nothing was registered")
                        except Exception:  # noqa: BLE001 - the original failure is the one to report; the row stays started and the next start-up settles it
                            LOG.exception("The add %s could not be marked abandoned.", add_id)
                    raise
                if journal is not None and add_id is not None:
                    try:
                        journal.done(add_id)
                    except Exception as exc:  # noqa: BLE001 - registered but not yet recorded as done: the next start-up finishes it
                        LOG.exception("The add %s was registered but its owner and audit could not be recorded.", add_id)
                        raise ConductorError("The project was added to the list of projects, but recording its owner failed. Restart the controller; it finishes the record at start-up. Do not add it again.") from exc
                return {"registry_file": str(self.settings.registry), "backup": str(backup) if backup else None, "record": str(directory / "record.json")}
            finally:
                if held is not None:
                    held.close()

    def apply_live_settings(self, *, actor: str = "controller", source: str = "admin") -> list[str]:
        """FC-41.4 NF3e2a: apply the three settings that change while work runs, from the saved ``controller.json``, and return the keys that changed.

        Only ``directory_grant_roots``, ``writable_folders`` and each current endpoint's ``capability_tier`` and ``max_risk`` (matched by ``endpoint_id``) are taken; no other setting or
        endpoint field is touched, and no lease, attempt or step configuration is read or written: a step already running keeps what it started with.  If the saved file does
        not load, nothing changes and the refusal is raised for the caller to say so.

        Order: under one lock the file is read and the new ``Settings`` computed; then ONE database transaction records the ``SETTINGS_APPLIED_LIVE`` audit (trigger ``source``,
        ``actor``, per-key before and after, the file's sha256) and writes a changed tier onto that endpoint's capability rows (local and remote), so a lowered tier can never
        stay dispatchable at the old one; only after that commit is ``self.settings`` replaced.  If the transaction fails nothing is published and ``ConductorError`` is raised.
        The capability refresh that follows is best effort.
        """
        root = self.settings.root
        with self._settings_lock:
            digest = self._controller_file_digest(root)
            fresh = Settings.from_root(root)
            if self._controller_file_digest(root) != digest:
                raise ConductorError("The saved controller settings changed while they were being read, so nothing was applied. They apply at the next dispatch cycle.")
            current = self.settings
            changes: dict[str, Any] = {}
            detail: dict[str, Any] = {}
            if fresh.directory_grant_roots != current.directory_grant_roots:
                changes["directory_grant_roots"] = fresh.directory_grant_roots
                detail["directory_grant_roots"] = {"before": _bounded(list(current.directory_grant_roots)), "after": _bounded(list(fresh.directory_grant_roots))}
            if fresh.writable_folders != current.writable_folders:
                changes["writable_folders"] = fresh.writable_folders
                detail["writable_folders"] = {"before": _bounded([item.to_fact() for item in current.writable_folders]), "after": _bounded([item.to_fact() for item in fresh.writable_folders])}
            if fresh.api_allow_origins != current.api_allow_origins:
                changes["api_allow_origins"] = fresh.api_allow_origins
                detail["api_allow_origins"] = {"before": _bounded(list(current.api_allow_origins)), "after": _bounded(list(fresh.api_allow_origins))}
            if fresh.project_roots != current.project_roots:       # PX-1h-1b: the approved locations and Git hosts for adding a project apply at once
                changes["project_roots"] = fresh.project_roots
                detail["project_roots"] = {"before": _bounded([item.to_fact() for item in current.project_roots]), "after": _bounded([item.to_fact() for item in fresh.project_roots])}
            if fresh.project_git_hosts != current.project_git_hosts:
                changes["project_git_hosts"] = fresh.project_git_hosts
                detail["project_git_hosts"] = {"before": len(current.project_git_hosts), "after": len(fresh.project_git_hosts)}
            if fresh.project_size_cap_mib != current.project_size_cap_mib:      # PX-1h-2b-ii (F1r2): a lowered cap must refuse an add planned under the old one, so it applies at once too
                changes["project_size_cap_mib"] = fresh.project_size_cap_mib
                detail["project_size_cap_mib"] = {"before": current.project_size_cap_mib, "after": fresh.project_size_cap_mib}
            if fresh.workspace_estimate_default_bytes != current.workspace_estimate_default_bytes:      # FC-PX-11 S2b: the next grant carries the new default estimate
                changes["workspace_estimate_default_bytes"] = fresh.workspace_estimate_default_bytes
                detail["workspace_estimate_default_bytes"] = {"before": current.workspace_estimate_default_bytes, "after": fresh.workspace_estimate_default_bytes}
            if fresh.remembered_sign_in_days != current.remembered_sign_in_days:      # AUTH-12: a lower remembered sign-in lifetime applies at once
                changes["remembered_sign_in_days"] = fresh.remembered_sign_in_days
                detail["remembered_sign_in_days"] = {"before": current.remembered_sign_in_days, "after": fresh.remembered_sign_in_days}
            tiers = {endpoint.endpoint_id: endpoint.capability_tier for endpoint in fresh.inference_endpoints}
            tier_moves = {endpoint.endpoint_id: (endpoint.capability_tier, tiers[endpoint.endpoint_id]) for endpoint in current.inference_endpoints
                          if tiers.get(endpoint.endpoint_id, endpoint.capability_tier) != endpoint.capability_tier}
            risks = {endpoint.endpoint_id: endpoint.max_risk for endpoint in fresh.inference_endpoints}      # HO-RUN-12: a model server's max risk applies at once too
            risk_moves = {endpoint.endpoint_id: (endpoint.max_risk, risks[endpoint.endpoint_id]) for endpoint in current.inference_endpoints
                          if risks.get(endpoint.endpoint_id, endpoint.max_risk) != endpoint.max_risk}
            if tier_moves or risk_moves:
                changes["inference_endpoints"] = tuple(replace(endpoint, capability_tier=tier_moves.get(endpoint.endpoint_id, (None, endpoint.capability_tier))[1],
                                                               max_risk=risk_moves.get(endpoint.endpoint_id, (None, endpoint.max_risk))[1])
                                                       for endpoint in current.inference_endpoints)
            if tier_moves:
                detail["capability_tier"] = {name: {"before": before, "after": after} for name, (before, after) in sorted(tier_moves.items())[:20]}
            if risk_moves:
                detail["max_risk"] = {name: {"before": before, "after": after} for name, (before, after) in sorted(risk_moves.items())[:20]}
            if not changes:
                return []
            keys = [key for key in ("directory_grant_roots", "writable_folders", "api_allow_origins", "project_roots", "project_git_hosts", "project_size_cap_mib", "workspace_estimate_default_bytes", "remembered_sign_in_days") if key in changes] + (["capability_tier"] if tier_moves else []) + (["max_risk"] if risk_moves else [])
            try:
                with self.db.transaction() as connection:
                    for endpoint_id, (_before, after) in tier_moves.items():
                        connection.execute(
                            "UPDATE worker_capabilities SET capability_tier=? WHERE CASE WHEN json_valid(evidence_json) THEN json_extract(evidence_json,'$.inference_endpoint_id') END=?",
                            (after, endpoint_id))
                    for endpoint_id, (_before, after) in risk_moves.items():      # (a lowered max risk can never stay dispatchable at the old one)
                        connection.execute(
                            "UPDATE worker_capabilities SET max_risk=? WHERE CASE WHEN json_valid(evidence_json) THEN json_extract(evidence_json,'$.inference_endpoint_id') END=?",
                            (after, endpoint_id))
                    self.db.audit(connection, actor=actor, event_type="SETTINGS_APPLIED_LIVE", reason="saved settings applied to the running controller without a restart",
                                  controller_version=__version__, policy_version=self.policy.version,
                                  details={"source": source, "actor": actor, "keys": keys, "changes": detail, "controller_json_sha256": digest})
            except sqlite3.Error as exc:
                raise ConductorError("The saved settings could not be recorded, so nothing was applied. They apply at the next dispatch cycle.") from exc
            self.settings = replace(current, **changes)         # published only after the audit and the capability rows are committed
            holder = self.origin_holder
            origins_changed = "api_allow_origins" in changes and holder is not None and holder.set_saved(fresh.api_allow_origins)     # the listener's very next request sees them
        if origins_changed:
            self._project_origins(holder)
        if tier_moves or risk_moves:
            try:
                self.refresh_capabilities()
            except Exception:  # noqa: BLE001 - the capability rows already carry the saved tier; the maintenance cycle refreshes the rest
                pass
        return keys

    def _project_origins(self, holder: Any) -> None:
        """NF3e2b: rewrite the listener's diagnostic record from the holder.  The holder already decides; if the write fails the change stands, and the failure is logged and audited in plain words."""
        projector = self.origin_projector
        if projector is None:
            return
        try:
            projector(holder.snapshot())
        except Exception as exc:  # noqa: BLE001 - a diagnostic file must never undo or block a saved change
            LOG.warning("the listener's address record could not be rewritten (%s); the new dashboard addresses are in force, but the doctor's listing may be out of date", type(exc).__name__)
            try:
                with self.db.transaction() as connection:
                    self.db.audit(connection, actor="controller", event_type="API_LISTENER_RECORD_STALE", reason="the dashboard addresses changed and apply now, but the listener's diagnostic record could not be rewritten",
                                  controller_version=__version__, policy_version=self.policy.version, details={"error": type(exc).__name__, "origins": _bounded(list(holder.snapshot()))})
            except Exception:  # noqa: BLE001
                LOG.warning("the stale listener record could not be audited either")

    @staticmethod
    def _controller_file_digest(root: Path) -> str:
        try:
            return hashlib.sha256((Path(root) / "config" / "controller.json").read_bytes()).hexdigest()
        except OSError:
            return "unreadable"

    def _refresh_dispatch_configuration(self, _again: int = 0) -> bool:
        """Reload dispatch settings only while no worker owns an active lease.

        The loopback service owns one Controller instance for its full lifetime.
        A changed controller configuration must therefore be observed before it
        selects a runtime for a newly-ready task.  Replacing the setting while
        a worker is active would make its durable runtime evidence ambiguous,
        so that condition fails closed and leaves scheduling paused for this
        controller instance.
        """
        refreshed = Settings.from_root(self.settings.root)

        def record_blocked(connection: Any, *, reason: str, details: dict[str, Any]) -> None:
            """Emit only the first contiguous configuration-outage edge."""
            prior = connection.execute(
                "SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'"
            ).fetchone()
            if prior is not None and prior["value"] == "true":
                return
            connection.execute(
                "INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                ("dispatch_configuration_reload_blocked", "true", utc_now()),
            )
            audit_id = self.db.audit(
                connection, actor="controller", event_type="DISPATCH_CONFIGURATION_RELOAD_BLOCKED",
                reason=reason, controller_version=__version__, policy_version=self.policy.version, details=details,
            )
            self._append_presentation_event(
                connection, category="BLOCKED", condition="BLOCKED",
                source_kind="CAPABILITY_AVAILABILITY", source_id=str(audit_id),
            )

        def differing_fields() -> list[str]:
            """Names only: a setting's value can hold an address or a secret and is never recorded here."""
            return sorted(f.name for f in dataclasses.fields(Settings) if getattr(refreshed, f.name) != getattr(self.settings, f.name))

        def clear_blocked(connection: Any) -> None:
            prior = connection.execute(
                "SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'"
            ).fetchone()
            if prior is None or prior["value"] != "true":
                return
            connection.execute(
                "INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                ("dispatch_configuration_reload_blocked", "false", utc_now()),
            )
        if refreshed == self.settings:
            # An idle cycle must not take the write lock: only a recorded "blocked" edge needs clearing (FR-39).
            flag = self.db.query("SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'")
            if flag and flag[0]["value"] == "true":
                with self.db.transaction() as connection:
                    clear_blocked(connection)
            return True
        structural_fields = (
            "root", "database", "registry", "policies", "retry_policy",
            "results_dir", "worktrees_dir", "integration_dir",
        )
        if any(getattr(refreshed, field) != getattr(self.settings, field) for field in structural_fields):
            with self.db.transaction() as connection:
                record_blocked(connection, reason="controller storage configuration changed; restart required before dispatch",
                               details={"fields": differing_fields(), "restart_required": True, "running": 0})
            return False
        active = self.db.query("SELECT COUNT(*) AS n FROM leases WHERE state IN ('ACTIVE','SUSPENDED')")
        if active and active[0]["n"]:
            try:
                self.apply_live_settings(source="dispatch-cycle")      # NF3e2a: the folder and tier settings apply even while a worker runs (a CLI save reaches the next cycle)
                refreshed = Settings.from_root(self.settings.root)
            except (ConductorError, sqlite3.Error):
                pass                            # the saved file is not loadable as a whole, or the record could not be written; nothing was applied and the full reload stays paused below
            if refreshed == self.settings:
                # NF3e2a-r1 S4: only live settings differed and they are applied now, so no configuration is left waiting for a drained controller.
                with self.db.transaction() as connection:
                    clear_blocked(connection)
                return True
            with self.db.transaction() as connection:
                record_blocked(connection, reason="saved settings apply when the running steps finish",
                               details={"loaded_transport": self.settings.omp_execution_transport,
                                        "configured_transport": refreshed.omp_execution_transport,
                                        "fields": differing_fields(), "running": active[0]["n"]})
            return False
        try:
            self.apply_live_settings(source="dispatch-cycle")      # NF3e2b: a command-line save of a live key (dashboard addresses among them) is applied, audited, before the full reload
            refreshed = Settings.from_root(self.settings.root)
        except (ConductorError, sqlite3.Error):
            pass
        if refreshed == self.settings:
            with self.db.transaction() as connection:
                clear_blocked(connection)
            return True
        prior_transport = self.settings.omp_execution_transport
        with self._settings_lock:
            # Read the file again inside the lock before publishing: a live save applied since `refreshed` was read must not be undone by this older reading.
            latest = Settings.from_root(self.settings.root)
            published = latest == refreshed
            origins_changed = False
            holder = self.origin_holder
            if published:
                self.settings = refreshed
                if holder is not None:      # the holder never disagrees with the published settings, even when the live apply above failed
                    origins_changed = holder.set_saved(refreshed.api_allow_origins)
        if origins_changed:
            self._project_origins(holder)
        if not published:
            return self._refresh_dispatch_configuration(_again + 1) if _again < 2 else False      # the file moved under this cycle; judge the newer one (fail closed after two tries)
        self.herdr = HerdrRuntime(self.settings.herdr_session) if self.settings.legacy_pane_runtime_enabled else None
        self.omp = OMPRuntime(
            executable=self.settings.omp_executable,
            configuration_root=str(self.settings.omp_configuration_root),
            launch_files=self.settings.legacy_pane_launch_files,
        )
        self._sync_configuration()
        self._sync_capacity_policy()
        self.refresh_capabilities()
        with self.db.transaction() as connection:
            clear_blocked(connection)
            self.db.audit(
                connection, actor="controller", event_type="DISPATCH_CONFIGURATION_RELOADED",
                reason="drained controller refreshed execution configuration before dispatch",
                controller_version=__version__, policy_version=self.policy.version,
                details={
                    "previous_transport": prior_transport,
                    "transport": self.settings.omp_execution_transport,
                    "inference_model": self.settings.inference_primary_model_identity,
                },
            )
        return True

    def transition(self, task_id: str, target: TaskState | str, *, actor: str, reason: str) -> None:
        with self.db.transaction() as connection:
            self._transition_in_transaction(connection, task_id, target, actor=actor, reason=reason)

    def _transition_in_transaction(
        self, connection: Any, task_id: str, target: TaskState | str, *, actor: str, reason: str,
        attempt_id: str | None = None, commit_sha: str | None = None,
    ) -> TaskState:
        """One validated state edge inside the caller's transaction; returns the source state.  ``attempt_id``/``commit_sha`` (a person's approval names what it approved) go on the audit row."""
        target = TaskState(target)
        row = connection.execute(
            "SELECT state, repository_id FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if row is None:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        source = TaskState(row["state"])
        validate_transition(source, target)
        connection.execute("UPDATE tasks SET state=?, updated_at=? WHERE task_id=?", (target, utc_now(), task_id))
        if source == TaskState.INTEGRATING:
            self._stop_integration_jobs_of_task(task_id, connection=connection)       # P6-02: signal the check job first (it never writes once told); a cancel then waits for its process
            self._abandon_integration_jobs(connection, task_id, reason=reason)
        audit_id = self.db.audit(
            connection, actor=actor, event_type="TASK_STATE_CHANGED", reason=reason,
            controller_version=__version__, policy_version=self.policy.version,
            repository_id=row["repository_id"], task_id=task_id, attempt_id=attempt_id, commit_sha=commit_sha,
            details={"from": source, "to": target},
        )
        presentation = self._task_presentation(target)
        if presentation is not None:
            self._append_presentation_event(connection, category=presentation[0], condition=presentation[1],
                                            source_kind="TASK_STATE", source_id=str(audit_id),
                                            repository_id=row["repository_id"], task_id=task_id)
        return source

    def decide_operation_approval(self, attempt_id: str, request: dict[str, Any]) -> ApprovalDecision:
        """Evaluate one exact ACP request through the controller-owned gate.

        This is intentionally not a public CLI action: only a controller-owned
        ACP runtime may call it after it has bound the active session to the
        immutable attempt.  Unknown, missing, or mismatched state is rejected.
        """
        rows = self.db.query(
            """SELECT a.task_id,a.dispatch_id,w.worktree_path,t.allowed_write_scope_json
               FROM attempts a JOIN worktrees w ON w.attempt_id=a.attempt_id
               JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?""",
            (attempt_id,),
        )
        if len(rows) != 1:
            raise ConductorError("operation approval requires one persisted attempt worktree")
        row = rows[0]
        scope = json.loads(row["allowed_write_scope_json"])
        if not isinstance(scope, list) or not all(isinstance(item, str) for item in scope):
            raise ConductorError("operation approval found malformed persisted write scope")
        return OperationApprovalGate(
            self.db,
            ApprovalContext(
                task_id=row["task_id"], attempt_id=attempt_id, dispatch_id=row["dispatch_id"],
                worktree_path=Path(row["worktree_path"]), allowed_write_scope=tuple(scope),
            ),
            policy_version=self.policy.version,
        ).decide(request)

    def add_task(
        self,
        *,
        task_id: str,
        repository_id: str,
        objective: str,
        risk_class: str,
        documentation_policy: str = "auto",
        allowed_write_scope: list[str] | None = None,
        required_checks: list[str] | None = None,
        dependencies: list[str] | None = None,
        priority: int = 100,
        attempt_limit: int = 3,
        brief: TaskBrief | None = None,
        preferred_capability_id: str | None = None,
        actor: str = "human",
    ) -> None:
        repo = self.registry.get(repository_id)
        self.policy.profile(repo.policy_profile)
        dependencies = dependencies or []
        now = utc_now()
        write_scope = list(validate_scope_patterns(allowed_write_scope or ["**"]))
        checks = required_checks or []
        task_brief = brief or TaskBrief.legacy(
            task_id=task_id, repository_id=repository_id, objective=objective,
            write_scope=write_scope, checks=checks, created_at=now,
        )
        if task_brief.repository_id != repository_id:
            raise ConductorError("TaskBrief repository_id does not match the task repository")
        if brief is not None:
            objective = brief.goal
            write_scope = list(validate_scope_patterns(brief.requested_write_scope))
            checks = list(brief.requested_checks)
        with self.db.transaction() as connection:
            self._persist_brief(connection, task_brief)
            connection.execute(
                """INSERT INTO tasks
                   (task_id,repository_id,state,objective,priority,risk_class,documentation_policy,
                    allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at,
                    brief_id,brief_digest,preferred_capability_id,display_name)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    task_id, repository_id, TaskState.QUEUED, objective, priority, risk_class,
                    documentation_policy, json.dumps(write_scope), json.dumps(checks),
                    attempt_limit, now, now, task_brief.brief_id, task_brief.digest,
                    preferred_capability_id, task_names.base_name(None, objective),
                ),
            )
            for dependency in dependencies:
                predecessor = connection.execute(
                    """SELECT t.state,
                              (SELECT integration_sha FROM integration_jobs
                               WHERE task_id=t.task_id AND integration_sha IS NOT NULL
                               ORDER BY created_at DESC LIMIT 1) accepted_sha
                       FROM tasks t WHERE t.task_id=?""",
                    (dependency,),
                ).fetchone()
                if predecessor is None:
                    raise ConductorError(f"unknown dependency: {dependency}")
                accepted_sha = predecessor["accepted_sha"] if predecessor["state"] == TaskState.ACCEPTED else None
                if predecessor["state"] == TaskState.ACCEPTED and not accepted_sha:
                    raise ConductorError(f"accepted dependency has no integration SHA: {dependency}")
                connection.execute(
                    "INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES(?,?,?)",
                    (task_id, dependency, accepted_sha),
                )
            self.db.audit(
                connection, actor=actor, event_type="TASK_CREATED", reason="task submitted",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=repository_id, task_id=task_id,
                details={"risk": risk_class, "dependencies": dependencies},
            )

    def _persist_brief(self, connection: Any, brief: TaskBrief) -> None:
        canonical = brief.canonical_bytes().decode("utf-8")
        existing = connection.execute(
            "SELECT digest,canonical_json FROM task_briefs WHERE brief_id=?", (brief.brief_id,),
        ).fetchone()
        if existing is not None:
            if existing["digest"] != brief.digest or existing["canonical_json"] != canonical:
                raise ConductorError(f"TaskBrief ID is immutable and already has different content: {brief.brief_id}")
            return
        connection.execute(
            """INSERT INTO task_briefs
               (brief_id,schema_version,repository_id,canonical_json,digest,submitter_identity,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (
                brief.brief_id, brief.schema_version, brief.repository_id, canonical,
                brief.digest, brief.submitter_identity, brief.created_at,
            ),
        )

    def add_task_from_brief(
        self,
        brief: TaskBrief,
        *,
        risk_class: str,
        documentation_policy: str = "auto",
        priority: int = 100,
        attempt_limit: int = 3,
        actor: str = "human",
    ) -> str:
        self.add_task(
            task_id=brief.brief_id, repository_id=brief.repository_id,
            objective=brief.goal, risk_class=risk_class,
            documentation_policy=documentation_policy,
            priority=priority, attempt_limit=attempt_limit, brief=brief, actor=actor,
        )
        return brief.brief_id

    def pane_runtime_healthy(self) -> bool:
        """Whether the optional pane-based runtime is on and its named session answers.  Off means no (and nothing is asked of it)."""
        return self.herdr is not None and bool(self.herdr.health().get("healthy"))

    def refresh_capabilities(self, *, ttl_seconds: int = 60) -> list[dict[str, Any]]:
        """Refresh the persistent capability registry from bounded runtime health evidence."""
        now = datetime.now(UTC)
        pane_runtime = self.herdr is not None
        health = self.herdr.health() if pane_runtime else {"healthy": False}
        snapshot_version: str | None = None
        snapshot_protocol: int | None = None
        if pane_runtime and health.get("healthy"):
            try:
                snapshot = self.herdr.snapshot()
                snapshot_version = snapshot.version
                snapshot_protocol = snapshot.protocol
            except Exception:
                health = {"healthy": False, "session": self.settings.herdr_session, "reason": "snapshot unavailable"}
        active_by_capability: dict[str, int] = {}
        for worker in self.db.query(
            "SELECT configuration_json FROM workers WHERE state IN ('LEASED','RUNNING')"
        ):
            try:
                capability_id = json.loads(worker["configuration_json"]).get("capability_id")
            except (TypeError, ValueError, json.JSONDecodeError):
                capability_id = None
            if isinstance(capability_id, str):
                capability_id = canonical_capability_id(capability_id)      # ECO-D-252: a worker recorded under the legacy id counts for the same capability
                active_by_capability[capability_id] = active_by_capability.get(capability_id, 0) + 1
        successes = int(self.db.query(
            "SELECT COUNT(*) count FROM tasks WHERE state='ACCEPTED'"
        )[0]["count"])
        failures = int(self.db.query(
            "SELECT COUNT(*) count FROM attempts WHERE status IN ('DISPATCH_FAILED','RESULT_REJECTED','MISSING_RESULT','LEASE_EXPIRED')"
        )[0]["count"])
        runtime_adapter = transport_adapter_id(self.settings.omp_execution_transport)
        # ACP workers are controller-owned.  Herdr remains valuable operator
        # evidence, but an unavailable interactive session cannot make the
        # otherwise independent ACP execution path ineligible.  The legacy
        # TUI adapter still requires Herdr because it launches in its panes.
        capabilities: list[WorkerCapability] = []
        # G13-3 (ECO-D-165): this controller's own capability is dispatchable only while it can start the agent itself (the doctor's agent-program
        # and, on Kubernetes, agent-sandbox facts), so work goes to an enrolled machine instead.  Checked on every refresh, so a later pass clears it.
        from .doctor_prerequisites import local_agent_blocker
        local_blocker = local_agent_blocker(self.settings.omp_executable)
        for endpoint in self.settings.inference_endpoints:
            capability_id = f"{runtime_adapter}:{endpoint.endpoint_id}"
            endpoint_ready = endpoint_healthy(endpoint.url, expected_model_id=endpoint.served_model_id, **self.settings.network_policy_options())
            available = endpoint_ready and local_blocker is None and (
                runtime_adapter == "omp-acp" or bool(health.get("healthy"))
            )
            pane_evidence = ({"herdr_healthy": bool(health.get("healthy")), "herdr_session": self.settings.herdr_session,
                              "herdr_version": snapshot_version, "herdr_protocol": snapshot_protocol} if pane_runtime else {})
            capability = WorkerCapability(
                capability_id=capability_id, runtime_adapter=runtime_adapter,
                model_identity=endpoint.model_identity, model_roles=endpoint.model_roles,
                availability="AVAILABLE" if available else "UNAVAILABLE", dispatchable=available,
                slot_count=endpoint.slots, context_capacity=endpoint.context_capacity,
                tool_permissions=("read", "grep", "glob", "edit", "write", "bash"),
                repository_access=tuple(sorted(self.registry.repositories)), max_risk=endpoint.max_risk,
                current_load=active_by_capability.get(capability_id, 0), cost_rank=endpoint.cost_rank,
                reliability_successes=successes, reliability_failures=failures,
                observed_at=now.isoformat(timespec="seconds"),
                stale_after=(now + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds"),
                evidence={
                    "health_source": "controller-runtime-refresh-v1",
                    **pane_evidence,
                    "inference_endpoint_healthy": endpoint_ready,
                    **({"not_dispatchable_reason": local_blocker} if local_blocker else {}),
                    "inference_endpoint_id": endpoint.endpoint_id,
                    "inference_harness": endpoint.harness,
                    "inference_model_identity": endpoint.model_identity,
                    "expected_served_model_id": endpoint.served_model_id,
                    "omp_supports_developer_role": endpoint.supports_developer_role,
                    "omp_supports_multiple_system_messages": endpoint.supports_multiple_system_messages,
                    "omp_context_capacity": endpoint.context_capacity,
                    "omp_max_output_tokens": endpoint.max_output_tokens,
                    "optional": endpoint.optional,
                }, capability_tier=endpoint.capability_tier,
            )
            capability.validate()
            capabilities.append(capability)
        spellings = adapter_id_spellings(runtime_adapter)      # ECO-D-252: a local row kept under the legacy id is retired with the others
        with self.db.transaction() as connection:
            previous = {
                row["capability_id"]: (row["availability"], int(row["dispatchable"]))
                for row in connection.execute("SELECT capability_id,availability,dispatchable FROM worker_capabilities WHERE runtime_adapter IN ({}) AND machine_id='local'".format(
                    ",".join("?" for _ in spellings)), spellings)
            }
            connection.execute(
                """UPDATE worker_capabilities
                   SET availability='UNAVAILABLE',dispatchable=0
                   WHERE runtime_adapter IN ({}) AND machine_id='local' AND capability_id NOT IN ({})""".format(
                       ",".join("?" for _ in spellings), ",".join("?" for _ in capabilities),
                   ),
                (*spellings, *(capability.capability_id for capability in capabilities)),
            )
            incoming_capability_ids = {capability.capability_id for capability in capabilities}
            # A capability omitted by the current persisted runtime snapshot
            # becomes unavailable by the update above.  It is still one
            # meaningful availability edge, but repeated absent snapshots are
            # deliberately silent.
            for capability_id, prior in previous.items():
                if capability_id not in incoming_capability_ids and prior == ("AVAILABLE", 1):
                    audit_id = self.db.audit(
                        connection, actor="controller", event_type="CAPABILITY_AVAILABILITY_CHANGED",
                        reason="persisted capability became unavailable", controller_version=__version__, policy_version=self.policy.version,
                        details={"capability_id": capability_id, "availability": "UNAVAILABLE", "dispatchable": False},
                    )
                    self._append_presentation_event(
                        connection, category="CAPABILITY_UNAVAILABLE", condition="SERVICE_OR_MODEL_UNAVAILABLE",
                        source_kind="CAPABILITY_AVAILABILITY", source_id=str(audit_id),
                    )
            for capability in capabilities:
                connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json,capability_tier)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(capability_id) DO UPDATE SET
                    schema_version=excluded.schema_version,runtime_adapter=excluded.runtime_adapter,
                    model_identity=excluded.model_identity,model_roles_json=excluded.model_roles_json,
                    availability=excluded.availability,dispatchable=excluded.dispatchable,
                    slot_count=excluded.slot_count,context_capacity=excluded.context_capacity,
                    tool_permissions_json=excluded.tool_permissions_json,
                    repository_access_json=excluded.repository_access_json,max_risk=excluded.max_risk,
                    current_load=excluded.current_load,cost_rank=excluded.cost_rank,
                    reliability_successes=excluded.reliability_successes,
                    reliability_failures=excluded.reliability_failures,
                    observed_at=excluded.observed_at,stale_after=excluded.stale_after,
                    evidence_json=excluded.evidence_json,capability_tier=excluded.capability_tier""",
                (
                    capability.capability_id, capability.schema_version, capability.runtime_adapter,
                    capability.model_identity, json.dumps(capability.model_roles),
                    capability.availability, int(capability.dispatchable), capability.slot_count,
                    capability.context_capacity, json.dumps(capability.tool_permissions),
                    json.dumps(capability.repository_access), capability.max_risk,
                    capability.current_load, capability.cost_rank,
                    capability.reliability_successes, capability.reliability_failures,
                    capability.observed_at, capability.stale_after,
                    json.dumps(capability.evidence, sort_keys=True), capability.capability_tier,
                ),
                )
                if previous.get(capability.capability_id) == ("AVAILABLE", 1) and (capability.availability != "AVAILABLE" or not capability.dispatchable):
                    audit_id = self.db.audit(
                        connection, actor="controller", event_type="CAPABILITY_AVAILABILITY_CHANGED",
                        reason="persisted capability became unavailable", controller_version=__version__, policy_version=self.policy.version,
                        details={"capability_id": capability.capability_id, "availability": capability.availability, "dispatchable": False},
                    )
                    self._append_presentation_event(
                        connection, category="CAPABILITY_UNAVAILABLE", condition="SERVICE_OR_MODEL_UNAVAILABLE",
                        source_kind="CAPABILITY_AVAILABILITY", source_id=str(audit_id),
                    )
        if capabilities:      # (a configuration that names no model has no endpoint, so nothing was observed and nothing is assigned)
            self._assign_unassigned_plan_nodes(now=capabilities[-1].observed_at)
        return self.list_capabilities()

    def list_capabilities(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query(
            "SELECT * FROM worker_capabilities ORDER BY cost_rank,capability_id"
        )]

    def _machine_snapshots(self, capabilities: list[WorkerCapability]) -> dict[str, Any]:
        """Resolve current registry evidence for every non-local machine a capability names."""
        remote = sorted({item.machine_id for item in capabilities if item.machine_id != LOCAL_MACHINE_ID})
        if not remote:
            return {}
        with self.db.transaction(immediate=False) as connection:
            return {machine_id: load_machine_snapshot(connection, machine_id) for machine_id in remote}

    def _capabilities(self) -> list[WorkerCapability]:
        return [WorkerCapability.from_row(row) for row in self.db.query(
            "SELECT * FROM worker_capabilities ORDER BY capability_id"
        )]

    def _assign_unassigned_plan_nodes(self, *, now: str) -> None:
        rows = self.db.query(
            """SELECT pn.plan_id,pn.node_id,pn.task_id,pn.capability_requirement_json
               FROM plan_nodes pn WHERE pn.assigned_capability_id IS NULL"""
        )
        capabilities = self._capabilities()
        machines = self._machine_snapshots(capabilities)
        for row in rows:
            requirement = CapabilityRequirement.from_body(json.loads(row["capability_requirement_json"]))
            selected = select_capability(capabilities, requirement, now=now, machines=machines).selected
            if selected is None:
                continue
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE plan_nodes SET assigned_capability_id=?,status='ASSIGNED' WHERE plan_id=? AND node_id=?",
                    (selected.capability_id, row["plan_id"], row["node_id"]),
                )
                connection.execute(
                    "UPDATE tasks SET preferred_capability_id=? WHERE task_id=?",
                    (selected.capability_id, row["task_id"]),
                )
                connection.execute(
                    """UPDATE objective_plans SET status='ACTIVE' WHERE plan_id=?
                       AND NOT EXISTS (
                         SELECT 1 FROM plan_nodes
                         WHERE plan_id=? AND assigned_capability_id IS NULL
                       )""",
                    (row["plan_id"], row["plan_id"]),
                )

    def prepare_objective(
        self,
        brief: TaskBrief,
        *,
        risk_class: str,
        documentation_policy: str = "auto",
        priority: int = 100,
        attempt_limit: int = 3,
        plan_spec: PlanSpec | None = None,
        structured_invocation: dict[str, str | None] | None = None,
        run_intent: dict[str, str | bool] | None = None,
    ) -> PreparedObjective:
        """Everything ``submit_objective`` does before it writes: validation, the repository context, the plan and the capability choice (Stage 17b.3b).

        It opens its own connections (a capability refresh and a context scan write on their own), so it must never be called inside a caller's open transaction.  The result is
        persisted by ``persist_objective`` on a connection the caller owns, which is what lets several objectives be stored in one transaction (a set of work across a group)."""
        if run_intent is not None:
            required = {"intent_digest", "repository_id", "base_sha", "context_digest", "risk_class", "local_only"}
            if set(run_intent) - {"submission_bound", "project_line"} != required:
                raise ConductorError("run intent evidence is malformed")
            if "submission_bound" in run_intent and not isinstance(run_intent["submission_bound"], bool):
                raise ConductorError("run intent evidence is malformed")   # (an unknown value never falls back to the content-addressed seed)
            for key in ("intent_digest", "context_digest"):
                if not re.fullmatch(r"[0-9a-f]{64}", str(run_intent[key])):
                    raise ConductorError("run intent digest is malformed")
            if (run_intent["repository_id"] != brief.repository_id or run_intent["risk_class"] != risk_class
                    or not isinstance(run_intent["local_only"], bool)):
                raise ConductorError("run intent evidence is not bound to this objective")
            prior_intent = self.db.query(
                "SELECT plan_id FROM run_intents WHERE intent_digest=?", (run_intent["intent_digest"],),
            )
            if prior_intent:
                return PreparedObjective(existing_plan_id=str(prior_intent[0]["plan_id"]))
        execution_policy = BetaExecutionPolicy.from_root(self.settings.root)
        execution_profiles = (
            {
                node.node_id: execution_policy.execution_profile_for(
                    node.task_type, node.model_role,
                )
                for node in plan_spec.nodes
            }
            if plan_spec is not None else {
                "implementation": execution_policy.execution_profile_for(
                    "implementation", "implementation",
                )
            }
        )
        repo = self.registry.get(brief.repository_id)
        line_binding = None if run_intent is None else run_intent.get("project_line")
        if line_binding is not None:
            # FC-SHADOW-FOLLOWUP 11q-2a: a plan made on the project line is stored on that line, and only while the line is still what it was when the plan was made (the default branch head and the
            # approvals that hold are the same); the controller's own records decide, as at planning time.
            from . import project_line
            checked = project_line.valid_binding(line_binding)
            if checked is None or checked["line_sha"] != run_intent["base_sha"]:
                raise ConductorError("run intent project line is not bound to this plan")
            with self.db.transaction(immediate=False) as connection:
                now_digest = project_line.current_digest(connection, self.git, repo.local_checkout, checked["work_project_id"], repo.repository_id, self.git.resolve_branch(repo.local_checkout, repo.default_branch))
            if now_digest != checked["digest"]:
                raise ConductorError("The approved work of this project changed since this plan was made (an approval was withdrawn, replaced or added, or the main branch moved), so the plan no longer fits it. Nothing was started. Describe the work again.")
            line_binding = checked
        context = get_or_scan_context(
            self.db, repository_id=repo.repository_id, repository=repo.local_checkout,
            default_ref=repo.default_branch, git=self.git,
            **({} if line_binding is None else {"at_commit": line_binding["line_sha"], "project_line": line_binding}),
        )
        if run_intent is not None and run_intent["base_sha"] != context.base_sha:
            raise ConductorError("run intent base is not bound to the current repository context")
        # A scope that is absolute, contains '..' or a backslash, or is empty is refused here; the matcher would also
        # never match it, but the operator should learn at planning time rather than at the first refusal.
        validate_scope_patterns(brief.requested_write_scope)
        for node in (plan_spec.nodes if plan_spec else ()):
            validate_scope_patterns(node.write_scope)
            validate_scope_patterns(node.read_scope)
        # FC-27.2 (D-077): an assessment step the project may not use is refused here as well as at planning time (a plan can reach this point by other doors, and the connections may have changed since it was shown).
        if plan_spec is not None and any(node.assessments for node in plan_spec.nodes):
            from . import assessment_steps
            from .settings_store import SettingsStore
            refused = assessment_steps.refusals(plan_spec.nodes, SettingsStore(self.db).current().assessment_connections, brief.repository_id)
            if refused:
                raise ConfigurationError(" ".join(refused) + " Nothing was started.")
        # FC-21.5 (D-066): a run that came from a submission seeds its ids with its run-intent key, so two submissions never share a plan or task; a replay has the same key and so the same ids.
        intent_key = str(run_intent["intent_digest"]) if run_intent is not None and run_intent.get("submission_bound") is True else None
        plan = (
            create_plan_from_spec(brief, context, plan_spec, risk_class=risk_class, run_intent_key=intent_key)
            if plan_spec else create_minimal_plan(brief, context, risk_class=risk_class, run_intent_key=intent_key)
        )
        existing = self.db.query("SELECT 1 FROM objective_plans WHERE plan_id=?", (plan.plan_id,))
        if existing:
            return PreparedObjective(existing_plan_id=plan.plan_id)
        self.refresh_capabilities()
        capabilities = self._capabilities()
        observed_at = utc_now()
        selections = {
            node.node_id: select_capability(capabilities, node.requirement, now=observed_at, machines=self._machine_snapshots(capabilities))
            for node in plan.tasks
        }
        return PreparedObjective(
            brief=brief, risk_class=risk_class, documentation_policy=documentation_policy, priority=priority, attempt_limit=attempt_limit, plan_spec=plan_spec,
            structured_invocation=structured_invocation, run_intent=run_intent, execution_profiles=execution_profiles, context=context, plan=plan, selections=selections)

    def persist_objective(self, connection: Any, prepared: PreparedObjective, *, after_persist: Callable[[Any], None] | None = None, request_id: str | None = None,
                          after_tasks: Callable[[Any, str, list[str]], None] | None = None, actor: str = "human") -> str:
        """Write a prepared objective on the caller's open write transaction and return its plan id.

        Nothing here opens a connection, so any number of objectives can be persisted in the one transaction the caller owns: either all of them exist afterwards or none does.  An
        objective that already exists (the same run intent, or the same plan) is not written again and neither ``after_persist`` nor ``after_tasks`` is called for it.  ``after_tasks`` (ECO-D-242)
        is called with ``(connection, plan_id, task_ids)`` once the plan's tasks are written and before the transaction ends, so a hold written there exists before any pass can see the tasks."""
        if prepared.existing_plan_id is not None:
            return prepared.existing_plan_id
        brief, plan, plan_spec, context = prepared.brief, prepared.plan, prepared.plan_spec, prepared.context
        risk_class, run_intent, structured_invocation = prepared.risk_class, prepared.run_intent, prepared.structured_invocation
        documentation_policy, priority, attempt_limit = prepared.documentation_policy, prepared.priority, prepared.attempt_limit
        execution_profiles, selections = prepared.execution_profiles, prepared.selections
        selected_ids = {
            node_id: selection.selected.capability_id if selection.selected else None
            for node_id, selection in selections.items()
        }
        node_task_ids = {node.node_id: node.task_id for node in plan.tasks}
        plan_spec_id = f"planspec-{plan_spec.digest[:24]}" if plan_spec else None
        now = utc_now()
        if run_intent is not None:
            prior_intent = connection.execute(
                "SELECT plan_id FROM run_intents WHERE intent_digest=?", (run_intent["intent_digest"],),
            ).fetchone()
            if prior_intent is not None:
                return str(prior_intent["plan_id"])
        if connection.execute(
            "SELECT 1 FROM objective_plans WHERE plan_id=?", (plan.plan_id,),
        ).fetchone() is not None:
            return plan.plan_id
        self._persist_brief(connection, brief)
        if plan_spec is not None:
            canonical = plan_spec.canonical_bytes().decode("utf-8")
            prior = connection.execute(
                "SELECT digest,canonical_json FROM plan_specs WHERE plan_spec_id=?",
                (plan_spec_id,),
            ).fetchone()
            if prior is not None and (
                prior["digest"] != plan_spec.digest or prior["canonical_json"] != canonical
            ):
                raise ConductorError(
                    f"PlanSpec ID is immutable and already has different content: {plan_spec_id}"
                )
            if prior is None:
                connection.execute(
                    """INSERT INTO plan_specs
                       (plan_spec_id,schema_version,brief_digest,repository_id,
                        planner_identity,canonical_json,digest,created_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        plan_spec_id, plan_spec.schema_version, plan_spec.brief_digest,
                        plan_spec.repository_id, plan_spec.planner_identity, canonical,
                        plan_spec.digest, now,
                    ),
                )
        connection.execute(
            """INSERT INTO objective_plans
               (plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,
                context_digest,planner_identity,status,created_at,plan_spec_id,plan_spec_digest)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                plan.plan_id, plan.schema_version, plan.brief_id, plan.brief_digest,
                plan.repository_id, plan.context_id, plan.context_digest,
                plan.planner_identity,
                "ACTIVE" if all(selected_ids.values()) else "BLOCKED_CAPABILITY", now,
                plan_spec_id, plan.plan_spec_digest,
            ),
        )
        if request_id is not None and re.fullmatch(r"rq-[0-9a-f]{16}", request_id) is None:
            raise ConductorError("The Work request identity is invalid; no plan was stored.")
        connection.execute("INSERT INTO plan_cloud_origins(objective_plan_id,origin,request_id,recorded_at) VALUES(?,?,?,?)",
                           (plan.plan_id, "WORK" if request_id is not None else "STANDALONE", request_id, now))
        if request_id is not None:
            connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan.plan_id, request_id, now))
        if run_intent is not None:
            connection.execute(
                """INSERT INTO run_intents
                   (intent_digest,schema_version,repository_id,base_sha,context_digest,risk_class,local_only,plan_id,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    run_intent["intent_digest"], "1.0", brief.repository_id, context.base_sha,
                    run_intent["context_digest"], risk_class, int(run_intent["local_only"]),
                    plan.plan_id, now,
                ),
            )
        if structured_invocation is not None:
            # The evidence row is deliberately inserted in this same
            # transaction as the immutable plan.  A planner cannot leave
            # a successful invocation without the controller-owned plan,
            # nor create a plan while claiming unrecorded provenance.
            request_digest = str(structured_invocation["request_digest"])
            invocation_id = "structured-" + hashlib.sha256(
                f"{request_digest}:{plan.plan_id}".encode("utf-8")
            ).hexdigest()[:24]
            connection.execute(
                """INSERT INTO structured_invocations
                   (invocation_id,schema_version,invocation_kind,repository_id,base_sha,planner_identity,
                    model_identity,mode,request_digest,output_digest,fallback_from,status,failure_class,
                    resulting_plan_id,created_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(invocation_id) DO NOTHING""",
                (
                    invocation_id, "1.0", "PLANNER", brief.repository_id, context.base_sha,
                    str(structured_invocation["planner_identity"]),
                    str(structured_invocation["model_identity"]), str(structured_invocation["mode"]),
                    request_digest, structured_invocation.get("output_digest"),
                    structured_invocation.get("fallback_from"), "SUCCEEDED", None,
                    plan.plan_id, now, now,
                ),
            )
        for position, node in enumerate(plan.tasks):
            selected_id = selected_ids[node.node_id]
            connection.execute(
                """INSERT INTO tasks
                   (task_id,repository_id,state,objective,priority,risk_class,
                    documentation_policy,allowed_write_scope_json,required_checks_json,
                    attempt_limit,created_at,updated_at,brief_id,brief_digest,
                    preferred_capability_id,display_name)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    node.task_id, brief.repository_id, TaskState.QUEUED, node.objective,
                    priority, risk_class, documentation_policy, json.dumps(node.write_scope),
                    json.dumps(node.checks), attempt_limit, now, now, brief.brief_id,
                    brief.digest, selected_id,
                    task_names.allocate(connection, node.task_id, request_id, node.title, node.objective),      # (FC-33.2: unique within the request's work project, claimed in the database inside this transaction)
                ),
            )
            connection.execute(
                """INSERT INTO plan_nodes
                   (plan_id,node_id,task_id,position,dependencies_json,
                    capability_requirement_json,assigned_capability_id,status,
                    task_type,title,read_scope_json,required_inputs_json,outputs_json,execution_profile_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    plan.plan_id, node.node_id, node.task_id, position,
                    json.dumps(node.dependencies),
                    json.dumps(node.requirement.to_object(), sort_keys=True), selected_id,
                    "ASSIGNED" if selected_id else "WAITING_CAPABILITY",
                    node.task_type, node.title, json.dumps(node.read_scope),
                    json.dumps(node.required_inputs),
                    json.dumps([output.to_object() for output in node.outputs], sort_keys=True),
                    execution_profiles[node.node_id].profile_id,
                ),
            )
            self.db.audit(
                connection, actor=actor, event_type="TASK_CREATED",
                reason="task created atomically from objective plan",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=brief.repository_id, task_id=node.task_id,
                details={
                    "risk": risk_class, "plan_id": plan.plan_id,
                    "node_id": node.node_id,
                    "dependencies": list(node.dependencies),
                    "execution_profile_id": execution_profiles[node.node_id].profile_id,
                },
            )
        if any(node.assessments for node in plan.tasks):
            from .assessment_runs import freeze_steps
            freeze_steps(connection, plan.plan_id, plan.tasks)   # FC-27.2 (D-077): the steps the person confirmed, written once with the tasks
        for node in plan.tasks:
            for dependency_node_id in node.dependencies:
                connection.execute(
                    "INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES(?,?,NULL)",
                    (node.task_id, node_task_ids[dependency_node_id]),
                )
        self.db.audit(
            connection, actor="controller", event_type="OBJECTIVE_PLANNED",
            reason="validated dependency graph created from immutable brief",
            controller_version=__version__, policy_version=self.policy.version,
            repository_id=brief.repository_id,
            details={
                "plan_id": plan.plan_id, "context_digest": context.digest,
                "plan_spec_digest": plan.plan_spec_digest,
                "task_count": len(plan.tasks),
                "assignments": selected_ids,
                "capability_exclusions": {
                    node_id: selection.exclusions
                    for node_id, selection in selections.items()
                },
            },
        )
        if after_tasks is not None:
            after_tasks(connection, plan.plan_id, [node.task_id for node in plan.tasks])
        if after_persist is not None:
            after_persist(connection)
        return plan.plan_id

    def submit_objective(
        self,
        brief: TaskBrief,
        *,
        risk_class: str,
        documentation_policy: str = "auto",
        priority: int = 100,
        attempt_limit: int = 3,
        plan_spec: PlanSpec | None = None,
        structured_invocation: dict[str, str | None] | None = None,
        run_intent: dict[str, str | bool] | None = None,
        connection: Any | None = None,
        after_persist: Callable[[Any], None] | None = None,
        admission_guard: Callable[[Any], None] | None = None,
        request_id: str | None = None,
        after_tasks: Callable[[Any, str, list[str]], None] | None = None,
        actor: str = "human",
        report_replay: bool = False,
    ) -> dict[str, Any]:
        """Persist an objective and its tasks in one transaction.  ``admission_guard`` (FC-21.2, a plan confirmed under a plan template) is called with that transaction's connection before any
        row is written; whatever it raises leaves nothing behind, so a judgement made in it is atomic with the creation of the tasks.

        ``report_replay`` (FUN-06) adds ``replayed`` to the summary: true when the objective already existed (the same run intent or the same plan) and nothing was written.  It is judged
        on the write transaction that would have stored the plan, so of two submissions racing with the same run intent exactly one reads false."""
        prepared = self.prepare_objective(
            brief, risk_class=risk_class, documentation_policy=documentation_policy, priority=priority, attempt_limit=attempt_limit, plan_spec=plan_spec,
            structured_invocation=structured_invocation, run_intent=run_intent)
        if prepared.existing_plan_id is not None:
            summary = self.objective_summary(prepared.existing_plan_id)
            return {**summary, "replayed": True} if report_replay else summary
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as connection:
            if admission_guard is not None:
                admission_guard(connection)
            replayed = (prepared.run_intent is not None and connection.execute(
                "SELECT 1 FROM run_intents WHERE intent_digest=?", (prepared.run_intent["intent_digest"],)).fetchone() is not None) or connection.execute(
                "SELECT 1 FROM objective_plans WHERE plan_id=?", (prepared.plan.plan_id,)).fetchone() is not None
            plan_id = self.persist_objective(connection, prepared, after_persist=after_persist, request_id=request_id, after_tasks=after_tasks, actor=actor)
        summary = self.objective_summary(plan_id)
        return {**summary, "replayed": replayed} if report_replay else summary

    def objective_summary(self, plan_id: str) -> dict[str, Any]:
        plans = self.db.query("SELECT * FROM objective_plans WHERE plan_id=?", (plan_id,))
        if not plans:
            raise ConductorError(f"unknown objective plan: {plan_id}")
        plan = plans[0]
        nodes = self.db.query(
            """SELECT pn.node_id,pn.position,pn.dependencies_json,pn.assigned_capability_id,
                      pn.status node_status,pn.task_type,pn.title,pn.read_scope_json,
                      pn.required_inputs_json,pn.outputs_json,pn.execution_profile_id,
                      t.task_id,t.state,t.current_attempt
               FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id
               WHERE pn.plan_id=? ORDER BY pn.position,pn.node_id""",
            (plan_id,),
        )
        with self.db.read_session() as session:
            # F-086: a step a person approved in SHADOW mode stays in its decision state; the objective treats the recorded approval as settled, as `status` does.
            effective_status, approved_tasks = objective_effective_status(plan["status"], [(row["task_id"], row["state"]) for row in nodes], session)
        task_summaries: list[dict[str, Any]] = []
        for row in nodes:
            latest_attempt = self.db.query(
                """SELECT attempt_id,status,result_commit_sha,result_packet_json
                   FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1""",
                (row["task_id"],),
            )
            latest_integration = self.db.query(
                """SELECT status,integration_sha,verification_json
                   FROM integration_jobs WHERE task_id=? ORDER BY created_at DESC LIMIT 1""",
                (row["task_id"],),
            )
            result_evidence = None
            if latest_attempt and latest_attempt[0]["result_packet_json"]:
                result = json.loads(latest_attempt[0]["result_packet_json"])
                result_evidence = {
                    "status": result.get("status"),
                    "summary": str(result.get("summary", ""))[:1000],
                    "result_commit_sha": latest_attempt[0]["result_commit_sha"],
                    "changed_files": list(result.get("changed_files", []))[:100],
                    "blockers": list(result.get("blockers", []))[:50],
                    "warnings": list(result.get("warnings", []))[:50],
                }
            integration_evidence = None
            if latest_integration:
                verification = json.loads(latest_integration[0]["verification_json"] or "{}")
                integration_evidence = {
                    "status": latest_integration[0]["status"],
                    "integration_sha": latest_integration[0]["integration_sha"],
                    "changed_files": list(verification.get("changed_files", []))[:100],
                    "stale_base": verification.get("stale_base"),
                }
            task_summaries.append({
                "node_id": row["node_id"], "task_id": row["task_id"],
                "task_type": row["task_type"], "title": row["title"],
                "dependencies": json.loads(row["dependencies_json"]),
                "read_scope": json.loads(row["read_scope_json"]),
                "required_inputs": json.loads(row["required_inputs_json"]),
                "outputs": json.loads(row["outputs_json"]),
                "assigned_capability_id": row["assigned_capability_id"],
                "execution_profile_id": row["execution_profile_id"],
                "node_status": row["node_status"], "task_state": row["state"],
                "attempts": row["current_attempt"], "result": result_evidence,
                "integration": integration_evidence,
                **({"approval_recorded": True} if row["task_id"] in approved_tasks else {}),
            })
        return {
            "schema_version": plan["schema_version"], "plan_id": plan_id,
            "status": effective_status, "stored_status": plan["status"],
            **({"approved_tasks": approved_tasks} if approved_tasks else {}),
            "brief_id": plan["brief_id"],
            "brief_digest": plan["brief_digest"], "repository_id": plan["repository_id"],
            "context_id": plan["context_id"], "context_digest": plan["context_digest"],
            "planner_identity": plan["planner_identity"],
            "plan_spec_id": plan["plan_spec_id"],
            "plan_spec_digest": plan["plan_spec_digest"],
            "tasks": task_summaries,
        }

    # ------------------------------------------------------------------
    # Remote machines.  Every method below uses only registry state and the
    # installed MachineAdapter; none reads /proc, panes, sockets, or sessions.
    # ------------------------------------------------------------------
