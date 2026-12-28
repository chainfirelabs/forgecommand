"""Bounded MVP front door for structured objective planning.

This module deliberately keeps model output outside the controller until the
existing immutable TaskBrief/PlanSpec contracts have accepted it.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, replace
import contextlib
import hashlib
import inspect
import json
import os
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from . import __version__, assessment_steps, plan_checks, task_holds
from .contracts import TaskBrief
from .controller import Controller
from .beta_execution_policy import BetaExecutionPolicy
from .database import utc_now
from .assistant_invocations import REQUEST_MAX_TEXT
from .errors import ConfigurationError, ConductorError
from .failure_detail import clean_detail, failure_detail, plan_check_of
from .adapter_contracts import ASSISTANT_PROTOCOL, AdapterConformanceDescriptor, AdapterRegistry, AssistantAdapterProfile
from .adapter_ledger import AdapterEvidenceLedger
from .assistant_invocations import AssistantInvocationObservation, AssistantInvocationRunner, PendingAssistantInvocation
from .assistant_cancellation import AssistantCancellationLedger
from .assistant_lifecycle import AssistantLifecycleController, read_restart_process_identity
from .assistant_process_supervisor import InspectedExecutableIdentity
from .controller_lock import held_by_this_process
from . import agent_configurations, agent_tools, project_line
from .adapter_builtins import PLANNER_REVIEWER_ADAPTER_ID, TOOL_KINDS
from .legacy_translation import PERSISTED_FALLBACK_MODE, PERSISTED_PRIMARY_MODE, planner_supervisor_type, primary_structured_response_schema
from .environment_contracts import payload_sha256
from .profiles import OperatingPolicyRefusal, effective_policy_for
from .orchestration import PlanSpec
from .repository_context import scan_repository
from .states import TERMINAL_STATES
from .agent_routing import CLOUD_NOT_ALLOWED, NoRoute, POLICY_ALLOWLIST, PlannerRouter, RouteEntry, Trace, list_digest
from .group_planning import GroupStructuredPlan, MAX_GROUP_MEMBERS, build_group_request, member_request
from .cloud_access import CloudAccess
from .job_routes import JobRoutes
from .connections import LOCAL_MODEL
from .documents import Documents
from .security import redact_text
from .scope import scope_within, validate_scope_patterns
from .settings_store import SettingsStore
from .structured_agents import (
    Clarification, PlannerRequest, StructuredAgentError, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable,
    StructuredPlan, response_digest, validate_structured_response, STRUCTURED_RESPONSE_SCHEMA,
)

MAX_PROMPT_CHARS = 100_000   # Stage 17c (D-036): a request may be a whole implementation plan; the dashboard, the intent and the plan store use the same bound
MAX_PLANNER_REQUEST_BYTES = 900_000   # the planner's input limit is 1 MiB; a request with its documents above this is refused with a plain explanation
MAX_SCOPE_OR_CHECKS = 16
# ECO-D-253: the status of a HIGH or CRITICAL plan once it is confirmed.  Nothing is dispatched in that call: after a person confirms, the tasks
# start on the next scheduling pass, and after a plan template confirms, they stay held until an administrator releases them.  The old name
# HUMAN_PLAN_APPROVAL_REQUIRED is deprecated and never emitted; ForgeCommand's own clients read it as an alias through the frozenset.
PLAN_CONFIRMED_NOT_DISPATCHED = "PLAN_CONFIRMED_NOT_DISPATCHED"
PLAN_CONFIRMED_NOT_DISPATCHED_NAMES = frozenset({PLAN_CONFIRMED_NOT_DISPATCHED, "HUMAN_PLAN_APPROVAL_REQUIRED"})
MAX_REQUEST_REPEATS = 256   # FUN-06: how many finished plans one request (the same words, repository state and options) may be followed past before it must be reworded


@dataclass(frozen=True)
class PreparedRun:
    """A planner result that passed every validation but is not yet part of controller state.

    ``prepare`` builds it and ``commit`` is the only thing that persists it, so the command line (which commits at once)
    and the dashboard (which shows the plan to a person first) share one planning path.  ``pending`` and ``runner`` are
    the planner invocation that must be finalized in the same transaction as the plan; both are ``None`` when no
    primary-planner invocation is awaiting authority.
    """
    brief: Any
    plan_spec: Any
    submission: dict[str, Any]
    run_evidence: dict[str, Any]
    risk: str
    pending: Any = None
    runner: Any = None
    notes: tuple[dict[str, str], ...] = ()  # Stage 16g: recorded mechanical check fixes and planner re-asks, shown with the plan


@dataclass(frozen=True)
class PreparedMember:
    """One member of a set of work across a group's repositories: its validated, controller-bound brief and plan and the evidence of the run that made them."""
    repository_id: str
    base_sha: str
    brief: Any
    plan_spec: Any
    run_evidence: dict[str, Any]


@dataclass(frozen=True)
class PreparedGroupRun:
    """A planner's answer for a whole group that passed every validation but is not yet part of controller state (Stage 17b.3b).

    ``group`` is the snapshot taken when the work was asked for (the group's current members then, each with the commit it was planned against); ``members`` holds the members that have steps.
    ``commit_group`` persists every member's objective, the set and its members in one transaction; ``pending`` and ``runner`` are the planner invocation finalized in that same transaction."""
    group: dict[str, Any]
    members: tuple[PreparedMember, ...]
    submission: dict[str, Any]
    risk: str
    pending: Any = None
    runner: Any = None
    notes: tuple[dict[str, str], ...] = ()
    planner_cloud: bool = False
    intent_digest: str = ""


@dataclass(frozen=True)
class RunResult:
    status: str
    body: dict[str, Any]
    prepared: PreparedRun | None = None


def _thaw_adapter_json(value: Any) -> Any:
    if isinstance(value, dict) or hasattr(value, "items"):
        return {key: _thaw_adapter_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_adapter_json(item) for item in value]
    return value


def registered_repository(controller: Controller, *, cwd: str | Path, override: str | None) -> Any:
    """Resolve only one pre-registered checkout; this never discovers or registers."""
    if override:
        try:
            return controller.registry.get(override)
        except ConfigurationError:
            target = Path(override).expanduser().resolve()
            matches = [repo for repo in controller.registry.repositories.values()
                       if target == repo.local_checkout or target.is_relative_to(repo.local_checkout)]
    else:
        target = Path(cwd).resolve()
        matches = [repo for repo in controller.registry.repositories.values()
                   if target == repo.local_checkout or target.is_relative_to(repo.local_checkout)]
    if len(matches) == 1:
        return matches[0]
    if not controller.registry.repositories:
        raise ConductorError("No repository is registered yet, so there is nowhere to run this. Register one (example: forgecommand repo add /home/you/project --visibility private --plan; "
                             "guided setup does this too), then run again.")
    if override:
        raise ConductorError(f"{override!r} is not a registered repository, and it is not inside one. Run `forgecommand repo list` to see the names, "
                             "or give the folder of a registered repository with --repo.")
    if matches:
        raise ConductorError("This folder is inside more than one registered repository. Name the one you mean with --repo (`forgecommand repo list` shows them).")
    raise ConductorError("This folder is not inside a registered repository. Name one with --repo NAME (`forgecommand repo list` shows them), "
                         "or change into its folder and run again.")


def bounded_prompt(value: str) -> str:
    prompt = value.strip()
    if not prompt or len(prompt) > MAX_PROMPT_CHARS:
        raise ConductorError(f"run prompt must contain 1..{MAX_PROMPT_CHARS} characters")
    return prompt


def _bounded_items(values: list[str], label: str) -> tuple[str, ...]:
    if len(values) > MAX_SCOPE_OR_CHECKS or any(not value.strip() or len(value) > 500 for value in values):
        raise ConductorError(f"run {label} must contain at most 16 bounded non-empty values")
    return tuple(value.strip() for value in values)


def _redacted_payload(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: _redacted_payload(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted_payload(item) for item in value]
    return value


def _cloud_note(decision: Any) -> dict[str, str]:
    """The plan note that carries the cloud decision in plain words; a plan view shows it only when cloud was not used."""
    return {"kind": "CLOUD_DECISION", "detail": decision.words, "allowed": "yes" if decision.allowed else "no"}


def run_intent_digests(*, repository_id: str, base_sha: str, prompt: str,
                       context: dict[str, Any], scopes: tuple[str, ...],
                       checks: tuple[str, ...], risk: str, local_only: bool,
                       clarification_answers: tuple[str, ...], submission_id: str | None = None,
                       feedback: tuple[str, ...] = ()) -> tuple[str, str]:
    """Return a stable, bounded replay key and its non-secret context digest.

    The durable mapping stores only these digests and fixed routing fields;
    the prompt remains solely in the immutable TaskBrief created on success.
    """
    canonical_context = json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")
    context_digest = hashlib.sha256(canonical_context).hexdigest()
    body = {
        "schema_version": "1.0", "repository_id": repository_id,
        "base_sha": base_sha, "prompt": prompt, "context_digest": context_digest,
        "scopes": list(scopes), "checks": list(checks), "risk": risk,
        "local_only": local_only, "clarification_answers": list(clarification_answers),
    }
    if submission_id is not None:
        # A dashboard submission is its own attempt: it is never merged with an earlier request for the same words.
        body["submission_id"] = submission_id
    if feedback:
        # Stage 16g: a re-plan is a different request to the planner (its feedback differs), so it never replays the earlier one.
        body["feedback"] = list(feedback)
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest(), context_digest


def group_intent_digests(*, group_id: str, created_event: int, members: list[tuple[str, str]], prompt: str, context: dict[str, Any], risk: str, local_only: bool,
                         submission_id: str | None, feedback: tuple[str, ...]) -> tuple[str, str, dict[str, str]]:
    """``(the replay key, the context digest, a digest for each member)`` for a request for work across a group (Stage 17b.3b).

    The key covers the group id, the CREATED event of the group, the sorted member list with the commit each is planned against, and the request, so the same request for the same
    group state is the same run and anything else is a different one.  Each member that gets a plan stores its own digest (derived from the key and the repository) as its run intent."""
    canonical_context = json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")
    context_digest = hashlib.sha256(canonical_context).hexdigest()
    body: dict[str, Any] = {"schema_version": "1.0", "kind": "group", "group_id": group_id, "group_created_event": int(created_event),
                            "members": [[repository, base] for repository, base in sorted(members)], "prompt": prompt, "context_digest": context_digest,
                            "risk": risk, "local_only": local_only}
    if submission_id is not None:
        body["submission_id"] = submission_id
    if feedback:
        body["feedback"] = list(feedback)
    key = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return key, context_digest, {repository: hashlib.sha256(f"{key}:{repository}".encode("utf-8")).hexdigest() for repository, _base in members}


def dispatchable_execution_profiles(policy: BetaExecutionPolicy) -> list[dict[str, str]]:
    """The task-type/model-role pairs of policy that a plan step may use (each matches exactly one local profile), sorted, in the shape a planning request carries them as
    execution_profiles.  Pure: shared by the planning request and the planner qualification case's guard test, so both offer the same pairs."""
    candidates = {(task_type, model_role) for profile in policy.profiles for task_type in profile.task_types for model_role in profile.model_roles}
    dispatchable: list[dict[str, str]] = []
    for task_type, model_role in sorted(candidates):
        try:
            policy.execution_profile_for(task_type, model_role)
        except ConfigurationError:
            continue
        dispatchable.append({"task_type": task_type, "model_role": model_role})
    return dispatchable


def _within(candidate: str, allowed: str) -> bool:
    # P6-04: containment is decided segment by segment (scope.scope_within), never by string prefix.  An identical
    # pattern widens nothing; an unsafe shape (absolute, '..') is refused by the execution-profile check, which
    # sends it back to the planner with feedback instead of failing the plan as malformed here.
    return candidate == allowed or scope_within(candidate, allowed)


def validate_run_plan(plan: StructuredPlan, request: PlannerRequest, *, scopes: tuple[str, ...], checks: tuple[str, ...]) -> None:
    """Apply user-supplied bounds in addition to immutable contract validation."""
    brief, spec = plan.brief, plan.plan_spec
    if brief.repository_id != request.repository_id or spec.repository_id != request.repository_id:
        raise ConductorError("planner returned a different repository")
    if f"git:{request.base_sha}" not in brief.context_sources or spec.brief_digest != brief.digest:
        raise ConductorError("planner output is not bound to the observed base")
    if scopes:
        if any(not any(_within(scope, allowed) for allowed in scopes) for scope in brief.requested_write_scope):
            raise ConductorError("planner expanded requested write scope")
        if any(not any(_within(scope, allowed) for allowed in scopes) for node in spec.nodes for scope in node.write_scope):
            raise ConductorError("planner expanded node write scope")
    if checks and any(check not in node.checks for node in spec.nodes for check in checks):
        raise ConductorError("planner omitted a requested deterministic check")
    # PlanSpec construction already validates artifacts, dependencies, scopes,
    # task/brief digest, and controller-owned minimum tiers.
    PlanSpec.from_object(spec.to_object())


class PlanningStopped(ConductorError):
    """Planning was stopped on purpose (a person cancelled the request) or the durable record of an attempt is not safe to build on; it is not a reason to try the next planner."""

    def __init__(self, message: str, failure_class: str) -> None:
        super().__init__(message)
        self.failure_class = failure_class


class _Planned:
    """One planner entry's answer, the exact request it saw and, for the durable tool path, the pending record awaiting authority."""

    def __init__(self, result: Any, request: PlannerRequest, pending: PendingAssistantInvocation | None = None,
                 runner: AssistantInvocationRunner | None = None) -> None:
        self.result, self.request, self.pending, self.runner = result, request, pending, runner


class RunService:
    def __init__(self, controller: Controller, *, router: PlannerRouter | None = None, jobs: JobRoutes | None = None):
        self.controller = controller
        self.cloud = CloudAccess(controller.db)   # Stage 17a.3: read fresh at every planner call; never cached
        # Stage 17b.1 (D-038): the planner is whatever the planner job list names, read from the stored settings at every call.  A router passed in (tests) walks its own entries.
        self.jobs = jobs or JobRoutes(lambda: controller)
        self._durable_tools = router is None   # entries of the controller's own list that are agent command-line tools run through the durable assistant lifecycle
        self.router = router if router is not None else self.jobs.planner_router(image_source=self._picture_source)
        self.adapter_ledger = AdapterEvidenceLedger(controller.db)
        self.assistant_runner = AssistantInvocationRunner(self.adapter_ledger)
        self.tool_identity_inspector = agent_tools.inspect_tool_identity
        # These narrow seams are for deterministic process fakes only.  The default production values remain the reviewed lifecycle callbacks.
        self.tool_supervisor_factory = planner_supervisor_type()
        self.tool_supervisor_kwargs: dict[str, Any] = {}
        self.lifecycle_factory = AssistantLifecycleController.create
        self.cancellation_ledger_factory = AssistantCancellationLedger
        self._tool_bundles: dict[str, tuple[AssistantAdapterProfile, AssistantLifecycleController, AdapterRegistry, AssistantInvocationRunner]] = {}
        self._bundle_lock = threading.Lock()   # (C-0) bundle construction is serialised, so concurrent first calls for one profile build exactly one lifecycle
        # D-023: a dashboard submission can be cancelled while its planner runs.  ``_inflight_planners`` maps a submission id to the planner invocation currently running for it (and the
        # runner that owns it); ``_cancelled_submissions`` makes a planner that has not started yet refuse to.
        self._inflight_planners: dict[str, tuple[str, AssistantInvocationRunner]] = {}
        self._cancelled_submissions: set[str] = set()

    def cancel_planner(self, submission_id: str, *, reason: str = "the operator canceled the request") -> dict[str, Any]:
        """Stop the planner invocation running for a dashboard submission, through the assistant lifecycle's own cancellation path.

        A planner that has not started yet will not start.  The invocation's durable record is closed by the lifecycle controller
        (``CANCELED`` with proof the process stopped); nothing here signals a process or edits a record itself.  Returns a bounded
        description of what happened.
        """
        self._cancelled_submissions.add(submission_id)
        running = self._inflight_planners.get(submission_id)
        if running is None:
            return {"stopped": False, "running": False}
        invocation_id, runner = running
        rows = self.controller.db.query("SELECT payload_json,payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (invocation_id,))
        if len(rows) != 1:
            return {"stopped": False, "running": False}
        body = json.loads(rows[0]["payload_json"])
        from .assistant_lifecycle import AssistantCancellationCommand
        command = AssistantCancellationCommand("1.0", "cancel-" + uuid.uuid4().hex[:24], "cancel-root-" + uuid.uuid4().hex[:24], invocation_id,
                                               str(rows[0]["payload_sha256"]), body["session_id"], body["instance_id"], "OPERATOR", 7000)
        try:
            outcome = runner.cancel(command, actor="controller", reason=reason[:300])
        except (ConfigurationError, ConductorError) as exc:
            return {"stopped": False, "running": True, "error": str(exc)[:200]}
        return {"stopped": outcome.state == "TERMINAL", "running": True, "state": outcome.state}

    def _tool_profile(self, entry: RouteEntry) -> tuple[AssistantAdapterProfile, InspectedExecutableIdentity, "agent_tools.ToolSpec"]:
        """Observe the exact program before durable invocation evidence and describe it as a planner profile named for this exact configuration."""
        spec = agent_tools.ToolSpec.from_connection(entry.connection)
        identity = self.tool_identity_inspector(spec)
        inspected = InspectedExecutableIdentity(identity["executable_path"], identity["harness_digest"], identity["build"])
        limits = {"timeout_seconds": spec.timeout_seconds, "input_bytes": 1_048_576, "output_bytes": 65_536, "stderr_bytes": 65_536, "max_concurrency": 1}
        configuration_digest = payload_sha256(planner_supervisor_type().tool_configuration_object(
            spec.kind, inspected.executable_path, inspected.executable_digest, inspected.build, spec.model, spec.effort, limits["timeout_seconds"]))
        adapter_id = "tool-" + configuration_digest[:20] + "-planner-v1"
        payload = {"adapter_id": adapter_id, "adapter_kind": spec.kind, "adapter_protocol": ASSISTANT_PROTOCOL,
                   "executable": inspected.executable_path, "endpoint_binding": None, "provider": TOOL_KINDS[spec.kind].provider,
                   "model": spec.model, "build": inspected.build, "harness_digest": inspected.executable_digest,
                   "configuration_digest": configuration_digest, "roles": ["planner"],
                   "capabilities": {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False},
                   "limits": limits, "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None,
                   "qualification_binding": None}
        return AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": adapter_id, "payload": payload, "payload_sha256": payload_sha256(payload)}), inspected, spec

    def _owns_the_controller(self) -> bool:
        """True only in the process that holds the controller's exclusive lock (``serve``, or an exclusive command).  Anything unreadable is not ownership."""
        try:
            return held_by_this_process(Path(self.controller.settings.database).parent)
        except Exception:  # noqa: BLE001 - ownership that cannot be established is no ownership
            return False

    def _tool_bundle(self, entry: RouteEntry) -> tuple[AssistantAdapterProfile, AssistantInvocationRunner, "agent_tools.ToolSpec"]:
        profile, identity, spec = self._tool_profile(entry)
        with self._bundle_lock:
            cached = self._tool_bundles.get(profile.envelope.object_id)
            if cached is not None:
                return cached[0], cached[3], spec
            return self._build_tool_bundle(entry, profile, identity, spec)

    def _build_tool_bundle(self, entry: RouteEntry, profile: AssistantAdapterProfile, identity: InspectedExecutableIdentity,
                           spec: "agent_tools.ToolSpec") -> tuple[AssistantAdapterProfile, AssistantInvocationRunner, "agent_tools.ToolSpec"]:
        cancellation = self.cancellation_ledger_factory(self.controller.db)

        def build(authority: Any) -> Any:
            implementation = self.tool_supervisor_factory(profile, identity, authority, reasoning_effort=spec.effort, **self.tool_supervisor_kwargs)
            with contextlib.suppress(AttributeError):
                implementation.image_source = self._picture_source   # Stage 17c: a tool that takes pictures as files can be given them
            return implementation

        try:
            lifecycle = self.lifecycle_factory(
                cancellation, build, wall_clock=utc_now, monotonic=time.monotonic,
                id_factory=lambda: uuid.uuid4().hex,
                restart_identity_reader=read_restart_process_identity,
                signal_sender=os.kill, waiter=time.sleep,
            )
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"the planner runtime for {entry.named} is unavailable") from exc
        registry = AdapterRegistry((lifecycle.supervisor,))
        runner = AssistantInvocationRunner(
            AdapterEvidenceLedger(self.controller.db), registry=registry,
            implementation=lifecycle.supervisor, lifecycle=lifecycle,
        )
        try:
            # (C-0) Restart reconciliation ends every unfinished record of this profile, so it may run only in the process that owns the controller (holds its exclusive lock): there no
            # other live planner can exist.  Any other process only checks that the profile is clear and otherwise refuses, leaving the live owner's planner and its held result alone.
            if self._owns_the_controller():
                lifecycle.reconcile(actor="controller", reason="planner-restart-reconciliation", remaining_ms=7000)
            lifecycle.assert_restart_ready()
        except (ConfigurationError, TimeoutError) as exc:
            quarantined = "quarantined" in str(exc)
            raise ConfigurationError(f"the planner runtime for {entry.named} is unavailable" + (
                ": an earlier planner process of this tool could not be proven stopped, so planning with it stays off to avoid two planners running at once. "
                "Make sure the old planner process has ended (forgecommand doctor lists what is running), then restart the controller." if quarantined else
                ": an earlier planner run of this tool is not finished or is owned by another running controller process. Nothing was started. "
                "Wait for it to finish, or restart the controller so it can settle the earlier run.")) from exc
        self._tool_bundles[profile.envelope.object_id] = (profile, lifecycle, registry, runner)
        return profile, runner, spec

    @staticmethod
    def _invocation_id(intent_digest: str, position: int) -> str:
        fixed = hashlib.sha256(intent_digest.encode()).hexdigest()
        return f"planner-{fixed}" if position == 0 else f"planner-{fixed}-{position}"

    def _invoke_tool(self, entry: RouteEntry, request: PlannerRequest, *, intent_digest: str, digest_of_list: str,
                     bundle: tuple[AssistantAdapterProfile, AssistantInvocationRunner, "agent_tools.ToolSpec"] | None = None) -> PendingAssistantInvocation | Any:
        profile, runner, spec = bundle or self._tool_bundle(entry)   # (C-0: ``_call_entry`` passes the one bundle it fetched, so a call uses one runner)
        fixed = hashlib.sha256(intent_digest.encode()).hexdigest()
        invocation_id = self._invocation_id(intent_digest, entry.position)
        suffix = "" if entry.position == 0 else f"-{entry.position}"
        repository_identity = "repo-" + payload_sha256({"schema_version": "1.0", "repository_id": request.repository_id})
        stamp = self._timestamp_token(request.created_at)
        body = {"invocation_id": invocation_id, "adapter_id": profile.envelope.object_id, "adapter_digest": profile.digest,
                "invocation_kind": "PLANNER", "role": "planner", "repository_id": repository_identity, "base_sha": request.base_sha,
                "candidate_sha": None, "evidence_digest": None, "provider": TOOL_KINDS[spec.kind].provider, "model": spec.model,
                "build": profile.envelope.payload["build"], "harness_digest": profile.envelope.payload["harness_digest"],
                "configuration_digest": profile.envelope.payload["configuration_digest"], "credential_profile_id": None,
                "effective_limits_digest": payload_sha256({"limits": profile.to_object()["payload"]["limits"]}),
                "session_id": f"session-{fixed[:32]}{suffix}-{stamp}", "instance_id": f"instance-{fixed[:32]}{suffix}-{stamp}", "request_digest": request.digest,
                "response_schema_digest": payload_sha256(primary_structured_response_schema()),
                "fallback_chain_digest": digest_of_list,
                "fallback_from_invocation_id": None, "offline_policy": "ONLINE", "idempotency_key": invocation_id}
        return runner.run(profile=profile, intent=body, request=json.loads(request.canonical_bytes()), actor="controller", reason="job-list-planner", implementation=None)

    @staticmethod
    def _timestamp_token(value: str) -> str:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")

    def _planner_timestamp(self, intent_digest: str) -> str:
        fixed = hashlib.sha256(intent_digest.encode()).hexdigest()
        row = self.controller.db.query("SELECT payload_json FROM assistant_invocation_intents WHERE invocation_id=? OR invocation_id LIKE ? ORDER BY sequence_id LIMIT 1",
                                       (f"planner-{fixed}", f"planner-{fixed}-%"))
        if not row:
            return datetime.fromisoformat(utc_now().replace("Z", "+00:00")).astimezone(UTC).replace(microsecond=0).isoformat()
        session = json.loads(row[0]["payload_json"])["session_id"]
        token = session.rsplit("-", 1)[-1]
        try:
            return datetime.strptime(token, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).isoformat()
        except ValueError as exc:
            raise ConfigurationError("durable planner timestamp identity is invalid") from exc

    def run(self, prompt: str, *, cwd: str | Path, repository: str | None = None,
            scopes: list[str] | None = None, checks: list[str] | None = None,
            risk: str = "MEDIUM", local_only: bool = False,
            clarification_answers: list[str] | None = None, actor: str) -> RunResult:
        """Plan and, for LOW and MEDIUM risk, start the new plan: ``prepare`` then ``commit`` in one call (the caller is the confirmation).  ``actor`` is recorded on the new tasks."""
        outcome = self.prepare(prompt, cwd=cwd, repository=repository, scopes=scopes, checks=checks, risk=risk,
                               local_only=local_only, clarification_answers=clarification_answers)
        if outcome.prepared is None:
            return outcome
        return self.commit(outcome.prepared, actor=actor)

    def prepare(self, prompt: str, *, cwd: str | Path, repository: str | None = None,
                scopes: list[str] | None = None, checks: list[str] | None = None,
                risk: str = "MEDIUM", local_only: bool = False,
                clarification_answers: list[str] | None = None, clarification_context: str | None = None, submission_id: str | None = None,
                prospective: Any = None, check_gate: bool = False, feedback: list[str] | None = None, cloud_chosen: bool = False,
                request_id: str | None = None, cloud_members: tuple[str, ...] | None = None) -> RunResult:
        """Everything ``run`` does before a plan becomes controller state.

        Returns a result with ``prepared`` set when a valid plan is ready to commit; otherwise the clarification, block or
        already-recorded plan that ``run`` would have returned.  Nothing is persisted by this call.

        ``prospective`` (D-023) is a repository that does not exist yet: a planning copy standing in for a new project the request
        asked for.  It is used only for this planning call; ``commit`` still requires the repository to be registered.

        ``check_gate`` (Stage 16g, D-031) makes the plan's required checks pass the same command policy dispatch uses before the plan can
        be shown to a person: mechanical fixes are applied and recorded, any other check the sandbox cannot run is sent back to the
        planner (at most ``MAX_REPLANS`` times), and a plan that still cannot run is refused with a plain explanation.  ``feedback`` is
        plain text telling the planner why an earlier plan was not used.
        """
        kwargs = dict(cwd=cwd, repository=repository, scopes=scopes, risk=risk, local_only=local_only,
                      clarification_answers=clarification_answers, clarification_context=clarification_context, submission_id=submission_id, prospective=prospective, cloud_chosen=cloud_chosen, request_id=request_id,
                      cloud_members=cloud_members)
        feedback_lines = tuple(item for item in (feedback or ()) if isinstance(item, str) and item.strip())
        if not check_gate:
            return self._prepare_once(prompt, checks=checks, feedback=feedback_lines, check_gate=False, **kwargs)
        notes: list[dict[str, str]] = []
        requested = list(checks or [])
        if requested:
            asked = plan_checks.assess_all(_bounded_items(requested, "check"))
            refused = [item for item in asked if not item.runnable]
            if refused:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": plan_checks.explanation(refused)})
            notes.extend(plan_checks.normalisation_notes({item.original: item for item in asked}))
            requested = [item.final for item in asked]
        for round_number in range(plan_checks.MAX_REPLANS + 1):
            outcome = self._prepare_once(prompt, checks=requested, feedback=feedback_lines, check_gate=True, **kwargs)
            if outcome.status != "CHECKS_REJECTED":
                if outcome.prepared is not None:
                    return replace(outcome, prepared=replace(outcome.prepared, notes=(*notes, *outcome.prepared.notes)))
                return RunResult(outcome.status, {**outcome.body, **({"notes": notes} if notes else {})}, outcome.prepared)
            if round_number >= plan_checks.MAX_REPLANS:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": outcome.body["explanation"],
                                             "notes": notes})
            notes.append({"kind": "REPLANNED", "round": str(round_number + 1), "detail": outcome.body["rejected_words"]})
            feedback_lines = (*feedback_lines, outcome.body["feedback"])
        raise ConductorError("plan check gate ended without a result")  # unreachable: the loop returns on every path

    def _prepare_once(self, prompt: str, *, cwd: str | Path, repository: str | None, scopes: list[str] | None, checks: list[str] | None,
                      risk: str, local_only: bool, clarification_answers: list[str] | None, clarification_context: str | None, submission_id: str | None,
                      prospective: Any, check_gate: bool, feedback: tuple[str, ...], cloud_chosen: bool = False, request_id: str | None = None,
                      cloud_members: tuple[str, ...] | None = None) -> RunResult:
        prompt = bounded_prompt(prompt)
        if risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ConductorError("run risk is invalid")
        scopes, checks = _bounded_items(scopes or [], "scope"), _bounded_items(checks or [], "check")
        repo = prospective if prospective is not None else registered_repository(self.controller, cwd=cwd, override=repository)
        chosen = bool(cloud_chosen and prospective is not None)   # F-065: a new project whose requester chose cloud planning and review (it cannot be granted before it is registered)
        # Planning must have no durable side effect: a clarification, timeout,
        # unavailable adapter, or malformed result cannot warm the context
        # cache.  submit_objective() performs the normal durable cache write
        # only after a valid immutable plan has been accepted.
        line_plan = self._project_line_for_planning(repo, request_id, prospective=prospective, cloud_members=cloud_members)
        if isinstance(line_plan, RunResult):
            return line_plan
        if line_plan is None:
            base_sha, summary = scan_repository(repo.repository_id, repo.local_checkout, repo.default_branch, git=self.controller.git)
        else:   # FC-SHADOW-FOLLOWUP 11q-2a: the repository as the project already holds it (its line, pinned above), listed from that commit's own tree
            base_sha, summary = scan_repository(repo.repository_id, repo.local_checkout, repo.default_branch, git=self.controller.git, at_commit=line_plan[0].line_sha, project_line=line_plan[1])
        answers = _bounded_items(clarification_answers or [], "clarification answer")
        request_context = {
            "repository_context": summary, "requested_write_scope": list(scopes),
            "requested_checks": list(checks), "risk_class": risk,
            "clarification_answers": list(answers),
        }
        if clarification_context:
            if len(clarification_context) > MAX_PROMPT_CHARS:
                raise ConductorError(f"clarification context must contain at most {MAX_PROMPT_CHARS} characters")
            request_context["clarification_context"] = clarification_context
        if feedback:
            request_context["plan_feedback"] = list(feedback)
        documents = Documents(self.controller.db, lambda: self.controller.settings) if request_id else None
        if documents is not None:
            digests = sorted(item["digest"] for item in documents.for_request(request_id))
            if digests:
                request_context["request_document_digests"] = digests   # the files themselves are added below, once the cloud decision says whether they must be redacted
        intent_digest, context_digest = run_intent_digests(
            repository_id=repo.repository_id, base_sha=base_sha, prompt=prompt,
            context=request_context, scopes=scopes, checks=checks, risk=risk,
            local_only=local_only, clarification_answers=answers, submission_id=submission_id, feedback=feedback,
        )
        # FUN-06: a request without a submission id (the command line, the API) whose earlier plan has finished is a new attempt with its own identity; one whose plan is still under way
        # is a replay that starts nothing.  A dashboard submission is its own attempt already, so repeating it replays it whatever the state of its plan.
        first_digest = intent_digest
        intent_digest, live_plan = self._current_intent(intent_digest, repeatable=submission_id is None)
        if live_plan is not None:
            return self._replayed_plan(live_plan, risk=risk)
        # The first real controller timestamp is encoded losslessly in the
        # durable session identity and recovered on an exact retry.
        pending: PendingAssistantInvocation | None = None
        pending_runner: AssistantInvocationRunner | None = None
        # Stage 17b.1 (D-038): the planner is the first usable entry of the planner list.  Before each entry is asked it is checked: qualified for the job, allowed by the
        # repository's operating-profile allowlists (FR-18), and, for a cloud route, allowed by the cloud decision read from durable state at that moment (cloud connections on, the
        # air-gapped lock off, this repository granted).  A skipped entry is recorded with its reason and never called.
        # A corrected plan for one member of a set of work across a group (D-039, Stage 17b.3b) is planned under the group's cloud rule: every member's decision must allow cloud.
        scope = list(cloud_members) if cloud_members else None
        cloud = self._strictest_cloud(repo.repository_id, chosen, scope, request_id=request_id)
        cloud_note = _cloud_note(cloud)
        try:
            effective = effective_policy_for(self.controller.policy_body, repo.policy_profile)
            others = [effective_policy_for(self.controller.policy_body, self.controller.registry.get(member).policy_profile) for member in (scope or ()) if member != repo.repository_id]
        except OperatingPolicyRefusal as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "POLICY_DENIAL",
                                         "reason": f"the operating policy for this repository cannot be trusted ({exc}); no planner was called"})
        effective = effective if effective.allowlists else None
        member_allowlists = [JobRoutes.allowlist_gate(item if item.allowlists else None) for item in others]
        try:
            listed = self.router.entries()
        except StructuredAgentError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class.value})
        # The request text and its documents go to a cloud route only when the cloud decision allowed it, and then they are redacted like any other text sent there; otherwise they
        # stay local and are given as they are.  The decision is read again by the gate before each cloud entry.
        cloud_possible = cloud.allowed and not local_only and any(entry.cloud for entry in listed)
        planner_prompt = redact_text(prompt) if cloud_possible else prompt
        try:
            planner_context = self._with_execution_profiles(dict(request_context))
        except ConfigurationError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                         "reason": f"The controller's execution policy is unavailable, so no planner was called ({exc})."})
        if line_plan is not None:   # one plain sentence, added after the intent digests were made (the line itself is in the digested repository context)
            planner_context["project_changes"] = redact_text(line_plan[2]) if cloud_possible else line_plan[2]
        catalog = assessment_steps.catalog(self._assessment_connections(), repo.repository_id)
        if catalog:   # FC-27.2 (D-077): ids only; added after the intent digests were made, so work with no usable connection is planned exactly as before
            planner_context["assessment_catalog"] = catalog
        if cloud_possible:   # a person's directions (the plan feedback) and clarification answers are text like the request: redacted before a cloud route can carry them
            for key in ("plan_feedback", "clarification_answers", "clarification_context"):
                if planner_context.get(key):
                    value = planner_context[key]
                    planner_context[key] = ([redact_text(str(item)) for item in value]
                                            if isinstance(value, list) else redact_text(str(value)))
        if documents is not None and request_context.get("request_document_digests"):
            try:
                block = documents.planner_context(request_id, redact=cloud_possible, image_capable=self._routes_have_image_reader(listed, local_only=local_only or not cloud.allowed))
            except ConductorError as exc:
                return RunResult("BLOCKED", {"status": "BLOCKED", "reason": f"The request's documents could not be used, so nothing was sent to a planner: {exc}", "failure_class": "VALIDATION_FAILURE"})
            if block is not None:
                planner_context["request_documents"] = block
        # FC-34.1 (D-089): the labelled, lower-priority instructions of the agent configuration chosen for planning, added after the intent digests were made (so the digests and invocation ids are
        # what they were) and only when the switch is on and one is chosen.  Off returns here and adds no key.
        agent_gate = None
        agent_record = agent_configurations.active_record(self.controller.db)
        if agent_record is not None:
            chosen = agent_configurations.resolve(agent_record.values, adapter=PLANNER_REVIEWER_ADAPTER_ID, role="planner", repository_id=repo.repository_id, request_id=request_id)[0]
            if chosen is not None:
                refused, agent_gate = self._apply_planner_configuration(chosen, listed, planner_context, cloud_possible=cloud_possible, repository_id=repo.repository_id)
                if refused is not None:
                    return refused
        request = PlannerRequest(repository_id=repo.repository_id, base_sha=base_sha, prompt=planner_prompt,
                                 context=planner_context, created_at=self._planner_timestamp(intent_digest))
        if len(request.canonical_bytes()) > MAX_PLANNER_REQUEST_BYTES:
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                         "reason": "The request and its documents together are larger than a planner can be given in one go, so nothing was sent. Shorten the request or attach fewer documents, then describe the work again."})
        if submission_id is not None and submission_id in self._cancelled_submissions:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": "the request was canceled before the planner started", "failure_class": "CANCELLATION"})
        # The text above was prepared (redacted or not) from the cloud decision read at the start.  A cloud entry may be asked only if that decision allowed it: a decision that turns
        # "allowed" between two entries must not send text that was prepared for local models only, so the local-only gate applies whenever the first decision was no.
        gate = JobRoutes.combine(JobRoutes.local_only_gate() if local_only else None, JobRoutes.allowlist_gate(effective), *member_allowlists,
                                 self._group_cloud_gate(scope, request_id=request_id) if scope else self.jobs.cloud_gate(repo.repository_id, chosen=chosen, request_id=request_id),
                                 None if cloud.allowed else JobRoutes.prepared_for_local_gate(), agent_gate)
        digest_of_list = list_digest(listed)
        subject = self._invocation_id(intent_digest, 0)
        try:
            outcome = self.router.complete(
                request, risk_class=risk, gate=gate, entries=listed,
                call=lambda entry: self._call_entry(entry, self._request_for_entry(request, entry), intent_digest=intent_digest,
                                                    digest_of_list=digest_of_list, submission_id=submission_id))
        except PlanningStopped as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class})
        except NoRoute as exc:
            self.jobs.record_evidence(exc.trace, "PLAN", subject, repo.repository_id)
            reason = f"{cloud.words}; {exc}" if not cloud.allowed and any(item.code == "CLOUD_NOT_ALLOWED" for item in exc.trace.skipped) else str(exc)
            policy_only = bool(exc.trace.skipped) and not exc.trace.unavailable and all(item.code == POLICY_ALLOWLIST for item in exc.trace.skipped)
            if policy_only:
                reason += " (no planner was called, because the operating policy allows none of the planners on the list)"
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": reason, "failure_class": "POLICY_DENIAL" if policy_only else exc.failure_class.value,
                                        **({"cause": "NO_PLANNER"} if exc.no_planner and not policy_only else {})})
        except StructuredAgentError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class.value})
        self.jobs.record_evidence(outcome.trace, "PLAN", subject, repo.repository_id)
        planned: _Planned = outcome.value
        result, sent_request, pending, pending_runner = planned.result, planned.request, planned.pending, planned.runner
        entry, trace = outcome.entry, outcome.trace
        # The persisted mode keeps its historical spelling: the first entry asked, a later entry after an earlier one was unavailable, or a local entry used because the cloud was not
        # allowed or the request asked for local models only.  Which connection answered, at which position, is in the route evidence.
        cloud_off = local_only or not cloud.allowed or (not entry.cloud and any(item.code == "CLOUD_NOT_ALLOWED" for item in trace.skipped))
        if cloud_off and not entry.cloud:
            mode = "LOCAL_ONLY"
        else:
            mode = PERSISTED_FALLBACK_MODE if trace.unavailable else PERSISTED_PRIMARY_MODE
        if entry.cloud:
            cloud_note = _cloud_note(cloud if cloud.allowed else self._strictest_cloud(repo.repository_id, chosen, scope, request_id=request_id))
        else:
            fresh = self._strictest_cloud(repo.repository_id, chosen, scope, request_id=request_id)
            cloud_note = _cloud_note(fresh if not fresh.allowed else cloud)
        if isinstance(result, Clarification):
            if pending is not None:
                if pending_runner is None:
                    raise ConfigurationError("default planner finalizer is unavailable")
                terminal = pending_runner.finalize_clarification(pending, actor="controller", reason="validated-clarification")
                if (terminal.invocation_id != pending.invocation_id or terminal.event_type != "CLARIFICATION"
                        or terminal.output_digest != pending.output_digest):
                    return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"})
            return RunResult("NEEDS_CLARIFICATION", {"status": "NEEDS_CLARIFICATION", "questions": list(result.questions)})
        # Preserve the adapter's raw placeholder-bearing draft digest as
        # provider evidence. The controller is the only boundary that may
        # bind it to immutable TaskBrief truth.
        raw_output_digest = response_digest(result)
        # The adapters normally run this exact pure validation themselves.
        # Repeat it at the service boundary so a direct/alternate adapter
        # cannot bypass request-bound identity, timestamp, scope, or tool
        # constraints before the controller-owned digest binding step.
        revalidated = validate_structured_response({
            "task_brief": result.brief.to_object(), "plan_spec": result.plan_spec.to_object(),
        }, sent_request)
        if not isinstance(revalidated, StructuredPlan):  # defensive type boundary
            raise ConductorError("planner returned an unexpected clarification after plan validation")
        result = revalidated
        gate_notes: tuple[dict[str, str], ...] = ()
        if check_gate:
            gated, rejected, applied = self._gate_checks(result)
            if rejected:
                if pending is not None:
                    if pending_runner is None:
                        raise ConfigurationError("default planner finalizer is unavailable")
                    pending_runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason="plan-checks-not-runnable")
                return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": plan_checks.feedback_for(rejected),
                                                     "explanation": plan_checks.explanation(rejected),
                                                     "rejected_words": ", ".join(f"`{item.original[:120]}`" for item in rejected)})
            unchecked = plan_checks.unchecked_steps(gated.plan_spec.nodes, allow_unchecked=self.controller.settings.allow_unchecked_results)
            if unchecked:
                # F-077: a step that changes files but lists no check cannot run anything and could never be accepted: back to the planner.
                if pending is not None:
                    if pending_runner is None:
                        raise ConfigurationError("default planner finalizer is unavailable")
                    pending_runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason="plan-steps-without-checks")
                return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": plan_checks.unchecked_feedback(unchecked),
                                                     "explanation": plan_checks.unchecked_explanation(unchecked),
                                                     "rejected_words": ", ".join(f"`{title}` has no check" for title in unchecked)})
            result, gate_notes = gated, tuple(applied)
        try:
            execution_refusals = self._execution_refusals(result)
        except ConfigurationError as exc:
            if pending is not None:
                if pending_runner is None:
                    raise ConfigurationError("default planner finalizer is unavailable")
                pending_runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason="execution-policy-unavailable")
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                         "reason": f"The controller's execution policy changed or became unavailable after planning, so nothing can start ({exc})."})
        if execution_refusals:
            if pending is not None:
                if pending_runner is None:
                    raise ConfigurationError("default planner finalizer is unavailable")
                pending_runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason="plan-execution-profile-not-runnable")
            explanation = " ".join(execution_refusals)
            if not check_gate:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": explanation})
            return RunResult("CHECKS_REJECTED", {
                "status": "CHECKS_REJECTED", "feedback": explanation,
                "explanation": explanation,
                "rejected_words": "an unsupported task type, model role, or repository scope",
            })
        refused = self._gate_assessments(result, repo.repository_id)
        if refused:
            # FC-27.2 (D-077): a step that names an assessment the project may not use is a plan defect: back to the planner (and a person gets plain words if it keeps naming one).
            if pending is not None:
                if pending_runner is None:
                    raise ConfigurationError("default planner finalizer is unavailable")
                pending_runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason="plan-assessments-not-allowed")
            if not check_gate:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": assessment_steps.explanation(refused)})
            return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": assessment_steps.feedback_for(refused, catalog), "explanation": assessment_steps.explanation(refused),
                                                 "rejected_words": "an assessment step that is not available"})
        result = self._with_unused_brief_id(result, intent_digest)
        bound = StructuredPlan(result.brief, self.controller.bind_planner_draft(result.brief, result.plan_spec))
        validate_run_plan(bound, sent_request, scopes=scopes, checks=checks)
        submission = {"request_digest": sent_request.digest, "output_digest": raw_output_digest,
                      "mode": mode, "planner_identity": bound.plan_spec.planner_identity,
                      "model_identity": entry.identity or entry.connection_id,
                      "fallback_from": PERSISTED_PRIMARY_MODE if mode == PERSISTED_FALLBACK_MODE else None}
        run_evidence = {"intent_digest": intent_digest, "repository_id": repo.repository_id,
                        "base_sha": base_sha, "context_digest": context_digest,
                        "risk_class": risk, "local_only": local_only}
        if submission_id is not None or intent_digest != first_digest:
            run_evidence["submission_bound"] = True   # FC-21.5 (D-066): the ids are seeded with the run-intent key (FUN-06: also a new attempt after a finished plan, so it never reuses its ids)
        if line_plan is not None:
            run_evidence["project_line"] = line_plan[1]   # 11q-2a: the plan is stored on the line, and only while the line is unchanged
        return RunResult("PREPARED", {"status": "PREPARED"}, PreparedRun(
            brief=bound.brief, plan_spec=bound.plan_spec, submission=submission, run_evidence=run_evidence, risk=risk,
            pending=pending, runner=pending_runner, notes=(cloud_note, *gate_notes)))

    def _project_line_for_planning(self, repo: Any, request_id: str | None, *, prospective: Any, cloud_members: tuple[str, ...] | None) -> RunResult | tuple[Any, dict[str, Any], str] | None:
        """FC-SHADOW-FOLLOWUP 11q-2a: ``None`` when the request is planned as it always was (switch off, not SHADOW mode, not a Work request, a new or group repository, or a project that holds no approved
        work the main branch lacks); otherwise ``(the pinned line, its binding, the planner's sentence)``, or a BLOCKED result.  The line is decided from the controller's records and pinned before anything
        scans it; a conflict or a failure to read the records stops the request before planning and never falls back to the main branch."""
        controller = self.controller
        if (not project_line.LINE_PLANNING_ENABLED or request_id is None or prospective is not None or cloud_members
                or controller.settings.rollout_mode != "SHADOW"):
            return None
        rows = controller.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))
        blocked = {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"}
        if rows:
            work_project_id = str(rows[0]["work_project_id"])
        else:
            # 11q-3b D1: submit starts planning before it writes the project link, so a follow-up can be planned while the row is still missing.  The request file's own ``work_project_id`` says which
            # project it belongs to (the linker repairs a missing row from the same field).  A file that does not say keeps the old behaviour (a request in no project); one that names a project it
            # cannot be read for never falls back to the main branch.
            from .request_flow import RequestFlow, requests_root
            path = requests_root(controller.settings) / f"{request_id}.json"
            if not os.path.lexists(path):
                return None
            try:
                record = RequestFlow._read(path)
            except ConductorError:
                return RunResult("BLOCKED", {**blocked, "reason": "The request names no project the controller could read, so it did not plan on a guess. Nothing was planned and nothing was started. Send the request again from the project."})
            named = record.get("work_project_id")
            if named is None:
                return None
            if not isinstance(named, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", named):
                return RunResult("BLOCKED", {**blocked, "reason": "The request names a project the controller could not read, so it did not plan on a guess. Nothing was planned and nothing was started. Send the request again from the project."})
            work_project_id = named
        checkout, git = repo.local_checkout, controller.git
        try:
            head = git.resolve_branch(checkout, repo.default_branch)
            with controller.db.transaction(immediate=False) as connection:
                line = project_line.compute_line(connection, git, checkout, work_project_id, repo.repository_id, head)
                if line.is_head:
                    return None
                titles = project_line.titles_of(connection, [task_id for task_id, _commit in line.included])
            line = project_line.pin_line(git, checkout, line)
        except project_line.ProjectLineConflict as conflict:
            with controller.db.transaction(immediate=False) as connection:
                named = project_line.titles_of(connection, conflict.task_ids)
            who = ", ".join(f'"{title}" ({task_id})' for task_id, title in named.items())
            return RunResult("BLOCKED", {**blocked, "reason": f"This project already holds approved changes that cannot be combined: {who} change the same files in different ways, so the controller cannot say what "
                                                              "this request should build on. Nothing was planned and nothing was started. Withdraw one of those approvals, or resolve the difference and then describe the work again."})
        except (project_line.ProjectLineError, ConductorError) as exc:
            return RunResult("BLOCKED", {**blocked, "reason": f"The controller could not work out what this project already holds, so it did not plan on a guess ({str(exc)[:300]}). Nothing was planned and nothing was started. Try again, or withdraw the approval it names."})
        return line, project_line.binding(line, work_project_id), project_line.planning_note([titles[task_id] for task_id, _commit in line.included])

    # ---- work across a group's repositories (Stage 17b.3b, D-041, D-042)
    def _strictest_cloud(self, repository_id: str, chosen: bool, members: list[str] | None, *, request_id: str | None = None) -> Any:
        """The cloud decision for a repository, or, when ``members`` are given, the first member that does not allow cloud (the strictest decides); read from durable state now."""
        if not members:
            return self.cloud.decision(repository_id, chosen=chosen, request_id=request_id)
        first = None
        for member in members:
            decision = self.cloud.decision(member, chosen=chosen if member == repository_id else False, request_id=request_id)
            if not decision.allowed:
                return decision
            first = first or decision
        return first

    def _group_cloud_gate(self, members: list[str], *, request_id: str | None = None) -> Any:
        """Skip a cloud entry unless the cloud decision of EVERY member, read from durable state right now (before each cloud entry), allows it (D-041: the strictest member decides)."""
        def gate(entry: RouteEntry) -> Any:
            if not entry.cloud:
                return None
            for member in members:
                decision = self.cloud.decision(member, request_id=request_id)
                if not decision.allowed:
                    return (CLOUD_NOT_ALLOWED, f"{member} is not allowed to use cloud connections ({decision.words.removeprefix('cloud not used: ')})")
            return None
        return gate

    def _group_holds_unpublished_approvals(self, members: list[str], request_id: str | None) -> RunResult | None:
        """FC-SHADOW-FOLLOWUP 11q-2b2: work across a group cannot yet be planned on a project line.  With the line switch on, in SHADOW mode, for a Work request, a member that already holds approved work its main
        branch lacks stops the request before any member is scanned or any planner is called; there is never a fall back to the main branch.  Otherwise ``None`` (nothing changes).  Nothing is combined or written."""
        controller = self.controller
        if not project_line.LINE_PLANNING_ENABLED or request_id is None or controller.settings.rollout_mode != "SHADOW":
            return None
        rows = controller.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))
        if not rows:
            return None
        work_project_id, git = str(rows[0]["work_project_id"]), controller.git
        blocked = {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"}
        holding: list[str] = []
        try:
            for repository_id in sorted(set(members)):
                try:
                    repo = controller.registry.get(repository_id)
                except ConfigurationError:
                    continue   # an unregistered member keeps its own message in the member loop
                head = git.resolve_branch(repo.local_checkout, repo.default_branch)
                with controller.db.transaction(immediate=False) as connection:
                    approvals = project_line.included_approvals(connection, git, repo.local_checkout, work_project_id, repository_id)
                    pending = [item.task_id for item in approvals if not git.is_ancestor(repo.local_checkout, item.commit, head)]
                    if pending:
                        titles = project_line.titles_of(connection, pending)
                        holding.append(f"{repository_id} (" + ", ".join(f'"{titles.get(task_id, task_id)}" ({task_id})' for task_id in pending) + ")")
        except (project_line.ProjectLineError, ConductorError) as exc:
            return RunResult("BLOCKED", {**blocked, "reason": f"The controller could not work out what this project already holds, so it did not plan on a guess ({str(exc)[:300]}). Nothing was planned and nothing was started. Try again, or withdraw the approval it names."})
        if not holding:
            return None
        return RunResult("BLOCKED", {**blocked, "reason": f"This project already holds approved changes in {'; '.join(holding)} that its main branch does not have yet. Work across a group cannot yet build on approved changes, so nothing was planned "
                                                          "and nothing was started. Withdraw or publish those approvals first, or ask for this work in a single-repository project."})

    def prepare_group(self, prompt: str, *, group_id: str, created_event: int, members: list[str], risk: str = "MEDIUM", local_only: bool = False,
                      submission_id: str | None = None, check_gate: bool = True, feedback: list[str] | None = None, clarification_context: str | None = None,
                      request_id: str | None = None) -> RunResult:
        """Plan work across the repositories of a group with one planner call that sees every member, and validate every member's plan.  Nothing is persisted.

        ``members`` is the snapshot taken when the work was asked for (never the group as it is now).  The plan's required checks pass the same gate a single plan's do; a member's
        plan that fails it is sent back to the planner with the member's name, at most ``MAX_REPLANS`` times.  Returns ``prepared`` (a ``PreparedGroupRun``) when a valid set is ready."""
        feedback_lines = tuple(item for item in (feedback or ()) if isinstance(item, str) and item.strip())
        kwargs = dict(group_id=group_id, created_event=created_event, members=members, risk=risk, local_only=local_only, submission_id=submission_id, clarification_context=clarification_context, request_id=request_id)
        refusal = self._group_holds_unpublished_approvals(members, request_id)
        if refusal is not None:
            return refusal
        notes: list[dict[str, str]] = []
        for round_number in range(plan_checks.MAX_REPLANS + 1):
            outcome = self._prepare_group_once(prompt, feedback=feedback_lines, check_gate=check_gate, **kwargs)
            if outcome.status != "CHECKS_REJECTED":
                if outcome.prepared is not None:
                    return replace(outcome, prepared=replace(outcome.prepared, notes=(*notes, *outcome.prepared.notes)))
                return RunResult(outcome.status, {**outcome.body, **({"notes": notes} if notes else {})}, outcome.prepared)
            if round_number >= plan_checks.MAX_REPLANS:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": outcome.body["explanation"], "notes": notes})
            notes.append({"kind": "REPLANNED", "round": str(round_number + 1), "detail": outcome.body["rejected_words"]})
            feedback_lines = (*feedback_lines, outcome.body["feedback"])
        raise ConductorError("plan check gate ended without a result")   # unreachable: the loop returns on every path

    def _prepare_group_once(self, prompt: str, *, group_id: str, created_event: int, members: list[str], risk: str, local_only: bool, submission_id: str | None,
                            clarification_context: str | None, request_id: str | None, feedback: tuple[str, ...], check_gate: bool) -> RunResult:
        prompt = bounded_prompt(prompt)
        if risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ConductorError("run risk is invalid")
        ids = sorted(set(members))
        if not 1 <= len(ids) <= MAX_GROUP_MEMBERS:
            raise ConductorError(f"A set of work across a group needs between 1 and {MAX_GROUP_MEMBERS} repositories; this one has {len(ids)}.")
        repos: dict[str, Any] = {}
        member_contexts: dict[str, dict[str, Any]] = {}
        bases: dict[str, str] = {}
        for repository_id in ids:
            try:
                repo = self.controller.registry.get(repository_id)
            except ConfigurationError:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                             "reason": f"{repository_id} is no longer registered with this controller, so work across its group cannot be planned. Nothing was started."})
            base_sha, summary = scan_repository(repo.repository_id, repo.local_checkout, repo.default_branch, git=self.controller.git)
            repos[repository_id], bases[repository_id] = repo, base_sha
            member_contexts[repository_id] = {"repository_context": summary, "requested_write_scope": [], "requested_checks": [], "risk_class": risk}
        shared_context: dict[str, Any] = {"risk_class": risk, "clarification_answers": []}
        if clarification_context:
            if len(clarification_context) > MAX_PROMPT_CHARS:
                raise ConductorError(f"clarification context must contain at most {MAX_PROMPT_CHARS} characters")
            shared_context["clarification_context"] = clarification_context
        if feedback:
            shared_context["plan_feedback"] = list(feedback)
        documents = Documents(self.controller.db, lambda: self.controller.settings) if request_id else None
        if documents is not None:
            digests = sorted(item["digest"] for item in documents.for_request(request_id))
            if digests:
                shared_context["request_document_digests"] = digests   # request-level material: it is shared by every member and counts for each member's cloud decision
        intent_digest, context_digest, member_digests = group_intent_digests(
            group_id=group_id, created_event=created_event, members=[(repository, bases[repository]) for repository in ids], prompt=prompt,
            context={"members": member_contexts, "shared": shared_context}, risk=risk, local_only=local_only, submission_id=submission_id, feedback=feedback)
        marks = ",".join("?" for _ in member_digests)
        prior = self.controller.db.query(f"SELECT plan_id FROM run_intents WHERE intent_digest IN ({marks})", tuple(member_digests.values()))
        if prior:
            return RunResult("ALREADY_PLANNED", {"status": "ALREADY_PLANNED", "plan_ids": [str(row["plan_id"]) for row in prior]})
        decisions = {repository: self.cloud.decision(repository, request_id=request_id) for repository in ids}
        blocked = next((f"{repository}: {decision.words.removeprefix('cloud not used: ')}" for repository, decision in decisions.items() if not decision.allowed), None)
        cloud_allowed = blocked is None
        cloud_note = {"kind": "CLOUD_DECISION", "allowed": "yes" if cloud_allowed else "no",
                      "detail": "cloud allowed for every repository in the group" if cloud_allowed else f"cloud not used for this plan: {blocked}"}
        effectives = []
        for repository in ids:
            try:
                effective = effective_policy_for(self.controller.policy_body, repos[repository].policy_profile)
            except OperatingPolicyRefusal as exc:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "POLICY_DENIAL",
                                             "reason": f"the operating policy for {repository} cannot be trusted ({exc}); no planner was called"})
            effectives.append(effective if effective.allowlists else None)
        try:
            listed = self.router.entries()
        except StructuredAgentError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class.value})
        # The request, its documents, the person's directions and every member's context go to a cloud route only when every member's cloud decision allows it; then they are redacted like
        # any text sent there.  The decision is read again by the gate before each cloud entry, so one that turns "allowed" between two entries cannot send text prepared for local models.
        cloud_possible = cloud_allowed and not local_only and any(entry.cloud for entry in listed)
        planner_prompt = redact_text(prompt) if cloud_possible else prompt
        planner_shared = dict(shared_context)
        if cloud_possible:
            for key in ("plan_feedback", "clarification_answers", "clarification_context"):
                if planner_shared.get(key):
                    value = planner_shared[key]
                    planner_shared[key] = ([redact_text(str(item)) for item in value]
                                           if isinstance(value, list) else redact_text(str(value)))
        if documents is not None and shared_context.get("request_document_digests"):
            try:
                block = documents.planner_context(request_id, redact=cloud_possible, image_capable=self._routes_have_image_reader(listed, local_only=local_only or not cloud_allowed))
            except ConductorError as exc:
                return RunResult("BLOCKED", {"status": "BLOCKED", "reason": f"The request's documents could not be used, so nothing was sent to a planner: {exc}", "failure_class": "VALIDATION_FAILURE"})
            if block is not None:
                planner_shared["request_documents"] = block
        try:
            member_requests = [{"repository_id": repository, "base_sha": bases[repository], "context": self._with_catalog(
                self._with_execution_profiles(member_contexts[repository]), repository)} for repository in ids]
        except ConfigurationError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                         "reason": f"The controller's execution policy is unavailable, so no planner was called ({exc})."})
        request = build_group_request(
            group_id=group_id, created_event=created_event, prompt=planner_prompt, shared_context=planner_shared, created_at=self._planner_timestamp(intent_digest),
            members=member_requests)
        if len(request.canonical_bytes()) > MAX_PLANNER_REQUEST_BYTES:
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                         "reason": "The request, its documents and the repositories' context together are larger than a planner can be given in one go, so nothing was sent. "
                                                   "Shorten the request or attach fewer documents, then describe the work again."})
        if submission_id is not None and submission_id in self._cancelled_submissions:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": "the request was canceled before the planner started", "failure_class": "CANCELLATION"})
        gate = JobRoutes.combine(JobRoutes.local_only_gate() if local_only else None, *[JobRoutes.allowlist_gate(effective) for effective in effectives],
                                 self._group_cloud_gate(ids, request_id=request_id), None if cloud_allowed else JobRoutes.prepared_for_local_gate())
        digest_of_list = list_digest(listed)
        subject = self._invocation_id(intent_digest, 0)
        try:
            outcome = self.router.complete(
                request, risk_class=risk, gate=gate, entries=listed,
                call=lambda entry: self._call_entry(entry, self._request_for_entry(request, entry), intent_digest=intent_digest,
                                                    digest_of_list=digest_of_list, submission_id=submission_id))
        except PlanningStopped as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class})
        except NoRoute as exc:
            self.jobs.record_evidence(exc.trace, "PLAN", subject, None)
            reason = f"{cloud_note['detail']}; {exc}" if not cloud_allowed and any(item.code == "CLOUD_NOT_ALLOWED" for item in exc.trace.skipped) else str(exc)
            policy_only = bool(exc.trace.skipped) and not exc.trace.unavailable and all(item.code == POLICY_ALLOWLIST for item in exc.trace.skipped)
            if policy_only:
                reason += " (no planner was called, because the operating policy allows none of the planners on the list)"
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": reason, "failure_class": "POLICY_DENIAL" if policy_only else exc.failure_class.value,
                                        **({"cause": "NO_PLANNER"} if exc.no_planner and not policy_only else {})})
        except StructuredAgentError as exc:
            return RunResult("BLOCKED", {"status": "BLOCKED", "reason": str(exc), "failure_class": exc.failure_class.value})
        self.jobs.record_evidence(outcome.trace, "PLAN", subject, None)
        planned: _Planned = outcome.value
        result, sent_request, pending, pending_runner = planned.result, planned.request, planned.pending, planned.runner
        entry, trace = outcome.entry, outcome.trace
        cloud_off = local_only or not cloud_allowed or (not entry.cloud and any(item.code == "CLOUD_NOT_ALLOWED" for item in trace.skipped))
        mode = "LOCAL_ONLY" if cloud_off and not entry.cloud else (PERSISTED_FALLBACK_MODE if trace.unavailable else PERSISTED_PRIMARY_MODE)
        if isinstance(result, Clarification):
            if pending is not None:
                if pending_runner is None:
                    raise ConfigurationError("default planner finalizer is unavailable")
                terminal = pending_runner.finalize_clarification(pending, actor="controller", reason="validated-clarification")
                if (terminal.invocation_id != pending.invocation_id or terminal.event_type != "CLARIFICATION" or terminal.output_digest != pending.output_digest):
                    return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"})
            return RunResult("NEEDS_CLARIFICATION", {"status": "NEEDS_CLARIFICATION", "questions": list(result.questions)})
        if not isinstance(result, GroupStructuredPlan):
            raise ConductorError("planner returned an unexpected result for work across a group")
        raw_output_digest = response_digest(result)
        revalidated = validate_structured_response(result.to_object(), sent_request)   # (the adapters ran this; repeated at the service boundary like a single plan)
        if not isinstance(revalidated, GroupStructuredPlan):
            raise ConductorError("planner returned an unexpected clarification after plan validation")
        gated_members: list[tuple[str, StructuredPlan]] = []
        applied_notes: list[dict[str, str]] = []
        for repository, plan in revalidated.members:
            if check_gate:
                gated, rejected, applied = self._gate_checks(plan)
                if rejected:
                    self._finalize_group_failure(pending, pending_runner, "plan-checks-not-runnable")
                    return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": f"For {repository}: " + plan_checks.feedback_for(rejected),
                                                         "explanation": f"For {repository}: " + plan_checks.explanation(rejected),
                                                         "rejected_words": ", ".join(f"{repository}: `{item.original[:120]}`" for item in rejected)})
                unchecked = plan_checks.unchecked_steps(gated.plan_spec.nodes, allow_unchecked=self.controller.settings.allow_unchecked_results)
                if unchecked:
                    self._finalize_group_failure(pending, pending_runner, "plan-steps-without-checks")
                    return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": f"For {repository}: " + plan_checks.unchecked_feedback(unchecked),
                                                         "explanation": f"For {repository}: " + plan_checks.unchecked_explanation(unchecked),
                                                         "rejected_words": ", ".join(f"{repository}: `{title}` has no check" for title in unchecked)})
                plan = gated
                applied_notes.extend(applied)
            try:
                execution_refusals = self._execution_refusals(plan)
            except ConfigurationError as exc:
                self._finalize_group_failure(pending, pending_runner, "execution-policy-unavailable")
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE",
                                             "reason": f"The controller's execution policy changed or became unavailable after planning, so nothing can start ({exc})."})
            if execution_refusals:
                self._finalize_group_failure(pending, pending_runner, "plan-execution-profile-not-runnable")
                explanation = f"For {repository}: " + " ".join(execution_refusals)
                if not check_gate:
                    return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": explanation})
                return RunResult("CHECKS_REJECTED", {
                    "status": "CHECKS_REJECTED", "feedback": explanation,
                    "explanation": explanation,
                    "rejected_words": f"{repository}: an unsupported task type, model role, or repository scope",
                })
            refused = self._gate_assessments(plan, repository)
            if refused:
                self._finalize_group_failure(pending, pending_runner, "plan-assessments-not-allowed")
                if not check_gate:
                    return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "reason": f"For {repository}: " + assessment_steps.explanation(refused)})
                catalog = assessment_steps.catalog(self._assessment_connections(), repository)
                return RunResult("CHECKS_REJECTED", {"status": "CHECKS_REJECTED", "feedback": f"For {repository}: " + assessment_steps.feedback_for(refused, catalog),
                                                     "explanation": f"For {repository}: " + assessment_steps.explanation(refused),
                                                     "rejected_words": f"{repository}: an assessment step that is not available"})
            gated_members.append((repository, plan))
        taken: set[str] = set()
        prepared_members: list[PreparedMember] = []
        for repository, plan in gated_members:
            plan = self._with_unused_brief_id(plan, intent_digest + repository)
            if plan.brief.brief_id in taken:   # two members may not share a brief id: it names one immutable brief
                body = plan.brief.to_object()
                body["brief_id"] = f"{plan.brief.brief_id[:117]}-{hashlib.sha256((plan.brief.brief_id + repository).encode()).hexdigest()[:10]}"
                plan = StructuredPlan(TaskBrief.from_object(body), plan.plan_spec)
            taken.add(plan.brief.brief_id)
            bound = StructuredPlan(plan.brief, self.controller.bind_planner_draft(plan.brief, plan.plan_spec))
            validate_run_plan(bound, member_request(sent_request, repository), scopes=(), checks=())
            prepared_members.append(PreparedMember(
                repository_id=repository, base_sha=bases[repository], brief=bound.brief, plan_spec=bound.plan_spec,
                run_evidence={"intent_digest": member_digests[repository], "repository_id": repository, "base_sha": bases[repository],
                              "context_digest": hashlib.sha256(json.dumps(member_contexts[repository], sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
                              "risk_class": risk, "local_only": local_only, **({"submission_bound": True} if submission_id is not None else {})}))
        submission = {"request_digest": sent_request.digest, "output_digest": raw_output_digest, "mode": mode, "planner_identity": prepared_members[0].plan_spec.planner_identity,
                      "model_identity": entry.identity or entry.connection_id, "fallback_from": PERSISTED_PRIMARY_MODE if mode == PERSISTED_FALLBACK_MODE else None}
        group = {"group_id": group_id, "created_event": int(created_event), "members": [{"repository_id": repository, "base_sha": bases[repository]} for repository in ids]}
        return RunResult("PREPARED_GROUP", {"status": "PREPARED_GROUP"}, PreparedGroupRun(
            group=group, members=tuple(prepared_members), submission=submission, risk=risk, pending=pending, runner=pending_runner, notes=(cloud_note, *applied_notes),
            planner_cloud=bool(entry.cloud), intent_digest=intent_digest))

    @staticmethod
    def _finalize_group_failure(pending: Any, runner: Any, reason: str) -> None:
        if pending is not None:
            if runner is None:
                raise ConfigurationError("default planner finalizer is unavailable")
            runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="controller", reason=reason)

    def commit_group(self, prepared: PreparedGroupRun, *, request_id: str, created_by: str, actor: str, existing_set: str | None = None,
                     admission_guard: Callable[[Any], None] | None = None, after_tasks: Callable[[Any, str, list[str]], None] | None = None) -> dict[str, Any]:
        """Persist a prepared set: every member's objective, the set, its members and the finalized planner record in ONE transaction, then start what may start.

        ``created_by`` is the raw principal id the set rows keep; ``actor`` is the same principal in ledger form, recorded on every member's new tasks.

        The members' objectives are prepared first (they open their own connections), then written on the one connection this transaction owns: a failure anywhere leaves no member
        objective, no task and no set behind.  An exact replay (the same request) returns the set it already made."""
        controller = self.controller
        found = controller.db.query("SELECT set_id FROM work_sets WHERE request_id=?", (request_id,))
        if found:
            return self._set_outcome(str(found[0]["set_id"]), prepared.risk, replayed=True)
        objectives = [controller.prepare_objective(member.brief, risk_class=prepared.risk, plan_spec=member.plan_spec, structured_invocation=prepared.submission,
                                                   run_intent=member.run_evidence) for member in prepared.members]
        for member, objective in zip(prepared.members, objectives):   # the commit each member was planned against is the commit the set records; a repository that moved on is planned again
            if objective.context is not None and objective.context.base_sha != member.base_sha:
                raise ConductorError(f"The repository {member.repository_id} has changed since this plan was made, so the plan no longer fits it. Nothing was started. "
                                     "Discard the plan and describe the work again.")
        set_id = existing_set or "set-" + hashlib.sha256(f"{prepared.intent_digest}:{request_id}".encode("utf-8")).hexdigest()[:16]
        now = utc_now()
        group = prepared.group
        pending, pending_runner = prepared.pending, prepared.runner

        def finalize_plan(connection: Any) -> None:
            if pending is None:
                return
            if pending_runner is None:
                raise ConfigurationError("default planner finalizer is unavailable")
            terminal = pending_runner.finalize_success(pending, actor="controller", reason="validated-plan", connection=connection)
            if terminal.invocation_id != pending.invocation_id or terminal.event_type != "SUCCEEDED" or terminal.output_digest != pending.output_digest:
                raise ConfigurationError("default planner terminal lost arbitration")

        replayed: str | None = None
        try:
            with controller.db.transaction() as connection:
                again = connection.execute("SELECT set_id FROM work_sets WHERE request_id=?", (request_id,)).fetchone()   # (judged inside the transaction: two confirms at once make one set)
                if again is not None:
                    replayed = str(again[0])
                else:
                    if admission_guard is not None:
                        admission_guard(connection)   # (FC-21.2: judged in this transaction, before any member's objective or task exists)
                    plan_ids = [controller.persist_objective(connection, objective, request_id=request_id, after_tasks=after_tasks, actor=actor) for objective in objectives]
                    for plan_id in plan_ids:
                        self._link_request(connection, request_id, plan_id)
                    connection.execute(
                        "INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)",
                        (set_id, request_id, group["group_id"], int(group["created_event"]), json.dumps(group["members"], sort_keys=True), int(prepared.planner_cloud), now, created_by[:128]))
                    for member, plan_id, objective in zip(prepared.members, plan_ids, objectives):
                        connection.execute("INSERT INTO work_set_members(set_id,repository_id,version,objective_plan_id,base_sha,created_at) VALUES(?,?,?,?,?,?)",
                                           (set_id, member.repository_id, 1, plan_id, member.base_sha, now))
                    controller.db.audit(connection, actor=created_by[:128], event_type="WORK_SET_CREATED", reason="a set of work across a group's repositories was confirmed",
                                        controller_version=__version__, policy_version=controller.policy.version,
                                        details={"set_id": set_id, "request_id": request_id, "group_id": group["group_id"], "group_created_event": int(group["created_event"]),
                                                 "members": [{"repository_id": member.repository_id, "plan_id": plan_id} for member, plan_id in zip(prepared.members, plan_ids)],
                                                 "snapshot": group["members"], "planner_cloud": bool(prepared.planner_cloud)})
                    finalize_plan(connection)
        except ConfigurationError:
            return {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE", "set_id": None, "plan_ids": []}
        if replayed is not None:
            return self._set_outcome(replayed, prepared.risk, replayed=True)
        for member, plan_id in zip(prepared.members, plan_ids):
            self._record_cloud_decision(plan_id, SimpleNamespace(notes=prepared.notes, brief=member.brief))
        return self._set_outcome(set_id, prepared.risk, replayed=False)

    def commit_member_replan(self, prepared: PreparedRun, *, set_id: str, repository_id: str, request_id: str, created_by: str, actor: str) -> dict[str, Any]:
        """Persist the corrected plan for ONE member of a set as that member's next version, in one transaction (D-039, Stage 17b.3b), then start what may start.

        The member's earlier plan stays on record (the member list is append-only); its unfinished steps are cancelled by the request once the new plan is confirmed.  ``created_by``
        (raw principal id) goes on the set's row and ``actor`` (the same principal in ledger form) on the new tasks."""
        controller = self.controller
        objective = controller.prepare_objective(prepared.brief, risk_class=prepared.risk, plan_spec=prepared.plan_spec, structured_invocation=prepared.submission,
                                                 run_intent=prepared.run_evidence)
        pending, pending_runner = prepared.pending, prepared.runner
        if objective.context is not None and objective.context.base_sha != prepared.run_evidence["base_sha"]:
            raise ConductorError(f"The repository {repository_id} has changed since this plan was made, so the plan no longer fits it. Nothing was started. Discard the plan and describe the work again.")

        def finalize_plan(connection: Any) -> None:
            if pending is None:
                return
            if pending_runner is None:
                raise ConfigurationError("default planner finalizer is unavailable")
            terminal = pending_runner.finalize_success(pending, actor="controller", reason="validated-plan", connection=connection)
            if terminal.invocation_id != pending.invocation_id or terminal.event_type != "SUCCEEDED" or terminal.output_digest != pending.output_digest:
                raise ConfigurationError("default planner terminal lost arbitration")

        try:
            with controller.db.transaction() as connection:
                owner = connection.execute("SELECT request_id,members_json FROM work_sets WHERE set_id=?", (set_id,)).fetchone()
                if owner is None or str(owner["request_id"]) != request_id or repository_id not in {str(item["repository_id"]) for item in json.loads(owner["members_json"])}:
                    raise ConductorError("That repository is not part of this set of work, so its corrected plan was not stored.")
                plan_id = controller.persist_objective(connection, objective, after_persist=finalize_plan, request_id=request_id, actor=actor)
                self._link_request(connection, request_id, plan_id)
                known = connection.execute("SELECT version FROM work_set_members WHERE objective_plan_id=?", (plan_id,)).fetchone()   # (judged inside the transaction: a plan is added once)
                if known is not None:
                    return {"status": "PLANNED", "plan_id": plan_id, "version": int(known[0]), "ready": [], "dispatches": [], "replayed": True}
                version = int(connection.execute("SELECT COALESCE(MAX(version),0)+1 FROM work_set_members WHERE set_id=? AND repository_id=?", (set_id, repository_id)).fetchone()[0])
                connection.execute("INSERT INTO work_set_members(set_id,repository_id,version,objective_plan_id,base_sha,created_at) VALUES(?,?,?,?,?,?)",
                                   (set_id, repository_id, version, plan_id, prepared.run_evidence["base_sha"], utc_now()))
                controller.db.audit(connection, actor=created_by[:128], event_type="WORK_SET_MEMBER_REPLANNED", reason="one repository of a set of work was planned again",
                                    controller_version=__version__, policy_version=controller.policy.version, repository_id=repository_id,
                                    details={"set_id": set_id, "request_id": request_id, "repository_id": repository_id, "version": version, "plan_id": plan_id})
        except ConfigurationError:
            return {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"}
        outcome = self._resume_plan(plan_id, risk=prepared.risk)
        return {"status": outcome.status, "plan_id": plan_id, "version": version, "ready": list(outcome.body.get("ready") or []), "dispatches": list(outcome.body.get("dispatches") or []),
                "template_held": bool(outcome.body.get("template_held"))}

    def _set_outcome(self, set_id: str, risk: str, *, replayed: bool) -> dict[str, Any]:
        """Start what may start for each member's plan and describe the set.  A high-risk plan starts nothing in this call: the tasks of a plan a person confirmed start on the controller's next
        scheduling pass, and the tasks of a plan a plan template confirmed wait until an administrator releases the plan.  Each member and the set carry ``template_held``: whether a template's hold is still on the plan (a replay reads it too)."""
        controller = self.controller
        rows = controller.db.query("SELECT repository_id,objective_plan_id FROM work_set_members WHERE set_id=? AND version=(SELECT MAX(version) FROM work_set_members x "
                                   "WHERE x.set_id=work_set_members.set_id AND x.repository_id=work_set_members.repository_id) ORDER BY repository_id", (set_id,))
        members = []
        for row in rows:
            result = self._resume_plan(str(row["objective_plan_id"]), risk=risk) if not replayed else None
            members.append({"repository_id": str(row["repository_id"]), "plan_id": str(row["objective_plan_id"]),
                            "ready": [] if result is None else list(result.body.get("ready") or []), "dispatches": [] if result is None else list(result.body.get("dispatches") or []),
                            "template_held": self._template_held(str(row["objective_plan_id"])) if result is None else bool(result.body.get("template_held"))})      # (a replay starts nothing, but it still reads the holds)
        return {"status": PLAN_CONFIRMED_NOT_DISPATCHED if risk in {"HIGH", "CRITICAL"} else "PLANNED", "set_id": set_id, "plan_ids": [item["plan_id"] for item in members], "members": members,
                "template_held": any(item["template_held"] for item in members), "replayed": replayed}

    def steer(self, payload: dict[str, Any], *, repository_id: str | None, timeout_seconds: int = 100, repositories: list[str] | None = None, request_id: str | None = None) -> tuple[str, str]:
        """Ask the planner list what to do with a person's direction (Stage 17c, D-036, D-038): (the raw structured reply, the route that answered).

        The cloud boundary is exactly the one planning has: a cloud entry is asked only when the cloud decision for the project allows it, read from durable state right before that
        entry; the question (request excerpt, direction, step list) is redacted whenever a cloud route could carry it.  Raises ``StructuredAgentError`` when no planner could be asked or none
        answered."""
        scope = [item for item in (repositories or ([repository_id] if repository_id else [])) if item]   # (a group's steering question is judged by every member, the strictest deciding)
        first_allowed = all(self.cloud.decision(item, request_id=request_id).allowed for item in scope) if scope else self.cloud.decision(repository_id, request_id=request_id).allowed
        body = payload if not first_allowed else _redacted_payload(payload)
        effectives = []
        for item in scope:   # FR-18: each project's allowlists apply to a steering question exactly as to planning (an unknown project has no profile)
            try:
                repo = self.controller.registry.get(item)
            except ConductorError:
                if repositories:   # a group's member that cannot be read has no allowlist to apply: fail closed, as planning does
                    raise StructuredAgentUnavailable(f"The repository {item} could not be read, so its operating policy cannot be applied and no planner was asked.") from None
                repo = None
            if repo is not None:
                try:
                    effective = effective_policy_for(self.controller.policy_body, repo.policy_profile)
                except OperatingPolicyRefusal as exc:
                    raise StructuredAgentUnavailable(f"The operating policy for this repository cannot be trusted ({exc}), so no planner was asked.") from None
                effectives.append(effective if effective.allowlists else None)
        # The question above was prepared from the first decision: a cloud entry is asked only if that decision allowed it, whatever the decision becomes between two entries.
        cloud_gate = self._group_cloud_gate(scope, request_id=request_id) if repositories else self.jobs.cloud_gate(repository_id, request_id=request_id)
        gate = JobRoutes.combine(*[JobRoutes.allowlist_gate(effective) for effective in effectives], cloud_gate, None if first_allowed else JobRoutes.prepared_for_local_gate())
        try:
            outcome = self.router.steer(body, gate=gate, timeout_seconds=timeout_seconds)
        except NoRoute as exc:
            self.jobs.record_evidence(exc.trace, "STEERING", "direction", repository_id)
            raise
        self.jobs.record_evidence(outcome.trace, "STEERING", "direction", repository_id)
        return outcome.value, f"{'cloud' if outcome.entry.cloud else 'local'} planner ({outcome.entry.label or outcome.entry.connection_id})"

    def _picture_source(self, digest: str, size: int) -> bytes:
        from .documents import Documents
        return Documents(self.controller.db, lambda: self.controller.settings).read_picture(digest, size)

    @staticmethod
    def _routes_have_image_reader(entries: list[RouteEntry], *, local_only: bool) -> bool:
        """Whether an entry that could be used can read images.  The exact request is narrowed again after the router's gate selects an entry."""
        routes = [entry for entry in entries if not (local_only and entry.cloud)]
        return any(getattr(entry.adapter, "accepts_images", False) is True for entry in routes)

    @staticmethod
    def _request_for_entry(request: PlannerRequest, entry: RouteEntry) -> PlannerRequest:
        """Give one selected route its own immutable view of pictures without rereading or changing the request's attachment snapshot."""
        context = copy.deepcopy(request.context)
        if getattr(entry.adapter, "accepts_images", False) is True:
            return replace(request, context=context)
        block = context.get("request_documents")
        narrowed = Documents.without_pictures(block)
        if narrowed is not None:
            context["request_documents"] = narrowed
        return replace(request, context=context)

    def _call_entry(self, entry: RouteEntry, request: PlannerRequest, *, intent_digest: str, digest_of_list: str, submission_id: str | None) -> _Planned:
        """Ask one planner entry.  A tool entry of the controller's own list runs through the durable assistant lifecycle (persist before the call, process bound and cancellable);
        a local model, or any entry of an injected router, is asked directly.  Raises the typed unavailability that makes the walk try the next entry."""
        if not (self._durable_tools and entry.kind in TOOL_KINDS):      # (a local model and a hosted API are asked directly; only an agent command-line tool runs a process)
            return _Planned(entry.adapter.complete(request), request)
        if len(request.prompt) > REQUEST_MAX_TEXT:    # a planner tool reads this much of a request: say so in plain words before it is started (a local model or a hosted API may take more)
            refused = StructuredAgentMalformed("the request is longer than a planner tool reads [REQUEST_TOO_LONG]")
            refused.diagnostic = failure_detail(check="REQUEST_TOO_LONG")
            raise refused
        invocation_id = self._invocation_id(intent_digest, entry.position)
        try:
            bundle = self._tool_bundle(entry)
            runner = bundle[1]
            if submission_id is not None:
                self._inflight_planners[submission_id] = (invocation_id, runner)
            try:
                observed = self._invoke_tool(entry, request, intent_digest=intent_digest, digest_of_list=digest_of_list, bundle=bundle)
            finally:
                if submission_id is not None:
                    self._inflight_planners.pop(submission_id, None)
        except StructuredAgentError:
            raise
        except ConfigurationError as exc:
            started = self.controller.db.query("SELECT 1 FROM assistant_invocation_events WHERE invocation_id=? AND event_type='STARTED'", (invocation_id,))
            if started:
                raise PlanningStopped("The planner's earlier attempt for this request is not safe to build on, so nothing was planned.", "VALIDATION_FAILURE") from exc
            raise StructuredAgentUnavailable(str(exc)) from exc
        if isinstance(observed, PendingAssistantInvocation):
            try:
                result = validate_structured_response(_thaw_adapter_json(observed.output), request)
            except (ConfigurationError, StructuredAgentError, ConductorError) as exc:
                runner.finalize_failure(observed, failure_class="MALFORMED_RESULT", actor="controller", reason="planner-validation-rejected")
                refused = StructuredAgentMalformed("the planner's answer was not a valid plan")
                refused.diagnostic = failure_detail(check=plan_check_of(str(exc)) or "plan_refused", output_chars=len(json.dumps(_thaw_adapter_json(observed.output), default=str))) or None
                raise refused from exc
            return _Planned(result, request, observed, runner)
        failure = observed.failure_class or "UNKNOWN_FAILURE"
        words = f"the planner {entry.named} did not answer ({failure.lower().replace('_', ' ')})"
        if failure in {"CANCELLATION", "CANCELED"} or observed.event_type == "CANCELED":
            raise PlanningStopped("the request was canceled before the planner finished", "CANCELLATION")
        refused = (StructuredAgentRateLimited if failure == "PROVIDER_RATE_LIMIT" else StructuredAgentTimedOut if failure == "TIMEOUT"
                   else StructuredAgentMalformed if failure in {"MALFORMED_RESULT", "VALIDATION_FAILURE"} else StructuredAgentUnavailable)(words)
        detail = getattr(getattr(runner, "_implementation", None), "last_failure_detail", None)    # what the supervisor saw of this run: exit code, redacted error tail, answer length, plan check
        refused.diagnostic = clean_detail(detail)
        raise refused

    def _with_unused_brief_id(self, plan: StructuredPlan, intent_digest: str) -> StructuredPlan:
        """A TaskBrief id is immutable, so a corrected plan whose brief reuses an earlier plan's id (a planner often does) would be refused at
        confirmation.  When the id is already stored with different content, give this brief a deterministic new id; otherwise change nothing."""
        brief = plan.brief
        rows = self.controller.db.query("SELECT digest FROM task_briefs WHERE brief_id=?", (brief.brief_id,))
        if not rows or rows[0]["digest"] == brief.digest:
            return plan
        suffix = hashlib.sha256((brief.brief_id + intent_digest).encode()).hexdigest()[:10]
        body = brief.to_object()
        body["brief_id"] = f"{brief.brief_id[:117]}-{suffix}"
        return StructuredPlan(TaskBrief.from_object(body), plan.plan_spec)

    def _assessment_connections(self) -> list[dict[str, Any]]:
        """The stored assessment connections (none when the settings cannot be read: no step is then allowed)."""
        return SettingsStore(self.controller.db).current().assessment_connections

    def _with_catalog(self, context: dict[str, Any], repository_id: str) -> dict[str, Any]:
        """A member's planning context with the assessments it may name (FC-27.2); unchanged when it may name none."""
        catalog = assessment_steps.catalog(self._assessment_connections(), repository_id)
        return {**context, "assessment_catalog": catalog} if catalog else context

    def _execution_profiles(self) -> list[dict[str, str]]:
        """The exact dispatchable task-type/model-role pairs the planner may use."""
        dispatchable = dispatchable_execution_profiles(BetaExecutionPolicy.from_root(self.controller.settings.root))
        if not dispatchable:
            raise ConfigurationError("The execution policy has no dispatchable local execution profiles")
        return dispatchable

    def _apply_planner_configuration(self, selection: Any, listed: list[Any], planner_context: dict[str, Any], *, cloud_possible: bool, repository_id: str) -> tuple[RunResult | None, Any]:
        """FC-34.1 (D-089): give the planner the chosen agent configuration.  ``(a refusal, None)`` when it cannot be honoured and the project did not opt in to the baseline; ``(None, None)`` when it
        cannot and the project did (the baseline plan is made, and the audit trail says so); otherwise ``(None, a gate that keeps only the model connection the configuration names, if any)``.
        The instruction text is redacted whenever a cloud route could carry it."""
        reference = selection.configuration.get("model_ref")
        if reference is not None and not any(entry.connection_id == reference for entry in listed):
            why = (f"The agent configuration {selection.config_id} names the model connection {reference}, which is not on the planner list, so the planner was not called. "
                   f"Choose another configuration or clear the choice ({agent_configurations.SELECT_COMMAND} --clear), or let this project plan with the baseline "
                   f"({agent_configurations.SELECT_COMMAND} --project {repository_id} --fallback-to-baseline on).")
            if selection.fallback_to_baseline:
                agent_configurations.record_selected(self.controller.db, agent_configurations.fallback_manifest(selection, role="planner", why=why), repository_id=repository_id,
                                                     reason="the project runs the baseline because the configuration could not be honored")
                return None, None
            return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "POLICY_DENIAL", "reason": why}), None
        section = agent_configurations.prompt_section(selection, redact=cloud_possible)
        if section is not None:
            planner_context["agent_configuration"] = section
        applied = {**({"instructions": "sent as a labeled, lower-priority section of the planner input"} if section is not None else {}), **({"model_ref": reference} if reference is not None else {})}
        agent_configurations.record_selected(self.controller.db, agent_configurations.build_manifest(selection, role="planner", applied=applied), repository_id=repository_id)
        return None, agent_configurations.route_gate(selection)

    def _with_execution_profiles(self, context: dict[str, Any]) -> dict[str, Any]:
        return {**context, "execution_profiles": self._execution_profiles()}

    def _execution_refusals(self, plan: StructuredPlan) -> list[str]:
        """Pure confirmation-time checks that must also hold before a plan is shown as ready."""
        policy = BetaExecutionPolicy.from_root(self.controller.settings.root)
        refused: list[str] = []
        for node in plan.plan_spec.nodes:
            try:
                policy.execution_profile_for(node.task_type, node.model_role)
            except ConfigurationError:
                refused.append(
                    f"Step {node.node_id!r} cannot run with task_type={node.task_type!r} and model_role={node.model_role!r}. "
                    "Use one of the execution_profiles supplied by the controller."
                )
        try:
            validate_scope_patterns(plan.brief.requested_write_scope)
            for node in plan.plan_spec.nodes:
                validate_scope_patterns(node.read_scope)
                validate_scope_patterns(node.write_scope)
        except ConfigurationError as exc:
            refused.append(
                f"The plan uses a scope the worker cannot enforce ({exc}). Use repository-relative scopes only; "
                "work in another repository must be a member of a repository-group plan."
            )
        return refused

    def _gate_assessments(self, plan: StructuredPlan, repository_id: str) -> list[str]:
        """Plain sentences for each assessment step of the plan that this project may not use (FC-27.2); empty when the plan has none or every one is allowed."""
        nodes = [node for node in plan.plan_spec.nodes if node.assessments]
        return assessment_steps.refusals(nodes, self._assessment_connections(), repository_id) if nodes else []

    @staticmethod
    def _gate_checks(plan: StructuredPlan) -> tuple[StructuredPlan, list[Any], list[dict[str, str]]]:
        """``(plan with mechanical fixes applied, checks the sandbox cannot run, notes about the fixes)``; nothing else is rewritten."""
        brief, spec = plan.brief, plan.plan_spec
        verdicts = plan_checks.plan_check_map(brief.requested_checks, [node.checks for node in spec.nodes])
        rejected = [item for item in verdicts.values() if not item.runnable]
        notes = plan_checks.normalisation_notes(verdicts)
        if rejected or not notes:
            return plan, rejected, notes
        brief_body = brief.to_object()
        brief_body["requested_checks"] = plan_checks.rewrite(brief.requested_checks, verdicts)
        spec_body = spec.to_object()
        for node in spec_body["nodes"]:
            node["checks"] = plan_checks.rewrite(node["checks"], verdicts)
        return StructuredPlan(TaskBrief.from_object(brief_body), PlanSpec.from_object(spec_body)), rejected, notes

    def commit(self, prepared: PreparedRun, admission_guard: Callable[[Any], None] | None = None, *, request_id: str | None = None,
               after_tasks: Callable[[Any, str, list[str]], None] | None = None, actor: str) -> RunResult:
        """Persist exactly one prepared plan (atomically with its planner evidence) and start its first tasks when the risk allows.  ``actor`` is the principal, in ledger form, recorded
        on the new tasks.

        ``admission_guard`` (FC-21.2) runs inside the one write transaction that creates the plan's tasks, before any row is written; if it raises, nothing is created.  ``after_tasks`` (ECO-D-242)
        runs in that same transaction once the tasks are written, with ``(connection, plan_id, task_ids)``; a plan confirmed under a plan template uses it to hold a high-risk plan's tasks."""
        guard = {**({} if admission_guard is None else {"admission_guard": admission_guard}), **({} if after_tasks is None else {"after_tasks": after_tasks})}
        brief, bound, risk = prepared.brief, prepared.plan_spec, prepared.risk
        if prepared.pending is None:
            stored = self.controller.submit_objective(brief, risk_class=risk, plan_spec=bound, structured_invocation=prepared.submission,
                                                      run_intent=prepared.run_evidence, request_id=request_id, actor=actor, report_replay=True, **guard)
        else:
            pending, pending_runner = prepared.pending, prepared.runner
            if pending_runner is None:
                raise ConfigurationError("default planner finalizer is unavailable")

            def finalize_plan(connection: Any) -> None:
                terminal = pending_runner.finalize_success(
                    pending, actor="controller", reason="validated-plan", connection=connection,
                )
                if (terminal.invocation_id != pending.invocation_id or terminal.event_type != "SUCCEEDED"
                        or terminal.output_digest != pending.output_digest):
                    raise ConfigurationError("default planner terminal lost arbitration")

            try:
                stored = self.controller.submit_objective(
                    brief, risk_class=risk, plan_spec=bound, structured_invocation=prepared.submission,
                    run_intent=prepared.run_evidence,
                    after_persist=finalize_plan, request_id=request_id, actor=actor, report_replay=True, **guard,
                )
            except ConfigurationError:
                return RunResult("BLOCKED", {"status": "BLOCKED", "failure_class": "VALIDATION_FAILURE"})
        plan_id = str(stored["plan_id"])
        if request_id is not None:
            with self.controller.db.transaction() as connection:
                self._link_request(connection, request_id, plan_id)
        if stored.get("replayed"):
            # FUN-06: another submission of the same request stored this plan first (the decision was made on the write transaction); nothing new was made, so nothing is started here.
            return self._replayed_plan(plan_id, risk=risk)
        self._record_cloud_decision(plan_id, prepared)
        outcome = self._resume_plan(plan_id, risk=risk)
        return RunResult(outcome.status, {**outcome.body, "replayed": False}, outcome.prepared)

    def _plan_finished(self, plan_id: str) -> bool:
        """True when every task of the plan is in a final state (accepted, failed, canceled or ready for manual publication): nothing of it will ever start again."""
        rows = self.controller.db.query("SELECT t.state FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id WHERE pn.plan_id=?", (plan_id,))
        return bool(rows) and all(str(row["state"]) in TERMINAL_STATES for row in rows)

    def _current_intent(self, digest: str, *, repeatable: bool) -> tuple[str, str | None]:
        """FUN-06: ``(the run-intent digest to plan under, the plan this request replays or None)``.

        The same request is the same digest.  When ``repeatable`` and the plan stored under a digest has finished, the request is a new attempt: its digest is derived from the finished
        plan's, so every caller that repeats the request after that plan finished arrives at the same next digest, and the unique run intent the controller writes (checked again on its
        write transaction) lets exactly one of them store a plan.  The chain is followed until a digest has no plan or a plan still under way."""
        for _ in range(MAX_REQUEST_REPEATS):
            row = self.controller.db.query("SELECT plan_id FROM run_intents WHERE intent_digest=?", (digest,))
            if not row:
                return digest, None
            plan_id = str(row[0]["plan_id"])
            if not repeatable or not self._plan_finished(plan_id):
                return digest, plan_id
            digest = hashlib.sha256(f"{digest}:after:{plan_id}".encode("utf-8")).hexdigest()
        raise ConductorError(f"This request was made {MAX_REQUEST_REPEATS} times already, so it was not planned again. Nothing was started. Describe the work in other words.")

    def _replayed_plan(self, plan_id: str, *, risk: str) -> RunResult:
        """The answer to a request that names a plan already stored (FUN-06): nothing new is planned or started, and the body says which plan it is and its state (``replayed``)."""
        state = str(self.controller.objective_summary(plan_id)["status"])
        if risk in {"HIGH", "CRITICAL"}:
            outcome = self._resume_plan(plan_id, risk=risk)      # (dispatches nothing at this risk)
            body = {**outcome.body, "dispatches": []}
            status = outcome.status
        else:
            status, body = "PLANNED", {"status": "PLANNED", "plan_id": plan_id, "ready": [], "dispatches": []}
        return RunResult(status, {**body, "replayed": True, "plan_state": state, "plan_finished": self._plan_finished(plan_id)})

    @staticmethod
    def _link_request(connection: Any, request_id: str, plan_id: str) -> None:
        """Mandatory provenance before a Work task can dispatch, also on confirmation replay."""
        if not re.fullmatch(r"rq-[0-9a-f]{16}", request_id):
            raise ConductorError("The Work request identity is invalid, so its tasks cannot start.")
        prior = connection.execute("SELECT request_id FROM request_plan_links WHERE objective_plan_id=?", (plan_id,)).fetchone()
        if prior is not None and prior["request_id"] != request_id:
            raise ConductorError("This plan belongs to another Work request, so its tasks cannot start.")
        connection.execute("INSERT OR IGNORE INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan_id, request_id, utc_now()))

    def _record_cloud_decision(self, plan_id: str, prepared: PreparedRun) -> None:
        """The cloud decision, in plain words, as an audit row tied to the plan (visibility only: a failure to write it never changes the plan)."""
        words = next((str(note.get("detail")) for note in prepared.notes if note.get("kind") == "CLOUD_DECISION"), None)
        if not words:
            return
        try:
            with self.controller.db.transaction() as connection:
                self.controller.db.audit(connection, actor="controller", event_type="PLAN_CLOUD_DECISION", reason=words[:300], controller_version=__version__,
                                         policy_version=self.controller.policy.version, repository_id=prepared.brief.repository_id, details={"plan_id": plan_id, "decision": words[:300]})
        except Exception:  # noqa: BLE001 - visibility only
            pass

    def _template_held(self, plan_id: str) -> bool:
        """True while a plan template's high-risk hold is still on any task of the plan (read from the hold ledger; a released or never-held plan is false)."""
        with self.controller.db.transaction(immediate=False) as connection:
            return bool(task_holds.template_held_tasks(connection, plan_id))

    def _resume_plan(self, plan_id: str, *, risk: str) -> RunResult:
        # Nothing is dispatched in the call that confirms a HIGH/CRITICAL plan.  What
        # happens next depends on who confirmed it.  A person's confirmation is the
        # go-ahead, so the tasks start on the controller's next scheduling pass.  A
        # plan template's confirmation holds the tasks (written with the tasks, in
        # submit_objective) until an administrator releases the plan.  The body's
        # ``template_held`` says whether that hold is still on the plan; false does not
        # say who confirmed it (a template's plan an administrator already released reads false too).
        if risk in {"HIGH", "CRITICAL"}:
            template_held = self._template_held(plan_id)
            return RunResult(PLAN_CONFIRMED_NOT_DISPATCHED, {
                "status": PLAN_CONFIRMED_NOT_DISPATCHED, "plan_id": plan_id, "template_held": template_held,
                "reason": ("The plan is confirmed and nothing was started in this call. A plan template confirmed it, so its tasks wait until an administrator "
                           "releases the plan in the Agent Map (Release plan)." if template_held else
                           "The plan is confirmed and nothing was started in this call. Its tasks start on the controller's next scheduling pass."),
                "dispatches": [],
            })
        self.controller.refresh_ready()
        plan_ready = self.controller.plan_ready_roots(plan_id)
        receipts = self.controller.dispatch_plan_ready(plan_id) if plan_ready else []
        return RunResult("PLANNED", {"status": "PLANNED", "plan_id": plan_id, "ready": plan_ready, "dispatches": receipts})
