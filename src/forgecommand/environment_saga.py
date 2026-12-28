"""Environment sagas, executions, environment review, and reviewer selection (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .adapter_contracts import AdapterRegistry, AssistantAdapterProfile, ASSISTANT_PROTOCOL
from .adapter_ledger import AdapterEvidenceLedger
from .assistant_invocations import AssistantInvocationRunner, PendingAssistantInvocation
from .assistant_lifecycle import read_restart_process_identity
from .capabilities import tier_in
from .assistant_process_supervisor import InspectedExecutableIdentity
from .check_catalog import node_check_id, resolve_node_checks
from .database import utc_now
from .fleet_lifecycle import FleetLifecycle
from .cloud_access import CloudAccess
from .environment_contracts import EnvironmentSpec, FleetManifest, canonical_json_bytes, payload_sha256
from .environment_eligibility import _health_projection, _record_from_connection, _record_usable_on_connection
from .build_identity import controller_build
from .endpoint_hold import refuse_if_held
from .dispatch import fleet_changed_while_checked_words
from .machines import LOCAL_MACHINE_ID
from .runtime.omp import active_capability_slots, capability_id_spellings
from .qualification_gate import KIND_ORDER, QualificationVerdict, dispatch_capability_id, record_agent_tool, record_attempt_qualification
from .errors import ConfigurationError, ConductorError, PolicyBlocked
from .verification import CatalogCheck
from .failures import FailureClass
from .packets import TASK_PACKET_VERSION, build_result_template, validate_result_packet, validate_task_packet
from .review_policy import ModelFacts, check_model_independence
from .controller_support import new_id
from .runner_dirs import remove_natives_scratch
from .runtime.workspace_view import remove_view, view_directory
from .runtime.acp import CommandPolicy, OMPACPLaunch, ACP_RESULT_PATH, ACP_WORKSPACE_ROOT, RUNTIME_ADAPTER_ID, normalize_omp_terminal_command, sha256 as acp_sha256, normalize_omp_terminal_command, publish_omp_acp_model_catalog
from .security import redact_text, scan_candidate_diff
from .states import TaskState, validate_transition
from .legacy_translation import environment_reviewer_supervisor_type, legacy_routing, local_review_payload, parse_local_review_response
from .structured_agents import StructuredAgentError, validate_review_response, validate_qualified_review_response
from . import agent_routing, project_holds, remote_packet, task_holds
from .adapter_builtins import TOOL_KINDS
from .connections import LOCAL_MODEL
from .controller_seams import HTTPConnection, write_omp_acp_configuration
from .inference_policy import CheckedHTTPConnection, static_host_refusal

# QF-SW: the three persistent controller switches stop NEW environment work, as they stop dispatch.  One plain sentence per switch (what is stopped, why, what to do).
CONTROLLER_SWITCHES = ("paused", "workers_drain", "emergency_stop")
CONTROLLER_SWITCH_WORDS = {
    "paused": "New work is not starting because an administrator paused the controller. It starts on the next pass after the controller is resumed.",
    "workers_drain": "New work is not starting because an administrator turned on worker drain. It starts on the next pass after the switch is turned off.",
    "emergency_stop": "New work is not starting because an administrator turned on emergency stop. It starts on the next pass after the switch is turned off.",
}


class ControllerSwitchSet(Exception):
    """A persistent controller switch is on, so no new environment work may start; ``key`` names it.  Nothing was created."""

    def __init__(self, key: str) -> None:
        super().__init__(CONTROLLER_SWITCH_WORDS[key])
        self.key = key


def _capability_row(connection: Any, capability_id: str) -> Any:
    """The worker capability row for ``capability_id``; ECO-D-252: a row still kept under the legacy pane id is read when no row has the new id."""
    for spelling in capability_id_spellings(capability_id):
        row = connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (spelling,)).fetchone()
        if row is not None:
            return row
    return None


def controller_switch_on(connection: Any) -> str | None:
    """The first persistent controller switch that is on (key value ``true``), read on ``connection``; None when none is."""
    for key in CONTROLLER_SWITCHES:
        row = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (key,)).fetchone()
        if row is not None and row[0] == "true":
            return key
    return None


# ECO-D-238: a part that waits on a canceled part can never start, so the next advance cancels it with these words.
DEPENDENCY_CANCELED_WORDS = "Canceled because a part it depends on was canceled."
_NOT_STARTED_PART_STATES = frozenset({"QUEUED", "UNSATISFIED_PRECONDITION"})


def parts_canceled_by_dependency(states: dict[str, str], depends_on: dict[str, list[str]]) -> dict[str, str]:
    """Parts that have not started and wait, directly or through other parts, on a canceled part.

    Returns ``{part: the canceled part it waits on}`` in the order they are found.  A part that already ran or
    finished is left alone; the walk repeats until no new part is found, so a chain is followed to its end.
    """
    canceled = {part for part, state in states.items() if state == "CANCELED"}
    found: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for part in sorted(states):
            if part in found or states[part] not in _NOT_STARTED_PART_STATES:
                continue
            cause = next((item for item in depends_on.get(part, []) if item in canceled), None)
            if cause is not None:
                found[part] = cause
                canceled.add(part)
                changed = True
    return found


CHECKOUT_MOVED_WORDS = ("The repository checkout is not the one this environment was confirmed against (its folder moved, was replaced or is registered somewhere else), so nothing was prepared in it. "
                       "Put the checkout back where it was, or draft and confirm the environment again.")


# RC-E2: an environment part on a machine that was lost after launch stops for a person; the generic retry setting never applies to it.
ENVIRONMENT_SILENT_POLICY = "stop for a person"
REVIEW_MISSING_WORDS = "No review ran for this part, so check the change yourself before you approve it."      # the page carries the same sentence


def machine_lost_words(machine: str, part: str, *, fenced: bool) -> str:
    """The words a person reads when the machine running a part was lost: they name the machine and the part, and say nothing was restarted."""
    happened = (f"stopped part {part} by itself after it lost contact" if fenced
                else f"stopped answering while it ran part {part}")
    return f"The machine {machine} {happened}. ForgeCommand has not restarted it. Check the machine, then choose what to do."


def _switch_report(execution_id: str, node_id: Any, key: str) -> dict[str, Any]:
    return {"execution_id": execution_id, "node_id": node_id, "blocked": ["CONTROLLER_SWITCH"], "switch": key, "words": CONTROLLER_SWITCH_WORDS[key]}


class EnvironmentSagaMixin:
    def append_environment_host_binding(self, **kwargs: Any) -> None:
        self.contract_ledger.append_environment_host_binding(**kwargs)

    def import_legacy_repository_environment(self, **kwargs: Any) -> EnvironmentSpec:
        return self.contract_ledger.import_legacy_repository_environment(**kwargs)

    def _environment_authority_export_on_connection(self, connection: Any) -> dict[str, Any]:
        """Project only current controller repository/policy truth for Slice 5.

        Caller files can carry this projection through pure inspection, but no
        caller chooses its contents at confirmation time.  The projection is
        recreated from synchronized repository rows and the selected policy
        profile while the saga write transaction is held.
        """
        rows = list(connection.execute("SELECT repository_id,local_checkout,default_branch,policy_profile FROM repositories ORDER BY repository_id"))
        if not rows:
            raise ConfigurationError("controller repository registry is empty; caller authority export is rejected")
        profiles = {str(row["policy_profile"]) for row in rows}
        if len(profiles) != 1:
            raise ConfigurationError("selected controller repositories require one policy profile")
        policy_profile_id = next(iter(profiles))
        policy_row = connection.execute("SELECT body_json FROM policy_profiles WHERE policy_id=?", (policy_profile_id,)).fetchone()
        if policy_row is None:
            raise ConfigurationError("controller policy profile is unavailable")
        try:
            policy_body = json.loads(str(policy_row["body_json"]))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConfigurationError("controller policy profile is malformed") from exc
        raw_repositories = self.registry_body.get("repositories", {})
        entries: list[dict[str, Any]] = []
        for row in rows:
            repository_id = str(row["repository_id"])
            raw = raw_repositories.get(repository_id, {}) if isinstance(raw_repositories, dict) else {}
            environment = raw.get("environment", {}) if isinstance(raw, dict) else {}
            if not isinstance(environment, dict):
                raise ConfigurationError("controller repository environment profile is invalid")
            member_id = environment.get("member_id", repository_id.rsplit("/", 1)[-1].replace("_", "-"))
            if not isinstance(member_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", member_id):
                raise ConfigurationError("controller repository environment member is invalid")
            checkout = Path(str(row["local_checkout"])).resolve()
            from .environment_preview import EnvironmentRepositoryRefused
            try:
                try:
                    facts = self.git.checkout_facts(checkout)
                except AttributeError:
                    # GitCoordinator does not expose read-only checkout facts;
                    # reuse the retained-FD reader already used by inspection.
                    from .workstation_setup import checkout_git_state as _git
                    facts = _git(checkout)
            except (ConductorError, OSError, subprocess.SubprocessError) as exc:
                # R2-M1: the reader's message holds the checkout path; only the id, a fixed cause and a detail code leave.
                raise EnvironmentRepositoryRefused.from_reader(repository_id, exc) from None
            ref = facts.get("head_ref")
            head = facts.get("head_sha")
            if not isinstance(head, str):
                raise EnvironmentRepositoryRefused(repository_id, "no_head")
            if not isinstance(ref, str) or ref != "refs/heads/" + str(row["default_branch"]):
                raise EnvironmentRepositoryRefused(repository_id, "off_branch", default_branch=str(row["default_branch"]), observed_ref=ref if isinstance(ref, str) else None)
            # The contract intentionally forbids a repository-root wildcard;
            # a controller must name a concrete editable subtree.
            scopes = environment.get("scopes", [member_id + "/src/**"])
            checks = environment.get("checks", [member_id + "/controller"])
            if not isinstance(scopes, list) or not isinstance(checks, list):
                raise ConfigurationError("controller repository environment grants are invalid")
            entries.append({"repository_id": repository_id, "member_id": member_id, "checkout": str(checkout), "ref": ref, "base_sha": head,
                            "scopes": scopes, "checks": checks,
            "context_digest": payload_sha256({"repository_id": repository_id, "checkout": str(checkout), "ref": ref, "base_sha": head, "policy_profile": policy_profile_id})})
        # The policy body is controller-owned.  Environment-specific policy
        # text may be deliberately configured, otherwise the profile names
        # the minimum acceptance/qualification evidence without inventing it.
        environment_policy = policy_body.get("environment", {}) if isinstance(policy_body, dict) else {}
        if not isinstance(environment_policy, dict):
            raise ConfigurationError("controller environment policy is invalid")
        policy_id = policy_profile_id.replace("_", "-")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", policy_id):
            raise ConfigurationError("controller environment policy identifier is invalid")
        catalog = self.policy_body.get("check_catalog") if isinstance(self.policy_body, dict) else None
        if not isinstance(catalog, dict):
            raise ConfigurationError("controller check catalog is unavailable")
        policy = {"policy_id": policy_id, "policy_digest": payload_sha256(policy_body),
                  "qualification_requirements": environment_policy.get("qualification_requirements", [policy_id + "/qualified"]),
                  "acceptance_criteria": environment_policy.get("acceptance_criteria", [policy_id + "/accepted"]),
                  "check_catalog": catalog}
        body = {"schema_version": "1.0", "authority_id": "controller-environment-authority-v1",
                "controller": {"registry_version": self.registry.version, "policy_version": self.policy.version,
                               "check_catalog_digest": payload_sha256(catalog)},
                "registry": {"repositories": entries}, "policy": policy}
        return {**body, "authority_digest": payload_sha256(body)}

    def environment_authority_export(self) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            return self._environment_authority_export_on_connection(connection)

    def prepare_environment_saga(self, preview: Any, *, registry_path: str, policy_path: str, confirmation: str, actor: str, reason: str) -> dict[str, Any]:
        """Persist a confirmed Slice-5 EnvironmentSpec as PREPARED only."""
        from .environment_preview import authority_export, read_json_file
        caller = read_json_file(registry_path, label="environment authority export")
        _, _, caller_digest = authority_export(caller)
        expected = self.environment_authority_export()
        if caller_digest != expected["authority_digest"] or caller != expected:
            raise ConfigurationError("caller environment authority export does not match controller truth")
        return self.contract_ledger.prepare_environment_saga(
            preview, registry_path=registry_path, policy_path=policy_path, confirmation=confirmation, actor=actor, reason=reason,
            authority_export=caller, authority_rederive=self._environment_authority_export_on_connection,
        )

    def execute_environment_saga(self, saga_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Persist queued-only Slice-6 evidence; this never refreshes or dispatches."""
        return self.contract_ledger.execute_environment_saga(
            saga_id, policy_body=self.policy_body, actor=actor, reason=reason,
        )

    def environment_execution_status(self, execution_id: str) -> dict[str, Any]:
        status = self.contract_ledger.environment_execution_status(execution_id)
        intents = self.db.query("SELECT intent_id,node_id FROM environment_publication_intents WHERE execution_id=?", (execution_id,))
        by_node = {row["node_id"]: row["intent_id"] for row in intents}
        status["nodes"] = [{**node, "review_note": REVIEW_MISSING_WORDS} if node.get("review_missing") else node for node in status["nodes"]]
        if by_node:
            status["nodes"] = [{**node, "publication": self.environment_publication_status(by_node[node["node_id"]]) if node["node_id"] in by_node else None} for node in status["nodes"]]
        return status

    def environment_eligibility(self, execution_id: str, node_id: str) -> dict[str, Any]:
        """Return an immutable-fact selection decision; never dispatch or claim."""
        from .environment_eligibility import EnvironmentEligibility
        return EnvironmentEligibility(self.db, self.contract_ledger, self.fleet_lifecycle, self.settings,
                                      policy_body=self.policy_body).evaluate(execution_id, node_id)

    def _append_environment_event(self, connection: Any, *, execution_id: str, event_type: str,
                                  node_id: str | None, task_id: str | None, attempt_id: str | None,
                                  actor: str, reason: str, artifact_evidence_digest: str | None = None,
                                  part_cancel_because_of: str | None = None, part_cancel: bool = False) -> dict[str, str]:
        """Append one chained environment event.

        ``part_cancel`` (ECO-D-238, CANCELED only) writes ``"cancel_scope": "PART"`` into the payload: the cancel
        covers this part (and, on the next advance, the parts that depend on it), never the whole environment.  A
        CANCELED event without the marker is an older record and still cancels the whole environment when read.
        ``part_cancel_because_of`` names the canceled part a dependent was canceled for.
        """
        prior = connection.execute("SELECT event_id,payload_sha256 FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id DESC LIMIT 1", (execution_id,)).fetchone()
        if prior is None:
            raise ConductorError("environment execution event chain is missing its root")
        event_id = new_id("environment-event")
        payload = {"event_id": event_id, "execution_id": execution_id, "event_type": event_type,
                   "node_id": node_id, "task_id": task_id, "attempt_id": attempt_id,
                   "artifact_evidence_digest": artifact_evidence_digest, "blocker": None,
                   "predecessor_event_id": prior["event_id"], "predecessor_event_digest": prior["payload_sha256"]}
        if part_cancel or part_cancel_because_of is not None:
            if event_type != "CANCELED" or node_id is None:
                raise ConductorError("only a CANCELED event of one part can carry the part-cancel marker")
            payload["cancel_scope"] = "PART"
            if part_cancel_because_of is not None:
                payload["canceled_because_of"] = part_cancel_because_of
        digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        connection.execute("""INSERT INTO environment_execution_events(event_id,execution_id,payload_sha256,payload_json,event_type,node_id,task_id,attempt_id,artifact_evidence_digest,predecessor_event_id,predecessor_event_digest,recorded_at,recorded_by,reason)
                              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (event_id, execution_id, digest, canonical_json_bytes(payload).decode(), event_type, node_id, task_id, attempt_id, artifact_evidence_digest, prior["event_id"], prior["payload_sha256"], utc_now(), actor, reason))
        presentation = {
            "HUMAN_APPROVAL_REQUIRED": ("APPROVAL", "WAITING_FOR_APPROVAL"),
            "REPAIR_EXHAUSTED": ("FAILURE", "FAILED_CHECK"),
            "COMPLETED_NO_CHANGE": ("LOCAL_COMPLETION", "COMPLETED_NO_CHANGE"),
        }.get(event_type)
        if presentation is not None:
            self._append_presentation_event(
                connection, category=presentation[0], condition=presentation[1], source_kind="ENVIRONMENT_EVENT",
                source_id=event_id + ":" + digest, task_id=task_id, attempt_id=attempt_id,
            )
        return {"event_id": event_id, "payload_sha256": digest}

    def _evaluate_environment_on_connection(self, connection: Any, *, execution_id: str, node: Any,
                                            decision: dict[str, Any], now: datetime) -> dict[str, Any]:
        """Revalidate the selected immutable facts using the caller's writer snapshot.

        This is intentionally an internal companion to the public read-only
        evaluator.  It does no routing and opens no database connection.
        """
        from .environment_eligibility import (
            _health_projection, _override_on_connection, _record_from_connection,
            _record_usable_on_connection, _remote_health_projection,
        )
        if decision.get("availability") != "AVAILABLE":
            raise ConductorError("environment selection is not eligible")
        ctx, selection, fleet = decision["task_packet_context"], decision["selection"], decision["evidence"]["fleet"]
        execution = connection.execute("SELECT * FROM environment_executions WHERE execution_id=?", (execution_id,)).fetchone()
        exact_node = connection.execute("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND node_id=? AND task_id=?", (execution_id, node["node_id"], node["task_id"])).fetchone()
        task = connection.execute("SELECT * FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
        activation = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
        remote = selection.get("machine_id") is not None      # RC-E1: a capability on another machine, named by its own row
        runtime_capability_id = str(selection["runtime_capability_id"]) if remote else dispatch_capability_id(self.settings, str(selection["endpoint_id"]))
        capability = _capability_row(connection, runtime_capability_id)
        if (execution is None or exact_node is None or task is None or activation is None or
            any(execution[key] != ctx[key] for key in ("saga_id", "environment_id", "spec_digest", "preview_id", "preview_digest", "confirmation_digest")) or
            any(exact_node[key] != ctx[key] for key in ("node_id", "member_id", "repository_id", "ref", "base_sha", "node_digest")) or
            task["state"] != TaskState.QUEUED or
            activation["event_type"] != "ACTIVATED" or
            any(activation[key] != fleet[key] for key in ("fleet_id", "manifest_digest")) or
            activation["event_id"] != fleet["activation_event_id"] or activation["payload_sha256"] != fleet["activation_event_digest"] or activation["sequence_id"] != fleet["activation_epoch"]):
            raise ConductorError("environment execution authority changed before claim")
        endpoint = self.settings.endpoint(str(selection["endpoint_id"]))
        # The writer must re-derive the exact configured runtime identity rather
        # than relying on a selection made before it acquired the write lock.
        if endpoint.environment_identity() != selection["runtime_identity"]:
            raise ConductorError("environment runtime configuration changed before claim")
        health = _remote_health_projection(capability, endpoint, now) if remote else _health_projection(capability, endpoint, now)
        if health is None or health != selection["health_evidence"]:
            raise ConductorError("environment health evidence changed before claim")
        manifest_row = connection.execute(
            "SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?",
            (fleet["fleet_id"], fleet["manifest_digest"]),
        ).fetchone()
        if manifest_row is None:
            raise ConductorError("environment fleet manifest changed before claim")
        try:
            manifest = FleetManifest.from_object({
                "schema_version": manifest_row["schema_version"],
                "object_id": manifest_row["fleet_id"],
                "payload": json.loads(str(manifest_row["payload_json"])),
                "payload_sha256": manifest_row["payload_sha256"],
            })
            qualification = _record_from_connection(
                connection, str(selection["qualification_id"]), str(selection["qualification_digest"]),
            )
        except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment qualification changed before claim") from exc
        if qualification is None or not _record_usable_on_connection(connection, qualification, manifest, now):
            raise ConductorError("environment qualification changed before claim")
        if qualification.envelope.payload.get("controller_build") != controller_build():
            raise ConductorError("environment qualification is not bound to the running controller build; requalify the capability")
        minimum_kind = self._compose_repository_policy(connection, str(task["repository_id"])).min_qualification_kind
        if KIND_ORDER[qualification.envelope.payload["kind"]] < KIND_ORDER[minimum_kind]:
            raise ConductorError(f"environment qualification is of a lower kind than the policy minimum ({minimum_kind}); requalify the capability")
        # Recreate task-local override evidence inside the same transaction;
        # malformed or changed override state is fail-closed.
        override, override_event = _override_on_connection(connection, task_id=str(node["task_id"]), fleet_id=str(fleet["fleet_id"]), manifest_digest=str(fleet["manifest_digest"]), plan_id=str(node["plan_id"]), node_id=str(node["node_id"]), activation_event_id=str(fleet["activation_event_id"]), activation_event_digest=str(fleet["activation_event_digest"]), requirement=decision["requirement"])
        if override is not None and override != selection["capability_id"]:
            raise ConductorError("environment override changed before claim")
        if override is None and selection.get("task_override_event_id") is not None:
            raise ConductorError("environment override changed before claim")
        if override_event != selection.get("task_override_event_id"):
            raise ConductorError("environment override event changed before claim")
        evidence, blockers = self._environment_dependency_evidence(execution_id, node, connection=connection)
        if blockers or ctx.get("dependency_evidence") != evidence:
            raise ConductorError("environment dependency evidence changed before claim")
        return decision

    def _environment_dependency_evidence(self, execution_id: str, node: Any, *, connection: Any | None = None) -> tuple[list[str], list[str]]:
        """Return only digest references for fully accepted predecessor nodes.

        Environment edges are ledger evidence, deliberately not legacy task
        dependencies and never a request to copy a predecessor worktree.
        """
        execute = connection.execute if connection is not None else None
        if execute is None:
            all_nodes = self.db.query("SELECT node_id,task_id,node_kind,payload_json FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))
            events = self.db.query("SELECT event_id,payload_sha256,node_id,task_id,attempt_id,event_type FROM environment_execution_events WHERE execution_id=?", (execution_id,))
            def task_state(task_id):
                return self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))
        else:
            all_nodes = list(execute("SELECT node_id,task_id,node_kind,payload_json FROM environment_execution_nodes WHERE execution_id=?", (execution_id,)))
            events = list(execute("SELECT event_id,payload_sha256,node_id,task_id,attempt_id,event_type FROM environment_execution_events WHERE execution_id=?", (execution_id,)))
            def task_state(task_id):
                return [execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()]
        try:
            depends_on = json.loads(str(node["payload_json"]))["node"]["depends_on"]
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment node dependency projection is malformed") from exc
        if not isinstance(depends_on, list) or any(not isinstance(item, str) or not item for item in depends_on):
            raise ConductorError("environment node dependency projection is malformed")
        projections = {str(item["node_id"]): item for item in all_nodes}
        evidence: list[str] = []
        blockers: list[str] = []
        for predecessor_id in depends_on:
            predecessor = projections.get(predecessor_id)
            if predecessor is None or predecessor["node_kind"] != "repository" or predecessor["task_id"] is None:
                blockers.append("DEPENDENCY_MISSING:" + predecessor_id); continue
            predecessor_events = [event for event in events if event["node_id"] == predecessor_id and event["task_id"] == predecessor["task_id"]]
            verified = [event for event in predecessor_events if event["event_type"] == "NODE_VERIFIED_NO_CHANGE" and event["attempt_id"] is not None]
            # A dependency cannot be released from a mixed terminal history.
            # In particular, accepted no-change state must not mask a later
            # exhausted repair or changed/human-stop path.
            conflicting = [event for event in predecessor_events if event["event_type"] in {
                "REPAIR_EXHAUSTED", "NODE_VERIFIED_CHANGED", "REVIEW_PASSED", "HUMAN_APPROVAL_REQUIRED",
            }]
            state_rows = task_state(predecessor["task_id"])
            state = None if not state_rows or state_rows[0] is None else state_rows[0]["state"]
            if len(verified) != 1 or conflicting or state != TaskState.ACCEPTED:
                blockers.append("DEPENDENCY_NOT_VERIFIED_NO_CHANGE:" + predecessor_id); continue
            reference = {"execution_id": execution_id, "node_id": predecessor_id,
                         "task_id": str(predecessor["task_id"]), "attempt_id": str(verified[0]["attempt_id"]),
                         "event_id": str(verified[0]["event_id"]), "event_payload_sha256": str(verified[0]["payload_sha256"])}
            evidence.append(hashlib.sha256(canonical_json_bytes(reference)).hexdigest())
        return evidence, blockers

    @staticmethod
    def _environment_description(connection: Any, execution: Any) -> str:
        """R23-ENV-DESCRIPTION (ECO-D-241): the description kept with the confirmed plan ("" when it has none, as every plan confirmed before this change has).

        The saga row is digest-bound by the ledger; the text is checked again against the draft's bound and redaction before it can reach a packet."""
        from .environment_preview import bounded_description
        if execution is None:
            raise ConductorError("environment execution is unknown before claim")
        saga = connection.execute("SELECT payload_json FROM environment_sagas WHERE saga_id=?", (execution["saga_id"],)).fetchone()
        try:
            description = json.loads(str(saga["payload_json"]))["preview"]["payload"].get("description", "")
        except (TypeError, KeyError, AttributeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment saga is malformed before claim") from exc
        try:
            if description and bounded_description(description) != description:
                raise ConfigurationError("environment description is invalid")
        except ConfigurationError as exc:
            raise ConductorError("the stored environment description is not one the controller would keep, so the part was not started") from exc
        return str(description)

    def _environment_checkout_moved(self, execution_id: str, node: Any) -> str | None:
        """O8: compare the registry's checkout path, device and inode with what the confirmation recorded for this member; the words when they differ or cannot be read, else None."""
        rows = self.db.query("""SELECT m.path,m.device,m.inode FROM saga_members m JOIN environment_executions e ON e.saga_id=m.saga_id
                                 WHERE e.execution_id=? AND m.member_id=? AND m.repository_id=?""", (execution_id, node["member_id"], node["repository_id"]))
        registered = self.db.query("SELECT local_checkout FROM repositories WHERE repository_id=?", (node["repository_id"],))
        if not rows or not registered:
            return CHECKOUT_MOVED_WORDS
        try:
            checkout = Path(str(registered[0]["local_checkout"])).resolve()
            facts = checkout.stat()
        except OSError:
            return CHECKOUT_MOVED_WORDS
        if (str(checkout), facts.st_dev, facts.st_ino) != (str(rows[0]["path"]), int(rows[0]["device"]), int(rows[0]["inode"])):
            return CHECKOUT_MOVED_WORDS
        return None

    def environment_advance(self, execution_id: str, *, actor: str = "controller", reason: str = "environment advance", _allow_launch: bool = True, checks: str = "inline") -> list[dict[str, Any]]:
        """Reconcile results first, then prepare only eligible repository roots.

        The selection argument is never accepted from a caller.  A worktree is
        the only external side effect before durable ownership; ACP starts only
        after the transaction below has committed every ownership row.
        """
        # The ledger replay is deliberately first.  Besides rejecting a
        # malformed binding before any side effect, it makes the result-first
        # recovery path use the same immutable execution truth as dispatch.
        self.environment_execution_status(execution_id)
        nodes = self.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository' ORDER BY node_id", (execution_id,))
        output: list[dict[str, Any]] = []
        bound_nodes: set[str] = set()
        reconciliation_failed = False
        # First pass is execution-wide and has no launch authority.  This is
        # deliberately not interleaved with root preparation: a later bound
        # malformed/failed ResultPacket must prevent an earlier unbound root
        # from starting in the same call.
        for node in nodes:
            prior = self.db.query("""SELECT b.attempt_id,a.dispatch_id,r.runner_id FROM environment_attempt_bindings b JOIN attempts a ON a.attempt_id=b.attempt_id LEFT JOIN runtime_runs r ON r.attempt_id=b.attempt_id AND r.runtime_kind='omp-acp' WHERE b.execution_id=? AND b.node_id=?""", (execution_id, node["node_id"]))
            if not prior:
                continue
            # A queued node with the one durable REPAIR_GRANTED event is the
            # exact replacement boundary.  Its old bound attempt remains
            # immutable evidence, but must not prevent the replacement bind.
            try:
                task_id = node["task_id"]
            except (KeyError, IndexError):
                task_id = None
            replacement = [] if task_id is None else self.db.query(
                """SELECT 1 FROM tasks t WHERE t.task_id=? AND t.state='QUEUED'
                     AND EXISTS (SELECT 1 FROM environment_execution_events e WHERE e.execution_id=? AND e.node_id=? AND e.event_type='REPAIR_GRANTED')""",
                (task_id, execution_id, node["node_id"]),
            )
            if replacement:
                continue
            reconciliation = self._reconcile_environment_attempt(
                execution_id, node, actor=actor, reason=reason, checks=checks, hold_on_any_switch=_allow_launch,
            )
            output.append(reconciliation)
            # A single controller-issued repair grant is the only condition
            # that lets an environment node bind a replacement attempt.
            if not reconciliation.get("replacement_queued"):
                bound_nodes.add(str(node["node_id"]))
            if not reconciliation.get("replacement_queued") and (reconciliation.get("result_status") in {"FAILED", "BLOCKED"} or (
                isinstance(reconciliation.get("verification"), dict)
                and reconciliation["verification"].get("outcome") == "REWORK"
            )):
                reconciliation_failed = True
            if reconciliation.get("result_reconciled"):
                continue
            runtime = self.db.query("SELECT state,pid FROM runtime_runs WHERE runner_id=?", (prior[0]["runner_id"],))
            if runtime and runtime[0]["state"] == "PREPARED":
                self._fail_environment_prepared(str(prior[0]["attempt_id"]), str(prior[0]["runner_id"]), "prepared runtime has no restart-safe launch secret")
                output[-1]["recovered"] = "PREPARED_TERMINALLY_FAILED"
        if reconciliation_failed or not _allow_launch:
            return output
        # ECO-D-239: launch nothing unless the environment is STARTED, and skip
        # every part the ledger does not show as queued.  Read after
        # reconciliation, which may have appended events.  ECO-D-238: a part
        # cancel keeps the environment STARTED; the parts that wait on a
        # canceled part are canceled here, before anything is prepared.
        ledger = self.environment_execution_status(execution_id)
        if ledger["state"] != "STARTED":
            return output
        cascaded = self._cancel_dependents_of_canceled_parts(execution_id, nodes, ledger)
        if cascaded:
            output.extend(cascaded)
            ledger = self.environment_execution_status(execution_id)
            if ledger["state"] != "STARTED":
                return output
        queued_parts = {str(part["node_id"]) for part in ledger["nodes"] if part["state"] == "QUEUED"}
        # Only after every pre-existing binding has been reconciled can this
        # call consider unbound roots for preparation.
        for node in nodes:
            if str(node["node_id"]) in bound_nodes or str(node["node_id"]) not in queued_parts:
                continue
            node_body = json.loads(str(node["payload_json"]))["node"]
            depends_on = node_body.get("depends_on")
            if not isinstance(depends_on, list):
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["DEPENDENCIES_INVALID"]})
                continue
            try:
                hold_task = str(node["task_id"])
            except (KeyError, IndexError):      # (a node record without a task is judged by the code below, as before)
                hold_task = None
            with self.db.transaction(immediate=False) as hold_connection:
                switch = controller_switch_on(hold_connection)
            if switch is not None:      # QF-SW: paused, workers_drain or emergency_stop starts nothing new, before any preparation; the node stays queued (not a failure) and starts on the next pass after the switch is off
                output.append(_switch_report(execution_id, node["node_id"], switch))
                continue
            with self.db.transaction(immediate=False) as hold_connection:
                held = hold_task is not None and task_holds.is_held(hold_connection, hold_task)
                paused = hold_task is not None and not held and project_holds.pause_of_task(hold_connection, hold_task) is not None
            if held or paused:      # FC-22.3: a task a person holds (FC-31.2: or whose work project a person paused) starts nothing, before any preparation; it is reported as held (not a failure) and the next pass after the release starts it
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["HELD_BY_PERSON"], "words": task_holds.HELD_WORDS if held else project_holds.PAUSED_WORDS})
                continue
            moved = self._environment_checkout_moved(execution_id, node)
            if moved:      # O8 (FC-PX-9): the registry's checkout is not the one confirmed (path, device or inode): nothing is prepared in it
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["CHECKOUT_MOVED"], "words": moved})
                continue
            dependency_evidence, dependency_blockers = self._environment_dependency_evidence(execution_id, node)
            if dependency_blockers:
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["DEPENDENCIES_PENDING"], "dependency_blockers": dependency_blockers})
                continue
            decision = self.environment_eligibility(execution_id, str(node["node_id"]))
            if decision["availability"] != "AVAILABLE":
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": decision["reason_codes"]}); continue
            decision = {**decision, "task_packet_context": {**decision["task_packet_context"], "dependency_evidence": dependency_evidence}}
            try:
                result = self._prepare_environment_root(execution_id, node, decision, actor=actor, reason=reason)
            except ControllerSwitchSet as exc:
                output.append(_switch_report(execution_id, node["node_id"], exc.key))      # (a switch turned on between the check and the write: nothing was created)
                continue
            except project_holds.ProjectPaused:
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["HELD_BY_PERSON"], "words": project_holds.PAUSED_WORDS})      # (paused between the check and the write: nothing was created)
                continue
            except task_holds.TaskHeld:
                output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["HELD_BY_PERSON"], "words": task_holds.HELD_WORDS})      # (held between the check and the write: nothing was created)
                continue
            except ConductorError as exc:
                # A prior independent root can consume the last slot between
                # read-only eligibility and this writer transaction.  The
                # durable first launch remains valid; report the later root
                # truthfully instead of turning a partial success into a CLI
                # exception.
                if str(exc) == "environment capability capacity exhausted":
                    output.append({"execution_id": execution_id, "node_id": node["node_id"], "blocked": ["CAPABILITY_CAPACITY_EXHAUSTED"]})
                    continue
                raise
            output.append(result)
        return output

    def _cancel_dependents_of_canceled_parts(self, execution_id: str, nodes: list[Any], ledger: dict[str, Any]) -> list[dict[str, Any]]:
        """ECO-D-238: cancel every queued part that waits, directly or through other parts, on a canceled part.

        Each one is its own transaction: the task moves QUEUED -> CANCEL_REQUESTED -> CANCELED and the environment
        gets one CANCELED event with the part-cancel marker and the canceled part it waited on.  A part whose task
        is no longer QUEUED (something else moved it first) is left alone.  Nothing here starts or stops a worker.
        """
        parts = {str(part["node_id"]): part for part in ledger.get("nodes", []) if part.get("task_id") is not None}
        states = {part_id: str(part.get("state")) for part_id, part in parts.items()}
        if "CANCELED" not in states.values():
            return []
        depends_on: dict[str, list[str]] = {}
        for node in nodes:
            try:
                waits = json.loads(str(node["payload_json"]))["node"]["depends_on"]
            except (KeyError, IndexError, TypeError, ValueError):
                waits = []      # (a malformed projection is reported as DEPENDENCIES_INVALID by the launch loop)
            depends_on[str(node["node_id"])] = [str(item) for item in waits] if isinstance(waits, list) else []
        output: list[dict[str, Any]] = []
        for part_id, cause in parts_canceled_by_dependency(states, depends_on).items():
            task_id = str(parts[part_id]["task_id"])
            with self.db.transaction() as connection:
                task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                if task is None or task["state"] != TaskState.QUEUED:
                    continue
                self._transition_in_transaction(connection, task_id, TaskState.CANCEL_REQUESTED, actor="controller", reason=DEPENDENCY_CANCELED_WORDS)
                self._record_direct_task_transition(
                    connection, task_id=task_id, repository_id=str(task["repository_id"]), attempt_id=None,
                    source=TaskState.CANCEL_REQUESTED, target=TaskState.CANCELED, reason=DEPENDENCY_CANCELED_WORDS,
                )
                self._append_environment_event(
                    connection, execution_id=execution_id, event_type="CANCELED", node_id=part_id, task_id=task_id,
                    attempt_id=None, actor="controller", reason=DEPENDENCY_CANCELED_WORDS, part_cancel_because_of=cause,
                )
            output.append({"execution_id": execution_id, "node_id": part_id, "canceled": "DEPENDENCY_CANCELED", "words": DEPENDENCY_CANCELED_WORDS})
        return output

    def _reconcile_environment_attempt(self, execution_id: str, node: Any, *, actor: str, reason: str, checks: str = "inline", hold_on_any_switch: bool = False) -> dict[str, Any]:
        """Advance one exact environment attempt from durable result evidence.

        This is intentionally an adapter around the ordinary controller
        ingestion/finalization/verification/integration gates.  It has no
        worker, review, repair, publication, or successor-release authority.
        """
        rows = self.db.query(
            """SELECT b.attempt_id,b.task_id,b.node_id,a.dispatch_id,a.base_sha,a.result_path,
                      a.result_packet_json,a.result_commit_sha,t.state,w.worktree_path,w.state worktree_state
                 FROM environment_attempt_bindings b
                 JOIN attempts a ON a.attempt_id=b.attempt_id
                 JOIN tasks t ON t.task_id=a.task_id
                 JOIN worktrees w ON w.attempt_id=a.attempt_id
                WHERE b.execution_id=? AND b.node_id=? ORDER BY a.attempt_number DESC LIMIT 1""",
            (execution_id, node["node_id"]),
        )
        if len(rows) != 1:
            raise ConductorError("environment node does not have one exact durable attempt binding")
        row = rows[0]
        if (row["task_id"], row["node_id"], row["base_sha"]) != (node["task_id"], node["node_id"], node["base_sha"]):
            raise ConductorError("environment attempt does not match its exact execution node")
        attempt_id = str(row["attempt_id"])
        response: dict[str, Any] = {
            "execution_id": execution_id, "node_id": node["node_id"],
            "attempt_id": row["attempt_id"], "dispatch_id": row["dispatch_id"],
            "idempotent_replay": True, "result_reconciled": False,
        }
        # Exhaustion is an immutable terminal decision for the replacement.
        # It must win before retained packets can re-enter verification,
        # review, isolated integration, or terminal event append paths.
        exhausted = self.db.query(
            """SELECT 1 FROM environment_execution_events WHERE execution_id=? AND node_id=?
                 AND task_id=? AND attempt_id=? AND event_type='REPAIR_EXHAUSTED'""",
            (execution_id, node["node_id"], node["task_id"], attempt_id),
        )
        if exhausted:
            return {**response, "repair": "EXHAUSTED", "human_stop": True}
        if not row["result_packet_json"]:
            # RC-E1: a remote attempt's result arrives only through the result transfer (result_packet_json); a local file is never read for it.
            if row["worktree_state"] == "REMOTE" or not Path(row["result_path"]).exists():
                return response
            # ingest_result reopens only the exact controller-owned path and
            # validates packet/task/attempt/dispatch/base/worker/model identity.
            response["result_ingestion"] = self.ingest_result(row["result_path"])
            row = self.db.query(
                """SELECT b.attempt_id,b.task_id,b.node_id,a.dispatch_id,a.base_sha,a.result_path,
                          a.result_packet_json,a.result_commit_sha,t.state,w.worktree_path
                     FROM environment_attempt_bindings b JOIN attempts a ON a.attempt_id=b.attempt_id
                     JOIN tasks t ON t.task_id=a.task_id JOIN worktrees w ON w.attempt_id=a.attempt_id
                    WHERE b.execution_id=? AND b.node_id=? AND b.attempt_id=?""", (execution_id, node["node_id"], attempt_id),
            )[0]
        try:
            packet = json.loads(row["result_packet_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment attempt has malformed retained ResultPacket evidence") from exc
        if not isinstance(packet, dict):
            raise ConductorError("environment attempt has no structured ResultPacket evidence")
        # Retained evidence can be reached after a restart, so repeat the
        # immutable identity checks even when ingestion happened earlier.
        validate_result_packet(packet)
        if any(packet.get(key) != row[key] for key in ("task_id", "attempt_id", "dispatch_id", "base_sha")):
            raise ConductorError("retained ResultPacket does not match immutable environment attempt identity")
        with self.db.transaction() as connection:
            attempt = connection.execute("SELECT * FROM attempts WHERE attempt_id=?", (row["attempt_id"],)).fetchone()
            if attempt is None:
                raise ConductorError("environment attempt disappeared during result reconciliation")
            self._validate_result_dispatch_binding(connection, attempt, packet, normalize=False)

        status = packet.get("status")
        response["result_reconciled"] = True
        response["result_status"] = status
        if status not in {"NO_CHANGE", "SUCCESS"}:
            if row["state"] == TaskState.RESULT_PENDING:
                response["verification"] = self.verify_attempt(attempt_id, checks=checks)
                if response["verification"].get("outcome") == "CHECKING":
                    response["pending_gate"] = "CHECKING"      # P6-02 part 3b: the checks run in the background; no node or event change until they are collected
                    return response
            response.update(self._handle_environment_failure(
                execution_id, node, attempt_id, actor=actor, reason=reason,
                failure_class=(response.get("verification") or {}).get("failure_class", FailureClass.FAILED_DETERMINISTIC_CHECK.value),
                feedback={"kind": "result_failure", "status": status},
            ))
            return response
        if status == "SUCCESS" and not packet.get("changed_files"):
            raise ConductorError("environment SUCCESS ResultPacket must declare a changed candidate")

        if status == "SUCCESS" and row["state"] == TaskState.RESULT_PENDING and self._awaits_controller_candidate_finalization(row):
            response["finalization"] = self.finalize_candidate(
                attempt_id, expected_paths=list(packet["changed_files"]), actor="controller",
            )
            row = self.db.query(
                """SELECT a.result_commit_sha,t.state,w.worktree_path FROM attempts a
                     JOIN tasks t ON t.task_id=a.task_id JOIN worktrees w ON w.attempt_id=a.attempt_id
                    WHERE a.attempt_id=?""", (attempt_id,),
            )[0]
        if row["state"] == TaskState.RESULT_PENDING or (checks == "job" and row["state"] == TaskState.VERIFYING_CODE):      # (a VERIFYING_CODE task is looked at again only in job mode: its check job is collected, re-validated, or re-run)
            response["verification"] = self.verify_attempt(attempt_id, checks=checks)
            if response["verification"].get("outcome") == "CHECKING":
                response["pending_gate"] = "CHECKING"      # P6-02 part 3b: nothing changes for this node until the tick collects the finished job
                return response
            row = self.db.query(
                "SELECT state FROM tasks WHERE task_id=?", (node["task_id"],),
            )[0]
        if row["state"] == TaskState.REWORK:
            response.update(self._handle_environment_failure(
                execution_id, node, attempt_id, actor=actor, reason=reason,
                failure_class=(response.get("verification") or {}).get("failure_class", FailureClass.FAILED_DETERMINISTIC_CHECK.value),
                feedback={"kind": "verification_rework", "attempt_id": attempt_id},
            ))
            return response
        if row["state"] in {TaskState.DOCUMENTING, TaskState.AUTOMATED_REVIEW, TaskState.DOC_IMPACT_CHECK}:
            response["pending_gate"] = row["state"]
            return response
        if row["state"] == TaskState.READY_FOR_INTEGRATION:
            # FC-PX-9 N1/R2-L5/R2-L6: emergency stop holds the node in both modes (a review is a model call and integration refuses under emergency stop anyway); a performing
            # advance (launch allowed) holds on any switch, re-read here so a switch set after the request is seen before a reviewer runs; paused stays job-only (ECO-D-071 S6),
            # so the collect tick and restart recovery keep their behaviour under drain.  The node waits (no failure) for the pass after the switch is off.
            if self._metadata_flag("emergency_stop") or (checks == "job" and self._metadata_flag("paused")) or (hold_on_any_switch and (self._metadata_flag("paused") or self._metadata_flag("workers_drain"))):
                response["pending_gate"] = row["state"]
                return response
            if status == "SUCCESS":
                review = self._review_environment_candidate(execution_id, node, attempt_id, actor=actor, reason=reason)
                response["review"] = review
                if review["outcome"] == "REWORK_QUEUED":
                    response["replacement_queued"] = True
                    return response
                if review["outcome"] != "PASS":
                    return response
            response["integration"] = self.integrate_task(node["task_id"], checks=checks)
            if response["integration"].get("outcome") == "CHECKING":
                response["pending_gate"] = "CHECKING"
                return response
            row = self.db.query("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],))[0]
        elif row["state"] == TaskState.INTEGRATING and checks == "job" and self._environment_integration_check_running(node["task_id"]):
            # P6-02 part 3b: the isolated integration's checks were started by an earlier pass; look at them again (the job collect re-validates attempt, lease and HEAD).
            response["integration"] = self.integrate_task(node["task_id"], checks=checks)
            if response["integration"].get("outcome") == "CHECKING":
                response["pending_gate"] = "CHECKING"
                return response
            row = self.db.query("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],))[0]
        if response.get("integration") is not None:
            if row["state"] == TaskState.REWORK:
                response.update(self._handle_environment_failure(
                    execution_id, node, attempt_id, actor=actor, reason=reason,
                    failure_class=FailureClass.FAILED_DETERMINISTIC_CHECK.value,
                    feedback={"kind": "isolated_integration_failure", "attempt_id": attempt_id},
                ))
                return response
        expected_task_state = TaskState.ACCEPTED if status == "NO_CHANGE" else TaskState.HUMAN_APPROVAL_REQUIRED
        if row["state"] != expected_task_state:
            response["pending_gate"] = row["state"]
            return response
        if status != "NO_CHANGE":
            # A person stopped this part before any review passed: there is nothing to verify yet.
            passed = self.db.query(
                "SELECT COUNT(*) AS n FROM environment_review_invocations WHERE attempt_id=? AND decision='PASSED'", (attempt_id,))[0]["n"]
            if passed != 1:
                response["pending_gate"] = row["state"]
                return response
        event_type = "NODE_VERIFIED_NO_CHANGE" if status == "NO_CHANGE" else "NODE_VERIFIED_CHANGED"
        self._append_environment_terminal_events(
            execution_id, node, attempt_id, event_type=event_type, actor=actor, reason=reason,
        )
        response["environment_event"] = event_type
        return response

    def _environment_integration_check_running(self, task_id: str) -> bool:
        """True when the task's RUNNING integration job holds a background check job (P6-02 part 3b)."""
        return bool(self.db.query(
            "SELECT 1 FROM integration_jobs WHERE task_id=? AND status='RUNNING' AND verification_json LIKE '%check_job%' LIMIT 1", (task_id,)))

    def advance_environment_checks(self) -> list[str]:
        """The tick's sweep (P6-02 part 3b): the only tick path that collects an environment node's check jobs (``advance_verifications`` and
        ``advance_integrations`` skip environment tasks).  An execution whose node's task is in VERIFYING_CODE with a check job, or INTEGRATING
        with a RUNNING integration job holding a check job, is advanced again with ``checks="job"`` and no launch authority, so the collect and
        the saga's next step happen in the same call.  Nodes in READY_FOR_INTEGRATION or REWORK with no job are not driven here (the CLI and
        restart recovery own them), so a tick never runs the saga inline for a node without a check job.  One query when there is nothing to
        do; a failure on one execution is recorded and does not stop the others.  Skipped in emergency stop.  While paused it still collects finished checks (a pause
        stops dispatch, not verification; ECO-D-071 S6) but starts no integration job: a node that reaches READY_FOR_INTEGRATION waits for the resume."""
        if self._metadata_flag("emergency_stop"):
            return []
        rows = self.db.query(
            """SELECT DISTINCT n.execution_id FROM environment_execution_nodes n JOIN tasks t ON t.task_id=n.task_id
                WHERE n.node_kind='repository'
                  AND ((t.state='VERIFYING_CODE' AND EXISTS (SELECT 1 FROM attempts a WHERE a.task_id=t.task_id AND a.attempt_number=t.current_attempt AND a.verification_json LIKE '%check_job%'))
                    OR (t.state='INTEGRATING' AND EXISTS (SELECT 1 FROM integration_jobs j WHERE j.task_id=t.task_id AND j.status='RUNNING' AND j.verification_json LIKE '%check_job%')))
                ORDER BY n.execution_id""")
        advanced: list[str] = []
        for row in rows:
            try:
                self.environment_advance(row["execution_id"], checks="job", _allow_launch=False, reason="collect environment checks")
                advanced.append(row["execution_id"])
            except Exception as exc:  # noqa: BLE001 - looked at again on the next tick
                self.record_row_fault("advance_environment_checks", row, exc)
        return advanced

    def perform_environment_advance_requests(self) -> list[str]:
        """FC-PX-9 N2: the tick's pass that performs at most one requested "start ready parts" (see environment_requests)."""
        from . import environment_requests
        return environment_requests.perform(self)

    def _record_environment_secret_gate(self, attempt_id: str) -> None:
        """Persist a bounded controller-generated secret-scan proof for changed work."""
        rows = self.db.query(
            """SELECT a.base_sha,a.result_commit_sha,a.verification_json,w.worktree_path
                 FROM attempts a JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.attempt_id=?""", (attempt_id,),
        )
        if len(rows) != 1:
            raise ConductorError("environment secret gate has no exact candidate worktree")
        row = rows[0]
        try:
            verification = json.loads(row["verification_json"] or "null")
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment secret gate lacks verification evidence") from exc
        if not isinstance(verification, dict) or verification.get("status") != "VERIFIED":
            raise ConductorError("environment secret gate requires verified candidate evidence")
        changed = verification.get("changed_files")
        if not isinstance(changed, list) or not all(isinstance(path, str) and path for path in changed):
            raise ConductorError("environment secret gate changed-file evidence is malformed")
        diff = self.git.review_diff_bytes(Path(row["worktree_path"]), row["base_sha"], row["result_commit_sha"])
        try:
            findings = scan_candidate_diff(changed, diff.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise PolicyBlocked("environment secret gate cannot decode controller candidate diff") from exc
        if findings:
            rendered = ", ".join(f"{item.path}:{item.line}:{item.rule}" for item in findings)
            raise PolicyBlocked("environment secret gate found candidate findings: " + rendered)
        evidence = {"sha256": hashlib.sha256(diff).hexdigest(), "findings": []}
        if verification.get("secret_scan") == evidence:
            return
        verification["secret_scan"] = evidence
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE attempt_id=?", (json.dumps(verification, sort_keys=True), attempt_id))

    @staticmethod
    def _default_environment_review_runner(request: dict[str, Any]) -> dict[str, Any]:
        """Fail closed: Slice 6 never invents a network reviewer transport."""
        return {"decision": "ESCALATE", "summary": "no controller-owned deterministic review adapter", "findings": [], "rework_instructions": []}

    def _environment_review_adapter(self, request: dict[str, Any]) -> dict[str, Any]:
        """Use only the exact qualified reviewer and configured transport.

        Legacy schema 1.0 remains bounded loopback HTTP.  Schema 1.1 is not a
        transport here: it is routed only by the controller-owned lifecycle
        path in ``_review_environment_candidate`` after exact selection.
        """
        config = self.settings.environment_review_adapter
        if config.get("enabled") is not True:
            return self._default_environment_review_runner(request)
        connection: HTTPConnection | None = None
        try:
            selection = request["_selected_reviewer"]
            identity = selection["identity"]
            if request.get("reviewer") != identity:
                raise ValueError("review request and selected identity differ")
            if selection.get("identity_digest") != hashlib.sha256(canonical_json_bytes(identity)).hexdigest():
                raise ValueError("reviewer identity digest is invalid")
            persisted_request = {key: value for key, value in request.items() if key != "_selected_reviewer"}
            if len(canonical_json_bytes(persisted_request)) > self.MAX_ENVIRONMENT_REVIEW_REQUEST_BYTES:
                raise ValueError("review request exceeds bound")

            if config.get("schema_version") == "1.1":
                # Keeping this old callable fail-closed prevents a future
                # caller from restoring synchronous Codex subprocess review.
                raise ValueError("schema-1.1 reviewer requires lifecycle routing")

            deadline = self.environment_review_clock() + config["timeout_seconds"]

            def remaining() -> float:
                value = deadline - self.environment_review_clock()
                if value <= 0:
                    raise TimeoutError("environment review deadline expired")
                if connection is not None:
                    connection.timeout = value
                    sock = getattr(connection, "sock", None)
                    if sock is not None:
                        sock.settimeout(value)
                return value

            endpoint_id = identity["endpoint_id"]
            endpoint = self.settings.endpoint(endpoint_id)
            if endpoint_id != config["endpoint_id"]:
                raise ValueError("reviewer identity is not authorized")
            runtime_identity = identity["runtime_identity"]
            if (not isinstance(identity.get("capability_id"), str) or not identity["capability_id"]
                    or runtime_identity != endpoint.environment_identity()
                    or endpoint.model_identity != runtime_identity["model_identity"]
                    or endpoint.served_model_id != runtime_identity["served_model_id"]):
                raise ValueError("reviewer endpoint identity changed")
            parsed = urlparse(endpoint.url)
            host = parsed.hostname
            loopback = host in {"127.0.0.1", "::1"}
            policy = self.settings.inference_network_policy
            declared = (not loopback and policy is not None and parsed.scheme == "http"
                        and static_host_refusal(policy, host, parsed.scheme) is None)
            if (parsed.scheme != "http" or not (loopback or declared) or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.fragment):
                raise ValueError("reviewer endpoint is not approved")
            raw = canonical_json_bytes(local_review_payload(model=endpoint.served_model_id, request=persisted_request))
            if len(raw) > self.MAX_ENVIRONMENT_REVIEW_REQUEST_BYTES:
                raise ValueError("review request exceeds bound")
            # A declared private reviewer endpoint connects to a checked address (D-021); loopback keeps the unchanged connection.
            connection = (HTTPConnection(host, parsed.port or 80, timeout=remaining()) if loopback
                          else CheckedHTTPConnection(host, parsed.port or 80, policy=policy, timeout=remaining()))
            target = (parsed.path.rstrip("/") + "/v1/chat/completions") if parsed.path else "/v1/chat/completions"
            remaining()
            connection.request("POST", target, body=raw, headers={"Content-Type": "application/json", "Content-Length": str(len(raw))})
            remaining()
            response = connection.getresponse()
            remaining()
            if response.status != 200:
                raise ValueError("reviewer response status is unavailable")
            answer = response.read(self.MAX_ENVIRONMENT_REVIEW_RESPONSE_BYTES + 1)
            remaining()
            if len(answer) > self.MAX_ENVIRONMENT_REVIEW_RESPONSE_BYTES:
                raise ValueError("review response exceeds bound")
            parsed_review = parse_local_review_response(answer)
            return {"decision": parsed_review.decision, "summary": parsed_review.summary,
                    "findings": list(parsed_review.findings),
                    "rework_instructions": list(parsed_review.rework_instructions)}
        except Exception:
            return self._default_environment_review_runner(request)
        finally:
            if connection is not None:
                connection.close()

    def _environment_review_evidence(self, attempt_id: str) -> dict[str, Any]:
        """Return only controller-generated candidate, check, and secret proof."""
        rows = self.db.query(
            """SELECT a.base_sha,a.result_commit_sha,a.verification_json,w.worktree_path
                 FROM attempts a JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.attempt_id=?""", (attempt_id,))
        if len(rows) != 1:
            raise ConductorError("environment review has no exact candidate")
        row = rows[0]
        self._record_environment_secret_gate(attempt_id)
        try:
            verification = json.loads(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (attempt_id,))[0]["verification_json"])
        except (IndexError, TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment review has malformed verification evidence") from exc
        if (not isinstance(verification, dict) or verification.get("status") != "VERIFIED"
                or verification.get("candidate_sha") != row["result_commit_sha"]
                or not isinstance(verification.get("secret_scan"), dict)):
            raise ConductorError("environment review requires controller verification and secret evidence")
        changed, checks = verification.get("changed_files"), verification.get("checks")
        if (not isinstance(changed, list) or not changed or not isinstance(checks, list)
                or len(checks) > 32 or any(not isinstance(item, dict) or item.get("passed") is not True for item in checks)):
            raise ConductorError("environment review deterministic check evidence is invalid")
        diff = self.git.review_diff_bytes(Path(row["worktree_path"]), row["base_sha"], row["result_commit_sha"])
        if hashlib.sha256(diff).hexdigest() != verification["secret_scan"].get("sha256"):
            raise ConductorError("environment review diff does not match secret evidence")
        # B-X3: this preview may reach a cloud reviewer, so secrets are removed from the whole diff BEFORE it is cut (a secret that straddles the cut cannot survive as a fragment);
        # the digest and byte count still describe the exact diff the secret scan covered.
        try:
            shown = redact_text(diff.decode("utf-8")).encode("utf-8")
        except UnicodeDecodeError:
            shown = diff
        preview = shown[:self.MAX_REVIEW_DIFF_PREVIEW_BYTES]
        while preview:
            try:
                preview_text = preview.decode("utf-8")
                break
            except UnicodeDecodeError as exc:
                preview = preview[:exc.start]
        else:
            preview_text = ""
        return {"base_sha": row["base_sha"], "candidate_sha": row["result_commit_sha"],
                "changed_files": changed, "checks": checks, "secret_scan": verification["secret_scan"],
                "diff": {"sha256": hashlib.sha256(diff).hexdigest(), "byte_count": len(diff),
                         "preview": preview_text, "truncated": len(preview) < len(shown)}}

    _REVIEW_ROLES = frozenset({"review", "reviewer"})   # a Fleet endpoint may declare the older role name or the reviewer job's

    def _environment_reviewer_list(self, node: Any) -> tuple[dict[str, int], frozenset[str], agent_routing.Trace]:
        """The usable entries of the reviewer job list for this repository (Stage 17b.1, D-038): ``({endpoint id: list position}, tool models, trace)``.

        Each entry is checked as automated review checks it: qualified for the job, and for a cloud route allowed by the cloud decision read from durable state now.  Only the usable
        entries may review environment work; the Fleet selection below then applies its own, unchanged proofs to them."""
        routes = self.job_routes()
        try:
            entries = routes.entries("reviewer")
        except StructuredAgentError:
            entries = []
        trace = agent_routing.Trace("reviewer", agent_routing.list_digest(entries), len(entries))
        gate = routes.cloud_gate(node["repository_id"])
        endpoints: dict[str, int] = {}
        models: set[str] = set()
        trace.usable = {}   # type: ignore[attr-defined] - the usable entries by endpoint id (local) or "tool:<model>", to name the one that reviewed
        for entry in entries:
            refusal = (entry.ready(entry) if entry.ready is not None else None) or gate(entry)
            if refusal is not None:
                trace.skipped.append(agent_routing.SkippedEntry(entry.position, entry.connection_id, refusal[0], refusal[1]))
            elif entry.kind == LOCAL_MODEL:
                endpoints.setdefault(str(entry.connection.get("endpoint_id")), entry.position)
                trace.usable.setdefault(str(entry.connection.get("endpoint_id")), entry)   # type: ignore[attr-defined]
            elif entry.kind in TOOL_KINDS:
                models.add(str(entry.connection.get("model")))
                trace.usable.setdefault("tool:" + str(entry.connection.get("model")), entry)   # type: ignore[attr-defined]
            else:      # a hosted API has no Fleet qualification and is not the configured tool form: it does not review environment work (Stage 17b.2)
                trace.skipped.append(agent_routing.SkippedEntry(entry.position, entry.connection_id, "NOT_FOR_ENVIRONMENT_REVIEW",
                                                                "environment work is reviewed by Fleet-qualified local models and the configured agent tool, not by a hosted API"))
        return endpoints, frozenset(models), trace

    def _select_environment_reviewer(self, connection: Any, *, execution_id: str, node: Any,
                                     attempt_id: str, now: datetime, allowed: dict[str, int] | None = None, tool_models: frozenset[str] | None = None) -> dict[str, Any] | None:
        """Select one independent review capability (a review-eligible tier) from one DB snapshot.  ``allowed`` and ``tool_models`` restrict it to the usable entries of the reviewer
        job list (local models by endpoint, in list order; a configured tool form only for a listed tool model); ``None`` leaves it unrestricted (direct callers)."""
        routing = legacy_routing(self.settings)
        review_tiers = set(routing.review_tiers)
        binding = connection.execute("SELECT * FROM environment_attempt_bindings WHERE attempt_id=? AND execution_id=? AND node_id=?", (attempt_id, execution_id, node["node_id"])).fetchone()
        activation = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
        if binding is None or activation is None or activation["event_type"] != "ACTIVATED":
            return None
        try:
            activation_body = FleetLifecycle._activation_row_valid(activation)
            manifest_row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (activation["fleet_id"], activation["manifest_digest"])).fetchone()
            manifest = FleetManifest.from_object({"schema_version": manifest_row["schema_version"], "object_id": manifest_row["fleet_id"], "payload": json.loads(manifest_row["payload_json"]), "payload_sha256": manifest_row["payload_sha256"]}) if manifest_row else None
        except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError):
            return None
        if manifest is None:
            return None
        endpoints = {item["endpoint_id"]: item for item in manifest.envelope.payload["endpoints"]}
        qualifications = {item["qualification_id"]: item["payload_sha256"] for item in activation_body["qualification_snapshot"]}
        adapter = self.settings.environment_review_adapter
        if adapter.get("enabled") is True and adapter.get("schema_version") in {"1.1", "2.0"}:
            if tool_models is not None and str(adapter.get("model")) not in tool_models:
                return None   # the configured tool form reviews only while the reviewer list names a usable connection to that model
            endpoint = endpoints.get(adapter["endpoint_id"])
            if (not isinstance(endpoint, dict)
                    or endpoint.get("capability_id") != adapter["capability_id"]
                    or endpoint.get("url") != routing.reviewer_endpoint_url
                    or endpoint.get("provider") != routing.provider
                    or endpoint.get("model") != adapter["model"]
                    or not tier_in(endpoint.get("tier"), review_tiers)
                    or not self._REVIEW_ROLES & set(endpoint.get("roles", []))
                    or endpoint.get("tools") != list(routing.reviewer_tools)):
                return None
            records = []
            for qualification_id, digest in qualifications.items():
                record = _record_from_connection(connection, qualification_id, digest)
                if record is None:
                    continue
                q = record.envelope.payload
                if (q.get("capability_id") == endpoint["capability_id"]
                        and q.get("endpoint_id") == endpoint["endpoint_id"]
                        and q.get("provider") == endpoint["provider"]
                        and q.get("model") == endpoint["model"]
                        and q.get("build") == endpoint["build"]
                        and q.get("catalog_digest") == endpoint["catalog_digest"]
                        and q.get("config_digest") == endpoint["config_digest"]
                        and q.get("harness_digest") == endpoint["harness_digest"]
                        and q.get("resource_profile") == endpoint["resource_profile"]
                        and tier_in(q.get("tier"), review_tiers)
                        and self._REVIEW_ROLES & set(q.get("roles", []))
                        and _record_usable_on_connection(connection, record, manifest, now)):
                    records.append(record)
            if not records:
                return None
            runtime_identity = {
                "endpoint_id": endpoint["endpoint_id"], "provider": endpoint["provider"],
                "build": endpoint["build"], "catalog_digest": endpoint["catalog_digest"],
                "config_digest": endpoint["config_digest"], "harness": routing.harness,
                "harness_digest": endpoint["harness_digest"],
                "resource_profile": endpoint["resource_profile"],
                "model_identity": endpoint["provider"] + "/" + endpoint["model"],
                "served_model_id": endpoint["model"],
            }
            identity_body = {
                "capability_id": endpoint["capability_id"],
                "endpoint_id": endpoint["endpoint_id"],
                "runtime_identity": runtime_identity,
            }
            digest = hashlib.sha256(canonical_json_bytes(identity_body)).hexdigest()
            if digest == binding["executor_identity_digest"] or not self._reviewer_model_independent(binding, runtime_identity):
                return None
            record = sorted(records, key=lambda value: value.envelope.object_id)[0]
            return {
                "capability_id": endpoint["capability_id"], "endpoint_id": endpoint["endpoint_id"],
                "identity": identity_body, "identity_digest": digest,
                "qualification_id": record.envelope.object_id,
                "qualification_digest": record.digest, "fleet_id": activation["fleet_id"],
                "manifest_digest": activation["manifest_digest"],
                "activation_event_id": activation["event_id"],
                "activation_event_digest": activation["payload_sha256"],
                "activation_epoch": activation["sequence_id"],
                "expires_at": record.envelope.payload["expires_at"],
                "qualification_config_digest": record.envelope.payload["config_digest"], "cost_rank": 0,
            }
        candidates: list[dict[str, Any]] = []
        for configured in self.settings.inference_endpoints:
            if allowed is not None and configured.endpoint_id not in allowed:
                continue
            if not self._REVIEW_ROLES & set(configured.model_roles) or not tier_in(configured.capability_tier, review_tiers):
                continue
            endpoint = endpoints.get(configured.endpoint_id)
            if endpoint is None or not tier_in(endpoint.get("tier"), review_tiers) or not self._REVIEW_ROLES & set(endpoint.get("roles", [])) or "acp" not in endpoint.get("tools", []):
                continue
            identity = configured.environment_identity()
            if (configured.model_identity != str(endpoint.get("provider")) + "/" + str(endpoint.get("model"))
                    or endpoint.get("provider") != configured.provider or endpoint.get("model") != configured.served_model_id
                    or endpoint.get("provider") != identity["provider"] or endpoint.get("model") != configured.served_model_id
                    or endpoint.get("build") != identity["build"] or endpoint.get("catalog_digest") != identity["catalog_digest"]
                    or endpoint.get("config_digest") != identity["config_digest"] or endpoint.get("harness_digest") != identity["harness_digest"]
                    or endpoint.get("resource_profile") != identity["resource_profile"]):
                continue
            capability_id = dispatch_capability_id(self.settings, configured.endpoint_id)
            health = _capability_row(connection, capability_id)
            if _health_projection(health, configured, now) is None or not tier_in(health["capability_tier"], review_tiers):
                continue
            records = []
            for qualification_id, digest in qualifications.items():
                record = _record_from_connection(connection, qualification_id, digest)
                if record is None:
                    continue
                q = record.envelope.payload
                if (q.get("capability_id") == endpoint.get("capability_id") and q.get("endpoint_id") == endpoint.get("endpoint_id")
                        and q.get("provider") == endpoint.get("provider") and q.get("model") == endpoint.get("model") and q.get("build") == endpoint.get("build")
                        and q.get("catalog_digest") == endpoint.get("catalog_digest") and q.get("config_digest") == endpoint.get("config_digest")
                        and q.get("harness_digest") == endpoint.get("harness_digest") and q.get("resource_profile") == endpoint.get("resource_profile")
                        and tier_in(q.get("tier"), review_tiers) and self._REVIEW_ROLES & set(q.get("roles", []))
                        and _record_usable_on_connection(connection, record, manifest, now)):
                    records.append(record)
            if not records:
                continue
            identity_body = {"capability_id": endpoint["capability_id"], "endpoint_id": configured.endpoint_id, "runtime_identity": identity}
            digest = hashlib.sha256(canonical_json_bytes(identity_body)).hexdigest()
            if digest == binding["executor_identity_digest"] or not self._reviewer_model_independent(binding, identity):
                continue
            record = sorted(records, key=lambda value: value.envelope.object_id)[0]
            candidates.append({"capability_id": endpoint["capability_id"], "endpoint_id": configured.endpoint_id,
                               "identity": identity_body, "identity_digest": digest, "qualification_id": record.envelope.object_id,
                               "qualification_digest": record.digest, "fleet_id": activation["fleet_id"], "manifest_digest": activation["manifest_digest"],
                               "activation_event_id": activation["event_id"], "activation_event_digest": activation["payload_sha256"],
                               "activation_epoch": activation["sequence_id"],
                               "expires_at": record.envelope.payload["expires_at"],
                               "qualification_config_digest": record.envelope.payload["config_digest"], "cost_rank": configured.cost_rank,
                               "list_position": None if allowed is None else allowed.get(configured.endpoint_id)})
        if not candidates:
            return None
        if allowed is not None:   # the reviewer list's own order decides, not cost
            return min(candidates, key=lambda item: (item["list_position"], item["capability_id"], item["qualification_id"]))
        return min(candidates, key=lambda item: (item["cost_rank"], item["capability_id"], item["qualification_id"]))

    @staticmethod
    def _reviewer_model_independent(binding: Any, reviewer_runtime_identity: dict[str, Any]) -> bool:
        """Independence is about the model, never the endpoint: the same provider and served model behind a
        second endpoint ID is not an independent reviewer.  Unknown fields fail closed.  (Endpoint catalog digests
        describe an endpoint's model listing, not the model, so they are not compared on this route.)"""
        try:
            executor_identity = json.loads(binding["executor_identity_json"])
            if executor_identity.get("kind") == "QUALIFICATION_FIXTURE_GENERATOR" and "runtime_identity" not in executor_identity:
                return True  # a controller fixture generator is not a model, so any qualified reviewer is independent of it
            executor_runtime = executor_identity["runtime_identity"]
            executor = ModelFacts(executor_runtime.get("provider"), executor_runtime.get("served_model_id"))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, AttributeError):
            return False
        reviewer = ModelFacts(reviewer_runtime_identity.get("provider"), reviewer_runtime_identity.get("served_model_id"))
        return check_model_independence(executor, reviewer)[0]

    def _stop_environment_for_human(self, execution_id: str, node: Any, attempt_id: str, *, actor: str, reason: str) -> None:
        with self.db.transaction() as connection:
            self._stop_environment_for_human_on(connection, execution_id, node, attempt_id, actor=actor, reason=reason)

    def _stop_environment_for_human_on(self, connection: Any, execution_id: str, node: Any, attempt_id: str, *, actor: str, reason: str) -> None:
        """The stop for a person, on the caller's transaction (RC-E2: the lost-machine stall writes it together with the stall)."""
        task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
        if task is not None and task["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
            validate_transition(task["state"], TaskState.HUMAN_APPROVAL_REQUIRED)
            connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, utc_now(), node["task_id"]))
        exists = connection.execute("SELECT 1 FROM environment_execution_events WHERE execution_id=? AND attempt_id=? AND event_type='HUMAN_APPROVAL_REQUIRED'", (execution_id, attempt_id)).fetchone()
        if not exists:
            self._append_environment_event(connection, execution_id=execution_id, event_type="HUMAN_APPROVAL_REQUIRED", node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id, actor=actor, reason=reason)

    @staticmethod
    def _reviewer_qualification_binding(reviewer: dict[str, Any]) -> dict[str, Any]:
        names = ("fleet_id", "manifest_digest", "capability_id", "activation_event_id",
                 "activation_event_digest", "activation_epoch", "qualification_id",
                 "qualification_digest", "expires_at", "qualification_config_digest")
        if any(name not in reviewer for name in names):
            raise ConfigurationError(f"qualified {legacy_routing().label} reviewer selection is incomplete")
        return {name: reviewer[name] for name in names}

    def _reviewer_execution_projection(self) -> dict[str, Any]:
        """Detach the exact mutable schema-1.1 settings used by a bundle.

        This deliberately reads only controller configuration; executable
        inspection belongs before intent and is never repeated in a writer
        transaction.
        """
        config = self.settings.environment_review_adapter
        names = ("enabled", "schema_version", "transport", "capability_id", "endpoint_id",
                 "executable", "model", "reasoning_effort", "timeout_seconds")
        if not isinstance(config, dict) or set(config) != set(names):
            raise ConfigurationError(f"qualified {legacy_routing().label} reviewer execution configuration is invalid")
        return json.loads(canonical_json_bytes({name: config[name] for name in names}).decode("utf-8"))

    def _qualified_reviewer_profile(self, reviewer: dict[str, Any]) -> tuple[AssistantAdapterProfile, InspectedExecutableIdentity]:
        """Build the sole schema-1.1 reviewer envelope from one selection."""
        config = self.settings.environment_review_adapter
        routing = legacy_routing(self.settings)
        label = routing.label
        identity = reviewer.get("identity")
        if (config.get("enabled") is not True or config.get("schema_version") not in {"1.1", "2.0"}
                or config.get("transport") != routing.reviewer_transport
                or config.get("reasoning_effort") != routing.reviewer_reasoning_effort
                or not isinstance(identity, dict)
                or reviewer.get("identity_digest") != hashlib.sha256(canonical_json_bytes(identity)).hexdigest()
                or identity.get("capability_id") != config.get("capability_id")
                or identity.get("endpoint_id") != config.get("endpoint_id")):
            raise ConfigurationError(f"qualified {label} reviewer selection is invalid")
        runtime = identity.get("runtime_identity")
        if (not isinstance(runtime, dict) or runtime.get("provider") != routing.provider
                or runtime.get("model_identity") != routing.reviewer_model_identity_prefix + str(config.get("model"))
                or runtime.get("served_model_id") != config.get("model")
                or runtime.get("harness") != routing.harness):
            raise ConfigurationError(f"qualified {label} reviewer identity is invalid")
        observed = self.environment_reviewer_identity_inspector(config["executable"])
        inspected = InspectedExecutableIdentity(
            observed["executable_path"], observed["harness_digest"], observed["build"],
        )
        if (inspected.build != runtime.get("build")
                or inspected.executable_digest != runtime.get("harness_digest")):
            raise ConfigurationError(f"qualified {label} reviewer executable changed")
        binding = self._reviewer_qualification_binding(reviewer)
        limits = {"timeout_seconds": config["timeout_seconds"], "input_bytes": 32_768,
                  "output_bytes": 65_536, "stderr_bytes": 65_536, "max_concurrency": 1}
        supervisor_type = environment_reviewer_supervisor_type(config["schema_version"])
        configuration = supervisor_type.configuration_object(
            inspected.executable_path, inspected.executable_digest, inspected.build,
            config["model"], config["timeout_seconds"], binding, identity,
        )
        payload = {
            "adapter_id": supervisor_type.adapter_id, "adapter_kind": routing.adapter_kind,
            "adapter_protocol": ASSISTANT_PROTOCOL, "executable": inspected.executable_path,
            "endpoint_binding": None, "provider": routing.provider, "model": config["model"],
            "build": inspected.build, "harness_digest": inspected.executable_digest,
            "configuration_digest": payload_sha256(configuration), "roles": ["reviewer"],
            "capabilities": {"structured_output": True, "tools_disabled": True,
                             "read_only": True, "cancellation": True, "offline": False,
                             "usage_reporting": False}, "limits": limits,
            "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None,
            "qualification_binding": binding,
        }
        return AssistantAdapterProfile.from_object({
            "schema_version": "1.0", "object_id": supervisor_type.adapter_id,
            "payload": payload, "payload_sha256": payload_sha256(payload),
        }), inspected

    def _qualified_reviewer_bundle(self, reviewer: dict[str, Any]) -> tuple[AssistantAdapterProfile, AssistantInvocationRunner]:
        profile, inspected = self._qualified_reviewer_profile(reviewer)
        cached = self._environment_reviewer_bundles.get(profile.digest)
        if cached is not None:
            return cached[0], cached[3]
        # Schema-28 stores one immutable canonical payload for this fixed
        # adapter ID.  A changed profile cannot be rotated in place or be
        # reconstructed from mutable settings; fail closed before creating a
        # second lifecycle/runtime and retain any historical recovery bundle.
        persisted = self.db.query(
            "SELECT payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=?",
            (profile.envelope.object_id,),
        )
        if persisted and persisted[0]["payload_sha256"] != profile.digest:
            raise ConfigurationError(f"qualified {legacy_routing(self.settings).label} reviewer profile rotation requires a schema amendment")
        cancellation = self.environment_reviewer_cancellation_factory(self.db)
        supervisor_factory = (environment_reviewer_supervisor_type("2.0")
                              if self.settings.environment_review_adapter.get("schema_version") == "2.0"
                              else self.environment_reviewer_supervisor_factory)

        def build(authority: Any) -> Any:
            return supervisor_factory(
                profile, inspected, authority, reviewer_identity=reviewer["identity"],
                **self.environment_reviewer_supervisor_kwargs,
            )

        lifecycle = self.environment_reviewer_lifecycle_factory(
            cancellation, build, wall_clock=utc_now, monotonic=time.monotonic,
            id_factory=lambda: uuid.uuid4().hex,
            restart_identity_reader=read_restart_process_identity,
            signal_sender=os.kill, waiter=time.sleep,
        )
        registry = AdapterRegistry((lifecycle.supervisor,))
        runner = AssistantInvocationRunner(
            AdapterEvidenceLedger(self.db), registry=registry,
            implementation=lifecycle.supervisor, lifecycle=lifecycle,
        )
        self._environment_reviewer_bundles[profile.digest] = (profile, lifecycle, registry, runner)
        return profile, runner

    @staticmethod
    def _qualified_reviewer_intent(profile: AssistantAdapterProfile, request: dict[str, Any], reviewer: dict[str, Any], node: Any) -> dict[str, Any]:
        request_digest = hashlib.sha256(canonical_json_bytes(request)).hexdigest()
        evidence_digest = hashlib.sha256(canonical_json_bytes(request["evidence"])).hexdigest()
        seed = hashlib.sha256(canonical_json_bytes({
            "attempt_id": request["attempt_id"], "request_digest": request_digest,
            "reviewer_identity_digest": reviewer["identity_digest"],
        })).hexdigest()
        p = profile.envelope.payload
        return {
            "invocation_id": "environment-reviewer-" + seed,
            "adapter_id": profile.envelope.object_id, "adapter_digest": profile.digest,
            "invocation_kind": "REVIEWER", "role": "reviewer",
            "repository_id": "repo-" + payload_sha256({"repository_id": node["repository_id"]}),
            "base_sha": request["evidence"]["base_sha"],
            "candidate_sha": request["evidence"]["candidate_sha"], "evidence_digest": evidence_digest,
            "provider": p["provider"], "model": p["model"], "build": p["build"],
            "harness_digest": p["harness_digest"], "configuration_digest": p["configuration_digest"],
            "credential_profile_id": None,
            "effective_limits_digest": payload_sha256({"limits": dict(p["limits"])}),
            "session_id": "review-session-" + seed, "instance_id": "review-instance-" + seed,
            "request_digest": request_digest,
            "response_schema_digest": payload_sha256(environment_reviewer_supervisor_type(
                "2.0" if profile.envelope.object_id == legacy_routing().reviewer_v2_adapter_id else "1.1").configuration_object(
                p["executable"], p["harness_digest"], p["build"], p["model"],
                p["limits"]["timeout_seconds"], p["qualification_binding"], reviewer["identity"],
            )["response_schema"]),
            "fallback_chain_digest": payload_sha256(legacy_routing().reviewer_fallback_chain_digest_input()),
            "fallback_from_invocation_id": None, "offline_policy": "ONLINE",
            "idempotency_key": "environment-reviewer-" + seed,
        }

    def _review_environment_candidate(self, execution_id: str, node: Any, attempt_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        untrusted = self._attempt_trust_refusal(attempt_id)  # D-013: a qualification revoked since dispatch skips review and stops at a human
        if untrusted is not None:
            self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                             reason=f"{untrusted}: the capability's qualification no longer holds, so automated review is skipped and a human must review this work")
            return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "UNQUALIFIED_CAPABILITY"}
        evidence = self._environment_review_evidence(attempt_id)
        allowed, tool_models, list_trace = self._environment_reviewer_list(node)
        if not allowed and not tool_models:
            ended = agent_routing.NoRoute("reviewer", list_trace, entered_empty=not list_trace.entries)
            self.job_routes().record_evidence(list_trace, "ENVIRONMENT_REVIEW", attempt_id, node["repository_id"])
            self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor, reason=str(ended))
            return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "NO_REVIEWER_ON_THE_LIST"}
        with self.db.transaction(immediate=False) as connection:
            reviewer = self._select_environment_reviewer(connection, execution_id=execution_id, node=node, attempt_id=attempt_id, now=datetime.now(UTC),
                                                         allowed=allowed, tool_models=tool_models)
        if reviewer is None:
            self.job_routes().record_evidence(list_trace, "ENVIRONMENT_REVIEW", attempt_id, node["repository_id"])
            self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor, reason="independent qualified review capability is unavailable")
            return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "NO_INDEPENDENT_QUALIFIED_REVIEWER"}
        usable = getattr(list_trace, "usable", {})
        list_trace.used = usable.get(str(reviewer.get("endpoint_id"))) or next((item for key, item in usable.items() if key.startswith("tool:")), None)
        self.job_routes().record_evidence(list_trace, "ENVIRONMENT_REVIEW", attempt_id, node["repository_id"])
        request = {"schema_version": "1.0", "execution_id": execution_id, "node_id": node["node_id"], "task_id": node["task_id"], "attempt_id": attempt_id, "reviewer": reviewer["identity"], "evidence": evidence}
        if self.settings.environment_review_adapter.get("schema_version") in {"1.1", "2.0"}:
            # This is the only schema-1.1 production route.  It creates the
            # durable profile/intent/STARTED record before the supervisor may
            # spawn, and it never substitutes another reviewer on failure.
            # Stage 17a.3 (D-027): the qualified reviewer is an agent command-line tool, which is a cloud connection, so it is used only when cloud connections
            # are on, the air-gapped lock is off and this repository is granted, read from durable state now.  Otherwise nothing is inspected or started and a
            # person reviews (never a self-review, never a silent skip).
            cloud = CloudAccess(self.db).decision(node["repository_id"])
            if not cloud.allowed:
                self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                                 reason=f"{cloud.words}; the qualified reviewer needs a cloud connection, so a person must review this work")
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "CLOUD_NOT_ALLOWED"}
            try:
                execution_projection = self._reviewer_execution_projection()
                profile, runner = self._qualified_reviewer_bundle(reviewer)
                # The selected snapshot is deliberately re-read immediately
                # before durable intent/STARTED.  Profile construction may
                # inspect a local executable but never grants stale Fleet or
                # qualification authority to a later invocation.
                with self.db.transaction(immediate=False) as connection:
                    current = self._select_environment_reviewer(
                        connection, execution_id=execution_id, node=node,
                        attempt_id=attempt_id, now=datetime.now(UTC), allowed=allowed, tool_models=tool_models,
                    )
                authority_fields = ("capability_id", "endpoint_id", "identity_digest",
                                    "qualification_id", "qualification_digest", "fleet_id",
                                    "manifest_digest", "activation_event_id",
                                    "activation_event_digest", "activation_epoch", "expires_at",
                                    "qualification_config_digest")
                if (current is None or any(current[name] != reviewer[name] for name in authority_fields)
                        or current["identity"] != reviewer["identity"]):
                    self._stop_environment_for_human(
                        execution_id, node, attempt_id, actor=actor,
                        reason="review authority changed before durable reviewer intent",
                    )
                    return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEW_AUTHORITY_CHANGED"}
                if self._reviewer_execution_projection() != execution_projection:
                    self._stop_environment_for_human(
                        execution_id, node, attempt_id, actor=actor,
                        reason="reviewer execution configuration changed before durable intent",
                    )
                    return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEWER_CONFIGURATION_CHANGED"}
                fresh = CloudAccess(self.db).decision(node["repository_id"])   # read again immediately before the start: turned off since the first look means no new cloud call
                if not fresh.allowed:
                    self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                                     reason=f"{fresh.words}; the qualified reviewer needs a cloud connection, so a person must review this work")
                    return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "CLOUD_NOT_ALLOWED"}
                result = runner.run(
                    profile=profile,
                    intent=self._qualified_reviewer_intent(profile, request, reviewer, node),
                    request=request, actor=actor, reason=reason,
                )
            except Exception:
                self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                                 reason=f"qualified {legacy_routing().label} reviewer runtime is unavailable")
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEWER_RUNTIME_UNAVAILABLE"}
            if not isinstance(result, PendingAssistantInvocation):
                self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                                 reason=f"qualified {legacy_routing().label} reviewer did not produce a pending result")
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEWER_RUNTIME_FAILURE"}
            try:
                if self.settings.environment_review_adapter.get("schema_version") == "2.0":
                    names = ("response_version", "decision", "summary", "findings", "rework_instructions",
                             "semantic_findings", "semantic_actions")
                    detached_output = {
                        "response_version": result.output["response_version"],
                        "decision": result.output["decision"], "summary": result.output["summary"],
                        "findings": list(result.output["findings"]),
                        "rework_instructions": list(result.output["rework_instructions"]),
                        "semantic_findings": [dict(item) for item in result.output["semantic_findings"]],
                        "semantic_actions": [dict(item) for item in result.output["semantic_actions"]],
                    }
                    parsed = validate_qualified_review_response(detached_output, evidence)
                    output = {"response_version": parsed.response_version, "decision": parsed.decision,
                              "summary": parsed.summary, "findings": list(parsed.findings),
                              "rework_instructions": list(parsed.rework_instructions),
                              "semantic_findings": list(parsed.semantic_findings),
                              "semantic_actions": list(parsed.semantic_actions)}
                else:
                    detached_output = {
                        "decision": result.output["decision"], "summary": result.output["summary"],
                        "findings": list(result.output["findings"]),
                        "rework_instructions": list(result.output["rework_instructions"]),
                    }
                    parsed = validate_review_response(detached_output)
                    output = {"decision": parsed.decision, "summary": parsed.summary,
                              "findings": list(parsed.findings),
                              "rework_instructions": list(parsed.rework_instructions)}
            except (StructuredAgentError, ConfigurationError, TypeError, ValueError):
                # The supervisor is strict, but a second controller boundary
                # ensures only the reviewed four-field output reaches domain
                # persistence.  The pending assistant result remains durable.
                with self.db.transaction() as connection:
                    runner.finalize_failure(result, failure_class="VALIDATION_FAILURE", actor=actor,
                                            reason="qualified reviewer output rejected", connection=connection)
                self._stop_environment_for_human(execution_id, node, attempt_id, actor=actor,
                                                 reason=f"qualified {legacy_routing().label} reviewer output is invalid")
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEWER_OUTPUT_INVALID"}
            return self._persist_environment_review(
                execution_id, node, attempt_id, request, evidence, output, reviewer,
                actor=actor, reason=reason, pending=result, runner=runner,
                execution_projection=execution_projection,
            )
        transport_request = {**request, "_selected_reviewer": reviewer}
        try:
            parsed = validate_review_response(self.environment_review_runner(transport_request))
            output = {"decision": parsed.decision, "summary": parsed.summary,
                      "findings": list(parsed.findings),
                      "rework_instructions": list(parsed.rework_instructions)}
        except (StructuredAgentError, ConfigurationError, TypeError, ValueError):
            # No untrusted reviewer output can be normalized into a PASS.
            # The existing persistence path binds this fail-closed decision to
            # the exact reviewer selected above.
            output = self._default_environment_review_runner(request)
        return self._persist_environment_review(execution_id, node, attempt_id, request, evidence, output, reviewer, actor=actor, reason=reason)

    def _persist_environment_review(self, execution_id: str, node: Any, attempt_id: str, request: dict[str, Any], evidence: dict[str, Any], output: dict[str, Any], reviewer: dict[str, Any], *, actor: str, reason: str, pending: PendingAssistantInvocation | None = None, runner: AssistantInvocationRunner | None = None, execution_projection: dict[str, Any] | None = None) -> dict[str, Any]:
        """Atomically bind a fake-review outcome to freshly revalidated authority."""
        request_digest = hashlib.sha256(canonical_json_bytes(request)).hexdigest()
        output_digest = hashlib.sha256(canonical_json_bytes(output)).hexdigest()
        evidence_digest = hashlib.sha256(canonical_json_bytes(evidence)).hexdigest()
        with self.db.transaction() as connection:
            existing = connection.execute("SELECT * FROM environment_review_invocations WHERE attempt_id=?", (attempt_id,)).fetchone()
            if existing is not None:
                exhausted = connection.execute(
                    """SELECT 1 FROM environment_execution_events WHERE execution_id=? AND node_id=?
                         AND task_id=? AND attempt_id=? AND event_type='REPAIR_EXHAUSTED'""",
                    (execution_id, node["node_id"], node["task_id"], attempt_id),
                ).fetchone()
                if exhausted:
                    return {"outcome": "HUMAN_REVIEW_REQUIRED", "repair": "EXHAUSTED", "human_stop": True, "idempotent_replay": True}
                return {"outcome": {"PASSED": "PASS", "FAILED": "REWORK_QUEUED", "HUMAN_APPROVAL_REQUIRED": "HUMAN_REVIEW_REQUIRED"}[existing["decision"]], "idempotent_replay": True}
            current = self._select_environment_reviewer(connection, execution_id=execution_id, node=node, attempt_id=attempt_id, now=datetime.now(UTC))
            authority_changed = (current is None or any(current[key] != reviewer[key] for key in (
                    "capability_id", "endpoint_id", "identity_digest", "qualification_id",
                    "qualification_digest", "fleet_id", "manifest_digest", "activation_event_id",
                    "activation_event_digest", "activation_epoch", "expires_at",
                    "qualification_config_digest"))
                    or (current is not None and current["identity"] != reviewer["identity"]))
            execution_changed = (execution_projection is not None
                                 and self._reviewer_execution_projection() != execution_projection)
            if authority_changed or execution_changed:
                # The adapter result is not durable until the exact review
                # authority is still current under the writer snapshot.
                task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
                if task is not None and task["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
                    validate_transition(task["state"], TaskState.HUMAN_APPROVAL_REQUIRED)
                    connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, utc_now(), node["task_id"]))
                self._append_environment_event(
                    connection, execution_id=execution_id, event_type="HUMAN_APPROVAL_REQUIRED",
                    node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id,
                    actor=actor, reason=("reviewer execution configuration changed before acceptance"
                                        if execution_changed else "review authority changed before immutable invocation binding"),
                )
                if pending is not None:
                    if runner is None:
                        raise ConfigurationError("qualified reviewer finalizer is unavailable")
                    runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor=actor,
                                            reason="review authority changed before acceptance", connection=connection)
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": (
                    "REVIEWER_CONFIGURATION_CHANGED" if execution_changed else "REVIEW_AUTHORITY_CHANGED")}
            binding = connection.execute("SELECT executor_identity_digest FROM environment_attempt_bindings WHERE attempt_id=?", (attempt_id,)).fetchone()
            if binding is None or binding["executor_identity_digest"] == reviewer["identity_digest"]:
                raise ConductorError("environment reviewer identity is not independent")
            if pending is not None:
                if runner is None:
                    raise ConfigurationError("qualified reviewer finalizer is unavailable")
                terminal = runner.finalize_success(
                    pending, actor=actor, reason="qualified environment review accepted", connection=connection,
                )
                # A pre-existing failed/canceled/unknown terminal wins
                # arbitration.  Its output cannot become a domain decision.
                if (terminal.invocation_id != pending.invocation_id
                        or terminal.event_type != "SUCCEEDED"
                        or terminal.output_digest != pending.output_digest):
                    task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
                    if task is not None and task["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
                        validate_transition(task["state"], TaskState.HUMAN_APPROVAL_REQUIRED)
                        connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, utc_now(), node["task_id"]))
                    self._append_environment_event(
                        connection, execution_id=execution_id, event_type="HUMAN_APPROVAL_REQUIRED",
                        node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id,
                        actor=actor, reason="qualified reviewer terminal lost arbitration",
                    )
                    return {"outcome": "HUMAN_REVIEW_REQUIRED", "reason": "REVIEWER_TERMINAL_LOST"}
            decision = {"PASS": "PASSED", "REWORK": "FAILED", "ESCALATE": "HUMAN_APPROVAL_REQUIRED"}[output["decision"]]
            invocation_id = new_id("environment-review")
            payload = {"invocation_id": invocation_id, "execution_id": execution_id, "node_id": node["node_id"], "task_id": node["task_id"], "attempt_id": attempt_id,
                       "request_digest": request_digest, "output_digest": output_digest, "evidence_digest": evidence_digest, "decision": decision,
                       "executor_identity_digest": binding["executor_identity_digest"], "reviewer_identity_digest": reviewer["identity_digest"],
                       "fleet_id": reviewer["fleet_id"], "manifest_digest": reviewer["manifest_digest"], "capability_id": reviewer["capability_id"],
                       "activation_event_id": reviewer["activation_event_id"], "activation_event_digest": reviewer["activation_event_digest"], "activation_epoch": reviewer["activation_epoch"],
                       "qualification_id": reviewer["qualification_id"], "qualification_digest": reviewer["qualification_digest"],
                       "request": request, "output": output, "evidence": evidence}
            payload_digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            now = utc_now()
            connection.execute("""INSERT INTO environment_review_invocations(payload_sha256,payload_json,invocation_id,execution_id,node_id,task_id,attempt_id,request_digest,output_digest,evidence_digest,decision,executor_identity_digest,reviewer_identity_digest,fleet_id,manifest_digest,capability_id,activation_event_id,activation_event_digest,activation_epoch,qualification_id,qualification_digest,started_at,completed_at,failure_class) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                               (payload_digest, canonical_json_bytes(payload).decode(), invocation_id, execution_id, node["node_id"], node["task_id"], attempt_id, request_digest, output_digest, evidence_digest, decision, binding["executor_identity_digest"], reviewer["identity_digest"], reviewer["fleet_id"], reviewer["manifest_digest"], reviewer["capability_id"], reviewer["activation_event_id"], reviewer["activation_event_digest"], reviewer["activation_epoch"], reviewer["qualification_id"], reviewer["qualification_digest"], now, now, None if decision == "PASSED" else "REVIEW_" + output["decision"]))
            if decision == "PASSED":
                self._append_environment_event(connection, execution_id=execution_id, event_type="REVIEW_PASSED", node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id, actor=actor, reason="independent qualified environment review passed")
                return {"outcome": "PASS", "invocation_id": invocation_id}
            if decision == "FAILED":
                # The review output is immutable in the invocation row; the
                # replacement packet receives only its bounded concrete text.
                task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
                if task is None:
                    raise ConductorError("environment review task is unavailable")
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.REWORK, utc_now(), node["task_id"]))
                rework_audit_id = self.db.audit(
                    connection, actor="controller", event_type="TASK_STATE_CHANGED",
                    reason="independent environment reviewer requested bounded rework",
                    controller_version=__version__, policy_version=self.policy.version,
                    repository_id=task["repository_id"], task_id=node["task_id"], attempt_id=attempt_id,
                    details={"from": task["state"], "to": TaskState.REWORK},
                )
                self._append_presentation_event(
                    connection, category="FAILURE", condition="FAILED_CHECK", source_kind="TASK_STATE",
                    source_id=str(rework_audit_id), repository_id=task["repository_id"], task_id=node["task_id"],
                    attempt_id=attempt_id,
                )
            else:
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, utc_now(), node["task_id"]))
                self._append_environment_event(connection, execution_id=execution_id, event_type="HUMAN_APPROVAL_REQUIRED", node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id, actor=actor, reason="independent environment reviewer escalated")
                return {"outcome": "HUMAN_REVIEW_REQUIRED", "invocation_id": invocation_id}
        repair = self._handle_environment_failure(execution_id, node, attempt_id, actor=actor, reason=reason, failure_class="REVIEW_REWORK", feedback={"kind": "review_rework", "instructions": output["rework_instructions"]})
        return {"outcome": "REWORK_QUEUED" if repair["replacement_queued"] else "HUMAN_REVIEW_REQUIRED", **repair}

    def _handle_environment_failure(self, execution_id: str, node: Any, attempt_id: str, *, actor: str, reason: str, failure_class: str, feedback: dict[str, Any]) -> dict[str, Any]:
        """Use exactly one node-wide repair grant; never call generic retry."""
        bounded = canonical_json_bytes(feedback)
        if len(bounded) > 8192:
            raise ConductorError("environment repair feedback exceeds immutable bound")
        digest = hashlib.sha256(bounded).hexdigest()
        with self.db.transaction() as connection:
            previous = connection.execute("SELECT * FROM environment_execution_events WHERE execution_id=? AND node_id=? AND event_type='REPAIR_GRANTED'", (execution_id, node["node_id"])).fetchone()
            task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
            if previous is None:
                self._append_environment_event(connection, execution_id=execution_id, event_type="REPAIR_GRANTED", node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id, actor=actor, reason="one total environment repair granted: " + failure_class, artifact_evidence_digest=digest)
                if task is not None and task["state"] != TaskState.QUEUED:
                    validate_transition(task["state"], TaskState.QUEUED)
                    connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.QUEUED, utc_now(), node["task_id"]))
                return {"replacement_queued": True, "repair": "GRANTED", "repair_feedback_digest": digest}
            exhausted = connection.execute("SELECT 1 FROM environment_execution_events WHERE execution_id=? AND node_id=? AND attempt_id=? AND event_type='REPAIR_EXHAUSTED'", (execution_id, node["node_id"], attempt_id)).fetchone()
            if not exhausted:
                self._append_environment_event(connection, execution_id=execution_id, event_type="REPAIR_EXHAUSTED", node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id, actor=actor, reason="environment total repair grant exhausted: " + failure_class, artifact_evidence_digest=digest)
            if task is not None and task["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
                validate_transition(task["state"], TaskState.HUMAN_APPROVAL_REQUIRED)
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.HUMAN_APPROVAL_REQUIRED, utc_now(), node["task_id"]))
            return {"replacement_queued": False, "repair": "EXHAUSTED", "repair_feedback_digest": digest}

    def _environment_immutable_required_checks(self, attempt_id: str, worktree: Path) -> list[str | CatalogCheck]:
        """Reconstruct and policy-check one bound node's snapshotted argv, as catalog checks so the program is inspected immediately before each spawn.

        Each spec check ``<member>/<name>`` is the catalog check ``<node repository id>/<name>`` (P8-04 R7-3); the live catalog entry must still bind to that
        repository (15.3) and run the snapshotted argv, otherwise the run is refused."""
        rows = self.db.query(
            """SELECT e.payload_json execution_json,n.payload_json node_json
                 FROM environment_attempt_bindings b
                 JOIN environment_executions e ON e.execution_id=b.execution_id
                 JOIN environment_execution_nodes n ON n.execution_id=b.execution_id AND n.node_id=b.node_id AND n.task_id=b.task_id
                WHERE b.attempt_id=?""", (attempt_id,),
        )
        if len(rows) != 1:
            raise ConductorError("environment attempt has no exact immutable check snapshot")
        try:
            execution = json.loads(rows[0]["execution_json"])
            node_body = json.loads(rows[0]["node_json"])
            node = node_body["node"]
            repository_id = node_body["repository_id"]
            catalog = execution["check_catalog"]
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("environment immutable check snapshot is malformed") from exc
        if not isinstance(catalog, list) or not isinstance(node, dict) or not isinstance(node.get("checks"), list):
            raise ConductorError("environment immutable check snapshot is malformed")
        entries: dict[str, list[str]] = {}
        for item in catalog:
            if (not isinstance(item, dict) or set(item) != {"check_id", "argv", "command_digest"}
                    or not isinstance(item.get("check_id"), str) or item["check_id"] in entries
                    or not isinstance(item.get("argv"), list) or not item["argv"]
                    or any(not isinstance(part, str) or not part for part in item["argv"])
                    or item.get("command_digest") != hashlib.sha256(canonical_json_bytes(item["argv"])).hexdigest()):
                raise ConductorError("environment immutable check snapshot is malformed")
            entries[item["check_id"]] = item["argv"]
        try:
            commands = [shlex.join(entries[check_id]) for check_id in node["checks"]]
        except (KeyError, TypeError) as exc:
            raise ConductorError("environment immutable check snapshot lacks a node check") from exc
        if node.get("kind") != "repository" or not isinstance(repository_id, str) or not isinstance(node.get("member_id"), str):
            raise ConductorError("environment immutable check snapshot is malformed")
        try:
            _digest, live = resolve_node_checks(self.policy_body, list(node["checks"]), {node["member_id"]: repository_id})
        except ConfigurationError as exc:
            raise ConductorError(f"environment check refused before it runs: {exc}") from exc
        if [item["argv"] for item in live] != [entries[check_id] for check_id in node["checks"]]:
            raise ConductorError("environment check program changed since this environment was confirmed; draft and confirm the environment again")
        policy = CommandPolicy(worktree=worktree, required_checks=commands, write_scope=(), agent_workspace_root=ACP_WORKSPACE_ROOT)
        for command in commands:
            executable, arguments = normalize_omp_terminal_command(command, None, arguments_present=False)
            if policy.validate(executable, arguments, ACP_WORKSPACE_ROOT).kind != "required-check":
                raise ConductorError("environment immutable check is no longer direct-argv policy eligible")
        return [CatalogCheck(node_check_id(check_id, node["member_id"], repository_id), tuple(entries[check_id])) for check_id in node["checks"]]

    def _append_environment_terminal_events(self, execution_id: str, node: Any, attempt_id: str, *, event_type: str, actor: str, reason: str) -> None:
        """Append only missing terminal event(s), keeping the execution chain unforked."""
        with self.db.transaction() as connection:
            existing = connection.execute(
                "SELECT event_type FROM environment_execution_events WHERE execution_id=? AND node_id=? AND attempt_id=?",
                (execution_id, node["node_id"], attempt_id),
            ).fetchall()
            types = {item["event_type"] for item in existing}
            if event_type not in types:
                self._append_environment_event(connection, execution_id=execution_id, event_type=event_type,
                                               node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id,
                                               actor=actor, reason=reason)
            if event_type == "NODE_VERIFIED_CHANGED" and "HUMAN_APPROVAL_REQUIRED" not in types:
                self._append_environment_event(connection, execution_id=execution_id, event_type="HUMAN_APPROVAL_REQUIRED",
                                               node_id=node["node_id"], task_id=node["task_id"], attempt_id=attempt_id,
                                               actor=actor, reason="changed environment candidate requires human approval")
            if event_type != "NODE_VERIFIED_NO_CHANGE":
                return
            executable = connection.execute(
                "SELECT node_id,task_id FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository'", (execution_id,),
            ).fetchall()
            verified = connection.execute(
                "SELECT DISTINCT node_id FROM environment_execution_events WHERE execution_id=? AND event_type='NODE_VERIFIED_NO_CHANGE'", (execution_id,),
            ).fetchall()
            accepted = connection.execute(
                "SELECT task_id FROM tasks WHERE state='ACCEPTED' AND task_id IN (SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository')", (execution_id,),
            ).fetchall()
            if ({item["node_id"] for item in executable} == {item["node_id"] for item in verified}
                and {item["task_id"] for item in executable} == {item["task_id"] for item in accepted}
                and not connection.execute("SELECT 1 FROM environment_execution_events WHERE execution_id=? AND event_type='COMPLETED_NO_CHANGE'", (execution_id,)).fetchone()):
                self._append_environment_event(connection, execution_id=execution_id, event_type="COMPLETED_NO_CHANGE",
                                               node_id=None, task_id=None, attempt_id=None, actor=actor,
                                               reason="all executable environment nodes verified no-change")

    def _reconcile_unowned_environment_worktree(self, *, repo: Any, worktree: Path, branch: str, base_sha: str) -> None:
        """Remove only a clean exact artifact which has no durable owner yet."""
        if worktree.exists():
            try:
                exact = self.git.resolve(worktree, "HEAD") == base_sha
                clean = not self.git._git(worktree, "status", "--porcelain")
            except (subprocess.CalledProcessError, OSError, ConductorError):
                exact = clean = False
            if not (exact and clean):
                raise ConductorError("unowned environment worktree is not an exact clean base artifact")
            self.git._git(repo.local_checkout, "worktree", "remove", "--force", str(worktree))
        if self.git.branch_exists(repo.local_checkout, branch):
            if self.git.resolve(repo.local_checkout, "refs/heads/" + branch) != base_sha:
                raise ConductorError("unowned environment branch is not exact base-bound")
            self.git._git(repo.local_checkout, "branch", "-D", branch)

    def _fail_environment_prepared(self, attempt_id: str, runner_id: str, reason: str) -> None:
        with self.db.transaction() as connection:
            runtime = connection.execute("SELECT state,pid FROM runtime_runs WHERE runner_id=?", (runner_id,)).fetchone()
            if runtime is None or runtime["pid"] is not None or runtime["state"] not in {"PREPARED", "FAILED"}:
                return
            now = utc_now()
            connection.execute("UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=? WHERE runner_id=? AND state='PREPARED'", (now, json.dumps({"reason":reason,"spawn_not_started":True}, sort_keys=True), runner_id))
            connection.execute("UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'", (now, attempt_id))
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=? AND state='ACTIVE'", (attempt_id,))
            connection.execute("UPDATE workers SET state='FAILED',last_seen=? WHERE worker_id=(SELECT worker_id FROM leases WHERE attempt_id=? LIMIT 1)", (now, attempt_id))
            connection.execute("UPDATE attempts SET status='DISPATCH_FAILED' WHERE attempt_id=?", (attempt_id,))
            task = connection.execute(
                "SELECT t.task_id,t.repository_id,t.state FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE a.attempt_id=?",
                (attempt_id,),
            ).fetchone()
            if task is not None and task["state"] == TaskState.LEASED:
                self._record_direct_task_transition(
                    connection, task_id=task["task_id"], repository_id=task["repository_id"], attempt_id=attempt_id,
                    source=TaskState.LEASED, target=TaskState.STALLED,
                    reason="environment dispatch preparation failed before a worker started",
                )

    def _launch_environment_remote(self, *, execution_id: str, node_id: str, task_id: str, machine_id: str, packet: dict[str, Any], capability: Any, repository_id: str,
                                   attempt_id: str, dispatch_id: str, worker_id: str, worktree_id: str, lease_id: str, runner_id: str) -> dict[str, Any]:
        """RC-E1: stage the stored packet on the machine, then launch it there, through the generic remote steps.  A staging refusal ends the attempt as a
        pre-spawn failure (capacity released, the evidence kept); an unknown launch outcome holds the lease for reconciliation."""
        try:
            self._remote_stage_inputs(machine_id, packet, capability)
        except Exception:
            self._fail_environment_prepared(attempt_id, runner_id, "environment inputs could not be staged for the machine")
            raise
        started = self._remote_launch(task_id=task_id, machine_id=machine_id, repository_id=repository_id, attempt_id=attempt_id, dispatch_id=dispatch_id,
                                      worker_id=worker_id, worktree_id=worktree_id, lease_id=lease_id, runner_id=runner_id,
                                      packet_digest=hashlib.sha256(json.dumps(packet, sort_keys=True).encode("utf-8")).hexdigest())
        session = self.db.query("SELECT session_id FROM runtime_runs WHERE runner_id=?", (runner_id,))
        return {"execution_id": execution_id, "node_id": node_id, "attempt_id": attempt_id, "dispatch_id": dispatch_id, "runner_id": runner_id,
                "session_id": session[0]["session_id"] if session else None, "machine_id": started["machine_id"], "idempotent_replay": False}

    def _prepare_environment_root(self, execution_id: str, node: Any, initial: dict[str, Any], *, actor: str, reason: str) -> dict[str, Any]:
        """Dedicated environment dispatch preparation; never calls generic dispatch."""
        task_id, node_id = str(node["task_id"]), str(node["node_id"])
        context = initial["task_packet_context"]
        task = self.db.query("SELECT * FROM tasks WHERE task_id=?", (task_id,))[0]
        endpoint = self.settings.endpoint(str(initial["selection"]["endpoint_id"]))
        # FC-48c2 (decision D4/D4a): the run is ForgeCommand's own stored copy of the agent tool the bound qualification record names, never the configured program;
        # resolved before anything is created, so no tool (or a missing/changed copy) refuses with nothing to clean up.
        with self.db.transaction(immediate=False) as tool_connection:
            bound = _record_from_connection(tool_connection, str(initial["selection"]["qualification_id"]), str(initial["selection"]["qualification_digest"]))
        verdict = QualificationVerdict(True, "QUALIFIED", str(initial["selection"]["qualification_id"]), str(initial["selection"]["qualification_digest"]), "", "", "", "", agent_tool=None if bound is None else record_agent_tool(bound))
        # RC-E1: a selection on another machine names it.  That worker runs its own stored copy of the qualified tool, so only the tool's identity goes with the step.
        remote_machine = initial["selection"].get("machine_id")
        if remote_machine is None:
            agent_tool = self._acp_agent_tool(verdict)
        else:
            remote_tool = self._verdict_agent_tool(verdict)
        number = int(task["current_attempt"]) + 1
        attempt_id, dispatch_id = new_id("attempt"), new_id("dispatch")
        worker_id, worktree_id, lease_id, runner_id = (f"worker-{attempt_id}", f"worktree-{attempt_id}", f"lease-{attempt_id}", f"runner-{attempt_id}")
        branch = self.git.branch_name(task_id, number)
        repo = self.registry.get(str(node["repository_id"]))
        if remote_machine is None:
            repo_key = "".join(c if c.isalnum() else "-" for c in repo.repository_id)
            worktree = self.settings.worktrees_dir / repo_key / task_id / f"attempt-{number}"
            # Verified private runner directory (FR-16): refused before anything is created when the namespace is not safe.
            runner_dir = self._acp_runner_directory(runner_id)
            # FC-43b4: a local endpoint is read live, outside any transaction, before anything is created (a refusal then creates and cleans up nothing).
            runtime_capability_id = dispatch_capability_id(self.settings, endpoint.endpoint_id)
            observe_row = self.db.query("SELECT machine_id FROM worker_capabilities WHERE capability_id=?", (runtime_capability_id,))
            observed_against = self._observe_before_claim(endpoint.endpoint_id) if observe_row and observe_row[0]["machine_id"] == LOCAL_MACHINE_ID else None
            # This is isolated from default refs and has no process/remote action.
            self._reconcile_unowned_environment_worktree(repo=repo, worktree=worktree, branch=branch, base_sha=str(context["base_sha"]))
            self.git.create_worktree(repo.local_checkout, worktree, branch, str(context["base_sha"]))
            runner_token = secrets.token_bytes(32)
            control_socket = runner_dir / "control.sock"
        else:
            # RC-E1: nothing is made on this machine.  The checks are judged against the worker's own root, and the adapter says whether the machine is managed.
            worktree = Path(ACP_WORKSPACE_ROOT)
            observed_against = None
            receives = getattr(self._remote_adapter(str(remote_machine)), "receives_documents", None)
            managed = bool(callable(receives) and receives(str(remote_machine)))
        with self.db.transaction(immediate=False) as policy_connection:
            effective = self._compose_repository_policy(policy_connection, str(node["repository_id"]))
        runtime_limit = effective.limit("runtime_limit_seconds", 3600)
        if remote_machine is None:
            natives_mount = self._acp_natives_mount(runner_id, agent_tool.version, agent_tool.program)
            launch = OMPACPLaunch.build(omp_executable=Path(agent_tool.program), worktree=worktree, natives_mount=natives_mount,
                                        configuration_root=runner_dir / "config", state_dir=runner_dir / "state",
                                        model_identity=endpoint.model_identity, runtime_limit=runtime_limit,
                                        read_scope=tuple(json.loads(task["allowed_write_scope_json"])), write_scope=tuple(json.loads(task["allowed_write_scope_json"])),
                                        workspace_view=view_directory(self.settings.runtime_dir, runner_id),
                                        network=self.settings.omp_execution_network, inference_url=endpoint.url,
                                        forwarder_socket=runner_dir / "inf.sock", endpoint_urls=self.settings.endpoint_urls(),
                                        **self.settings.network_policy_options())
        now = utc_now()
        committed = False
        self._sync_capacity_policy()
        try:
            with self.db.transaction() as connection:
                # Re-read selection while the writer lock excludes a changed
                # activation/qualification/capacity writer before ownership.
                current = self._evaluate_environment_on_connection(connection, execution_id=execution_id, node=node,
                                                                  decision=initial, now=datetime.now(UTC))
                live = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                if live is None or live["state"] != TaskState.QUEUED or int(live["current_attempt"]) != number - 1:
                    raise ConductorError("environment task is no longer queued for its exact attempt")
                switch = controller_switch_on(connection)      # QF-SW: authoritative, on the writer snapshot, before any event or attempt row
                if switch is not None:
                    raise ControllerSwitchSet(switch)
                task_holds.refuse_if_held(connection, task_id)      # FC-22.3: judged on the writer snapshot, before any event or attempt row is written
                # Packet binds the pre-binding NODE_RELEASED head.  The later
                # ATTEMPT_BOUND event binds this immutable packet digest.
                dependency_evidence = current["task_packet_context"].get("dependency_evidence")
                if not isinstance(dependency_evidence, list) or any(not isinstance(item, str) for item in dependency_evidence):
                    raise ConductorError("environment dependency evidence is malformed before release")
                dependency_digest = (None if not dependency_evidence
                                     else hashlib.sha256(canonical_json_bytes(dependency_evidence)).hexdigest())
                head = self._append_environment_event(connection, execution_id=execution_id, event_type="NODE_RELEASED", node_id=node_id, task_id=task_id, attempt_id=None, actor=actor, reason=reason, artifact_evidence_digest=dependency_digest)
                ctx = {**current["task_packet_context"], "event_head": head}
                allowed = [str(x).removeprefix(ctx["member_id"] + "/") for x in json.loads(live["allowed_write_scope_json"])]
                # Task materialization retains symbolic checks for its own
                # immutable plan evidence. ACP receives only the controller
                # catalog's bounded direct argv form.
                execution = connection.execute("SELECT * FROM environment_executions WHERE execution_id=?", (execution_id,)).fetchone()
                # Each spec check resolves to the catalog check <node repository id>/<name>, which must bind to the node's repository (P8-04 14.6, R7-3).
                try:
                    _catalog_digest, resolved_checks = resolve_node_checks(
                        self.policy_body, json.loads(str(node["payload_json"]))["node"]["checks"], {str(node["member_id"]): str(node["repository_id"])},
                    )
                except ConfigurationError as exc:
                    raise ConductorError(f"environment check refused before dispatch: {exc}") from exc
                if execution is None or _catalog_digest != execution["check_catalog_digest"]:
                    raise ConductorError("environment check catalog changed before claim")
                checks = [shlex.join(item["argv"]) for item in resolved_checks]
                command_policy = CommandPolicy(worktree=worktree, required_checks=checks, write_scope=(), agent_workspace_root=ACP_WORKSPACE_ROOT)
                for check in checks:
                    executable, arguments = normalize_omp_terminal_command(check, None, arguments_present=False)
                    if command_policy.validate(executable, arguments, ACP_WORKSPACE_ROOT).kind != "required-check":
                        raise ConductorError("environment check catalog command is not ACP-policy eligible")
                packet = {"schema_version": TASK_PACKET_VERSION, "task_id": task_id, "attempt_id": attempt_id, "dispatch_id": dispatch_id,
                          "repository_id": ctx["repository_id"], "base_sha": ctx["base_sha"], "dependencies": [], "objective": live["objective"],
                          "allowed_write_scope": allowed, "read_scope": allowed, "prohibited_actions": ["git push", "git pull", "git fetch --all", "git force-push", "modify controller state"],
                          "acceptance_criteria": json.loads(connection.execute("SELECT canonical_json FROM task_briefs WHERE brief_id=?", (live["brief_id"],)).fetchone()["canonical_json"])["acceptance_criteria"],
                          "required_checks": checks, "risk_class": live["risk_class"], "documentation_policy": live["documentation_policy"], "documentation_scope": ["README.md", "docs/**", "CHANGELOG.md"],
                          "runtime_limit": runtime_limit, "attempt_limit": effective.limit("attempt_limit", int(live["attempt_limit"])), "turn_limit": effective.limit("turn_limit", 20), "context_limit_or_equivalent": effective.limit("context_limit", 65536),
                          "result_path": str(self.settings.results_dir / task_id / f"attempt-{number}.json"), "result_agent_path": ACP_RESULT_PATH,
                          "result_schema_path": str(self.settings.root / "schemas" / "result-packet.schema.json"), "controller_version": __version__, "policy_version": self.policy.version,
                          "task_template_version": "1.1", "environment_context": ctx, "assigned_capability_id": current["selection"]["capability_id"], "started_at": now}
                description = self._environment_description(connection, execution)
                if description:
                    packet["environment_description"] = description      # R23-ENV-DESCRIPTION (ECO-D-241): every part receives the confirmed plan's description
                from . import directory_grants
                directory_grants.refuse_environment_packet(packet)      # FC-32.2: an environment preview never gets a shared directory (its packet is built without one; this fails closed if that ever changes)
                prior_repair = connection.execute(
                    """SELECT attempt_id,artifact_evidence_digest FROM environment_execution_events
                         WHERE execution_id=? AND node_id=? AND event_type='REPAIR_GRANTED'
                         ORDER BY sequence_id DESC LIMIT 1""", (execution_id, node_id)).fetchone()
                if prior_repair is not None:
                    feedback: dict[str, Any] = {"prior_attempt_id": prior_repair["attempt_id"], "evidence_digest": prior_repair["artifact_evidence_digest"]}
                    packet["environment_repair_feedback"] = feedback
                packet["result_template"] = build_result_template(packet, started_at=now, worker_identity=worker_id, model_identity=endpoint.model_identity,
                    worker_configuration={"runtime_kind":"omp-acp", "runtime_adapter":"omp-acp", "capability_id": current["selection"]["capability_id"], "inference_endpoint_id": endpoint.endpoint_id, "inference_harness": endpoint.harness, "served_model_id": endpoint.served_model_id, "tool_policy":"worker-local", "network_policy":"none", "turn_limit":packet["turn_limit"], "runtime_limit":packet["runtime_limit"]})
                validate_task_packet(packet)
                runtime_capability_id = (dispatch_capability_id(self.settings, str(current["selection"]["endpoint_id"])) if remote_machine is None
                                         else str(current["selection"]["runtime_capability_id"]))
                cap = _capability_row(connection, runtime_capability_id)
                if cap is None or cap["availability"] != "AVAILABLE" or not cap["dispatchable"] or cap["stale_after"] <= now:
                    raise ConductorError("environment capability health changed before claim")
                sent = packet
                if remote_machine is not None:
                    # RC-E1: the machine gets the allowlisted packet (R73), never the one a local runner uses.  An unclassified key raises here, before anything is staged or owned.
                    template = packet["result_template"]
                    reported = json.loads(str(cap["evidence_json"] or "{}"))
                    sent = remote_packet.remote_environment_packet(
                        {**packet, "result_template": {**template, "worker_configuration": {**template["worker_configuration"], "agent_tool": remote_tool}}},
                        managed=managed,
                        capability={"model_identity": cap["model_identity"], "inference_endpoint_id": reported.get("inference_endpoint_id") or endpoint.endpoint_id,
                                    "inference_harness": reported.get("inference_harness") or endpoint.harness,
                                    "served_model_id": reported.get("served_model_id") or endpoint.served_model_id})
                    directory_grants.refuse_environment_packet(sent)
                refuse_if_held(connection, endpoint.endpoint_id)      # FC-43c1: a held endpoint gets no new work, in this transaction, before anything is created
                if observed_against is not None and self._active_fleet_binding(connection, endpoint.endpoint_id) != observed_against:
                    raise ConductorError(fleet_changed_while_checked_words(endpoint.endpoint_id, "the node stays queued"))      # FC-43b4
                machine_refusal = self._machine_claim_refusal(connection, cap, task_id=task_id, slots=1)
                if machine_refusal:
                    raise ConductorError(f"environment machine {cap['machine_id']!r} is not eligible at claim time ({', '.join(machine_refusal)})")
                used = active_capability_slots(connection, str(cap["capability_id"]))      # ECO-D-326 B: every stored spelling of the id
                if used + 1 > int(cap["slot_count"]): raise ConductorError("environment capability capacity exhausted")
                vector_json, policy_digest = self._capacity_admission(
                    connection, capability_id=str(cap["capability_id"]), task_id=task_id, attempt_id=attempt_id, slots=1,
                    demand=self._task_capacity_demand(connection, task_id),
                )
                connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,effective_policy_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (attempt_id, task_id, number, dispatch_id, packet["base_sha"], packet["result_path"], json.dumps(sent, sort_keys=True), __version__, self.policy.version, "1.1", "LEASED", self._record_effective_policy(connection, effective)))
                # D-013: this path launches only after a fresh exact qualification bound to the running build, so the attempt is QUALIFIED.
                qualified_record = _record_from_connection(connection, str(current["selection"]["qualification_id"]), str(current["selection"]["qualification_digest"]))
                record_attempt_qualification(
                    connection, attempt_id=attempt_id, capability_id=str(cap["capability_id"]),
                    verdict=QualificationVerdict(True, "QUALIFIED", str(current["selection"]["qualification_id"]), str(current["selection"]["qualification_digest"]),
                                                 str(current["evidence"]["fleet"]["fleet_id"]), str(current["evidence"]["fleet"]["manifest_digest"]),
                                                 str(current["evidence"]["fleet"]["activation_event_id"]), str(qualified_record.envelope.payload["kind"])),
                    policy_required=bool(effective.flags.get("require_qualified_dispatch", False)), controller_build=controller_build(), recorded_at=utc_now())
                connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id,dimension_vector_json,capacity_policy_digest) VALUES(?,?,?,?,?,'ACTIVE',?,?,?,?)", (f"claim-{attempt_id}", cap["capability_id"], task_id, attempt_id, 1, now, cap["machine_id"], vector_json, policy_digest))
                if remote_machine is None:
                    connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,last_seen) VALUES(?,?,?,?,?,?,?)", (worker_id, "omp-acp", endpoint.model_identity, json.dumps({"capability_id":current["selection"]["capability_id"], "inference_endpoint_id":endpoint.endpoint_id}), "LEASED", now, now))
                    connection.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (worktree_id, repo.repository_id, task_id, attempt_id, branch, packet["base_sha"], str(worktree), worker_id, "ACTIVE", now))
                    connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,state) VALUES(?,?,?,?,?,?)", (repo.repository_id, branch, task_id, attempt_id, packet["base_sha"], "CANDIDATE"))
                    connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)", (lease_id, worker_id, task_id, attempt_id, worktree_id, now, (datetime.now(UTC)+timedelta(seconds=300)).isoformat(timespec="seconds"), now, "ACTIVE"))
                    connection.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,control_socket_path,token_digest,started_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (runner_id, task_id, attempt_id, dispatch_id, "omp-acp", self.settings.omp_execution_protocol_version, acp_sha256({"arguments":list(launch.arguments)}), "PREPARED", str(control_socket), acp_sha256(runner_token), now))
                else:
                    # RC-E1: the same rows the generic remote path writes (remote_dispatch._remote_write_lease_rows), with this attempt's own identity.
                    sent_digest = hashlib.sha256(json.dumps(sent, sort_keys=True).encode("utf-8")).hexdigest()
                    connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,last_seen,machine_id) VALUES(?,?,?,?,?,?,?,?)", (worker_id, RUNTIME_ADAPTER_ID, str(cap["model_identity"]), json.dumps({"capability_id": cap["capability_id"], "machine_id": remote_machine}), "LEASED", now, now, remote_machine))
                    connection.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (worktree_id, repo.repository_id, task_id, attempt_id, branch, packet["base_sha"], f"remote://{remote_machine}/{attempt_id}", worker_id, "REMOTE", now))
                    connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state,machine_id) VALUES(?,?,?,?,?,?,?,?,?,?)", (lease_id, worker_id, task_id, attempt_id, worktree_id, now, (datetime.now(UTC)+timedelta(seconds=300)).isoformat(timespec="seconds"), now, "ACTIVE", remote_machine))
                    connection.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,machine_id,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (runner_id, task_id, attempt_id, dispatch_id, RUNTIME_ADAPTER_ID, self.settings.omp_execution_protocol_version, sent_digest, "PREPARED", acp_sha256(f"remote:{remote_machine}:{dispatch_id}".encode("utf-8")), now, remote_machine, json.dumps({"remote": True, "provenance": "machine-adapter"}, sort_keys=True)))
                identity = {"capability_id": current["selection"]["capability_id"], "endpoint_id": endpoint.endpoint_id, "runtime_identity": current["selection"]["runtime_identity"]}; identity_digest = hashlib.sha256(canonical_json_bytes(identity)).hexdigest()
                fleet = current["evidence"]["fleet"]
                binding = {"attempt_id":attempt_id,"execution_id":execution_id,"node_id":node_id,"task_id":task_id,"saga_id":execution["saga_id"],"saga_digest":execution["saga_digest"],"environment_id":execution["environment_id"],"spec_digest":execution["spec_digest"],"member_id":ctx["member_id"],"repository_id":ctx["repository_id"],"ref":ctx["ref"],"base_sha":ctx["base_sha"],"fleet_id":fleet["fleet_id"],"manifest_digest":fleet["manifest_digest"],"activation_event_id":fleet["activation_event_id"],"activation_event_digest":fleet["activation_event_digest"],"activation_epoch":fleet["activation_epoch"],"qualification_id":current["selection"]["qualification_id"],"qualification_digest":current["selection"]["qualification_digest"],"capability_id":current["selection"]["capability_id"],"endpoint_id":endpoint.endpoint_id,"profile_id":current["selection"]["profile_id"],"executor_identity":identity,"executor_identity_digest":identity_digest,"task_override_event_id":current["selection"].get("task_override_event_id"),"requirement_digest":current["requirement_digest"],"task_packet_digest":hashlib.sha256(canonical_json_bytes(sent)).hexdigest()}
                digest = hashlib.sha256(canonical_json_bytes(binding)).hexdigest()
                cols = [key for key in binding if key != "executor_identity"]
                cols.insert(cols.index("executor_identity_digest"), "executor_identity_json")
                values = [canonical_json_bytes(identity).decode() if key == "executor_identity_json" else binding[key] for key in cols]
                connection.execute("INSERT INTO environment_attempt_bindings(payload_sha256,payload_json,"+",".join(cols)+") VALUES("+",".join("?" for _ in range(len(cols)+2))+")", (digest, canonical_json_bytes(binding).decode(), *values))
                self._append_environment_event(connection, execution_id=execution_id, event_type="ATTEMPT_BOUND", node_id=node_id, task_id=task_id, attempt_id=attempt_id, actor=actor, reason="environment attempt bound before ACP launch")
                connection.execute("UPDATE tasks SET state=?,current_attempt=?,updated_at=? WHERE task_id=?", (TaskState.LEASED, number, now, task_id))
            committed = True
        except Exception:
            # Ownership did not commit: safely remove only the exact clean
            # worktree/branch created for this attempted dispatch so retry is
            # deterministic both in-process and after restart.
            if not committed and remote_machine is None:
                remove_view(view_directory(self.settings.runtime_dir, runner_id))
                self._reconcile_unowned_environment_worktree(repo=repo, worktree=worktree, branch=branch, base_sha=str(context["base_sha"]))
            raise
        if remote_machine is not None:
            return self._launch_environment_remote(execution_id=execution_id, node_id=node_id, task_id=task_id, machine_id=str(remote_machine), packet=sent, capability=cap,
                                                   repository_id=repo.repository_id, attempt_id=attempt_id, dispatch_id=dispatch_id, worker_id=worker_id,
                                                   worktree_id=worktree_id, lease_id=lease_id, runner_id=runner_id)
        # Private token/configuration material is created only after ownership
        # commits, immediately before the existing ACP runner start boundary.
        try:
            runner_dir.mkdir(mode=0o700, exist_ok=False); natives_mount.prepare(runner_dir); (runner_dir / "state").mkdir(mode=0o700)
            token_path = runner_dir / "token"; token_path.write_bytes(runner_token); os.chmod(token_path, 0o600)
            write_omp_acp_configuration(root=runner_dir / "config", model_identity=endpoint.model_identity, inference_url=endpoint.url, supports_developer_role=endpoint.supports_developer_role, supports_multiple_system_messages=endpoint.supports_multiple_system_messages, context_capacity=endpoint.context_capacity, max_output_tokens=endpoint.max_output_tokens, required_checks=packet["required_checks"], agent_version=agent_tool.version, **self.settings.network_policy_options())
            publish_omp_acp_model_catalog(
                configuration_root=runner_dir / "config", state_dir=runner_dir / "state",
            )
        except Exception:
            remove_natives_scratch(runner_dir, runner_id)
            shutil.rmtree(runner_dir, ignore_errors=True)
            remove_view(view_directory(self.settings.runtime_dir, runner_id))
            self._fail_environment_prepared(attempt_id, runner_id, "environment ACP pre-spawn setup failed")
            raise
        try:
            session_id, _ = self._start_acp_runtime(runner_id=runner_id, token=runner_token, launch=launch, prompt="Execute the controller-authorized task packet.", control_socket_path=control_socket, task_packet=packet, worktree=worktree, worker_identity=worker_id, model_identity=endpoint.model_identity, agent_tool=agent_tool)
        except Exception:
            # A pre-spawn failure has a durable no-PID PREPARED/FAILED record;
            # it can safely release capacity while retaining the worktree and
            # all immutable packet/binding evidence.  Any PID-bearing or
            # ambiguous runtime remains protected for result-first recovery.
            self._fail_environment_prepared(attempt_id, runner_id, "environment ACP launch failed before spawn")
            raise
        with self.db.transaction() as connection:
            connection.execute("UPDATE workers SET state='RUNNING',last_seen=? WHERE worker_id=?", (utc_now(), worker_id)); connection.execute("UPDATE attempts SET status='RUNNING' WHERE attempt_id=?", (attempt_id,)); connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.RUNNING, utc_now(), task_id))
        return {"execution_id":execution_id,"node_id":node_id,"attempt_id":attempt_id,"dispatch_id":dispatch_id,"runner_id":runner_id,"session_id":session_id,"idempotent_replay":False}
