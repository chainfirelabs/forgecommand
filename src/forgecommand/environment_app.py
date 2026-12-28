"""FC-PX-9 W1: environments in the app, read side and draft/edit (no confirm, execute or advance here).

``draft`` and ``edit`` are the command line's ``inspect``/``preview`` and ``edit`` taking dicts: the registry and policy are always the controller's own authority export, checkouts are
resolved from registered repository ids (a caller never names a path), and the preview is untrusted input that is re-parsed, re-inspected and rebuilt before anything is returned.  They
write no environment state.  The preview leaves only through the intent pipeline's ``once`` channel; what the pipeline stores is the preview id, its digest and the member count.

Every refusal is plain (what failed, why it matters, what to do next) and never echoes a preview body or a host path.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping

from . import project_holds, task_holds
from .contract_ledger import ADD_CHECK_WORDS
from .environment_preview import (
    CHANGED_WORDS, _EDITABLE, MAX_DESCRIPTION, EnvironmentPreview, EnvironmentRepositoryRefused, DescriptionRefused, authority_export, description_refusal, edit_with_policy,
    inspect_registered, preview_with_policy,
    reinspect_registered,
)
from .environment_saga import CONTROLLER_SWITCH_WORDS, controller_switch_on
from .errors import ConductorError, ConfigurationError

INTENTS = frozenset({"environment.draft", "environment.edit"})
MAX_PROMPT = MAX_DESCRIPTION      # R23-ENV-DESCRIPTION: one bound for the box, the draft, the stored plan and the part
MAX_REASON = 500
# A caller never names a directory, a path, a registry or a policy: the controller maps ids to its own registered checkouts and uses its own policy.
FORBIDDEN_KEYS = frozenset({"directory", "directories", "dir", "path", "paths", "registry", "policy", "checkout", "checkouts", "local_checkout", "registry_path", "policy_path", "authority", "export"})
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_PATHISH = re.compile(r"(?:/[A-Za-z0-9._@+~-]+){2,}")
NOT_A_PREVIEW = ("The preview you sent is not a valid environment preview, or it was changed after the controller drafted it, so it was not used. Nothing was changed. "
                 "Draft the environment again and edit that preview.")
UNEXPECTED_WORDS = "The controller could not read a repository checkout for this environment. Nothing was changed. Check that every registered checkout is on its registered branch with no uncommitted changes, then try again."


class EnvironmentInputError(ValueError):
    """The request itself is wrong (a field, a limit); the intent layer reports it as an invalid request."""


class EnvironmentRefused(ConfigurationError):
    """A plain refusal with nothing changed; ``detail_code`` lets a page tell it from a repository refusal."""

    detail_code = "environment_refused"


def _only(params: Mapping[str, Any], allowed: set[str]) -> None:
    forbidden = sorted(key for key in params if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS)
    if forbidden:
        raise EnvironmentInputError(
            "An environment is made from registered repository ids; the controller finds the checkouts and holds the registry and policy itself, so a directory, path, registry or policy "
            f"({', '.join(forbidden[:4])}) is never accepted from a request. Nothing was changed. Choose repositories from the registered list.")
    extra = sorted(str(key)[:40] for key in params if key not in allowed)
    if extra:
        raise EnvironmentInputError(f"params has unsupported field(s): {', '.join(extra[:4])}. Allowed: {', '.join(sorted(allowed))}.")


def _reason(params: Mapping[str, Any]) -> None:
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON):
        raise EnvironmentInputError(f"params.reason is optional text of at most {MAX_REASON} characters here (drafting and editing change nothing).")


def validate_draft(target: str, params: Mapping[str, Any]) -> None:
    if target != "new":
        raise EnvironmentInputError("The target of this intent is 'new'.")
    _only(params, {"repository_ids", "prompt", "reason"})
    ids = params.get("repository_ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 64 or any(not isinstance(item, str) or not _ID.fullmatch(item) for item in ids) or len(set(ids)) != len(ids):
        raise EnvironmentInputError("params.repository_ids is a list of 1 to 64 different registered repository ids (choose them from the registered list).")
    prompt = params.get("prompt", "")
    refusal = description_refusal(prompt)
    if refusal and isinstance(prompt, str):
        raise EnvironmentInputError(refusal)      # R23-ENV-POLISH item 1: the limit, the length and what to do, never the text
    if refusal:
        raise EnvironmentInputError(f"params.prompt is optional text of at most {MAX_PROMPT} characters, with no control characters other than line breaks and tabs. "
                                    "Each part receives it with its task.")
    _reason(params)


def validate_edit(target: str, params: Mapping[str, Any]) -> None:
    _only(params, {"preview", "changes", "reason"})
    preview, changes = params.get("preview"), params.get("changes")
    if not isinstance(preview, dict) or not isinstance(changes, dict):
        raise EnvironmentInputError("params.preview is the preview the controller drafted, and params.changes is an object with the fields to change.")
    object_id = preview.get("object_id")
    if not isinstance(object_id, str) or target != object_id:
        raise EnvironmentInputError("The target of this intent is the id of the preview being edited (its object_id).")
    unknown = sorted(str(key)[:40] for key in changes if key not in _EDITABLE)
    if unknown:
        raise EnvironmentInputError(f"These fields cannot be changed: {', '.join(unknown[:4])}. Only these can: {', '.join(sorted(_EDITABLE))}. Nothing was changed.")
    _reason(params)


def _scrub(message: str, checkouts: list[str]) -> str:
    """Drop every checkout path (and anything path-shaped) from a message before it can reach an answer or a record."""
    for checkout in sorted(checkouts, key=len, reverse=True):
        message = message.replace(checkout, "a checkout")
    return _PATHISH.sub("a path", message)


def _answer(prepared: EnvironmentPreview, repository_ids: list[str]) -> dict[str, Any]:
    payload = prepared.envelope["payload"]
    members = payload["inspection"]["payload"]["members"]
    return {"status": "PREVIEW", "preview_id": prepared.envelope["object_id"], "preview_digest": prepared.digest, "member_count": len(members),
            "repository_ids": repository_ids, "stored": "ids and digests only",
            # The preview itself is returned to the caller once and is never stored, audited or replayed (the pipeline's ``once``).
            "once": {"preview": prepared.envelope, "preview_digest": prepared.digest}}


def _refuse(action: str, exc: BaseException, checkouts: list[str]) -> EnvironmentRefused:
    text = _scrub(str(exc), checkouts) if isinstance(exc, ConductorError) else ""
    if not text or len(text) > 400:
        return EnvironmentRefused(UNEXPECTED_WORDS)
    return EnvironmentRefused(f"The environment could not be {action}: {text.rstrip('.')}. Nothing was changed. Check what you sent and the repositories, then try again.")


def _checkouts(controller: Any) -> list[str]:
    try:
        return [str(Path(str(row["local_checkout"])).resolve()) for row in controller.db.query("SELECT local_checkout FROM repositories")]
    except Exception:  # noqa: BLE001 - scrubbing is best effort; the generic path pattern still applies
        return []


def draft(controller: Any, params: Mapping[str, Any]) -> dict[str, Any]:
    """D1: inspect the registered checkouts of the chosen repository ids against the controller's export and run the deterministic planner.  Writes nothing."""
    ids = list(params["repository_ids"])
    checkouts = _checkouts(controller)
    try:
        export = controller.environment_authority_export()      # whole-registry check (N3): a typed refusal names the repository
        _entries, policy, _digest = authority_export(export)
        inspection = inspect_registered(ids, export)
        prepared = preview_with_policy(inspection, policy, prompt=str(params.get("prompt", "")))
    except EnvironmentRepositoryRefused:
        raise
    except DescriptionRefused as exc:      # R23-ENV-POLISH item 1: the person sees the limit and the length the replacement made, never the text
        raise EnvironmentRefused(f"{exc} Nothing was changed.") from None
    except (ConductorError, OSError, ValueError, KeyError, TypeError) as exc:
        raise _refuse("drafted", exc, checkouts) from None
    return _answer(prepared, ids)


def edit(controller: Any, params: Mapping[str, Any]) -> dict[str, Any]:
    """D3: apply only the ten editable fields to a held preview.  The preview is untrusted: it is re-parsed, its repositories are re-inspected from the registered ids, and its plan is
    rebuilt from the controller's facts and policy (O1) before anything is applied.  Writes nothing."""
    checkouts = _checkouts(controller)
    try:
        try:
            previous = EnvironmentPreview.from_object(params["preview"])
        except (ConductorError, TypeError, KeyError, ValueError):
            raise EnvironmentRefused(NOT_A_PREVIEW) from None
        export = controller.environment_authority_export()
        _entries, policy, _digest = authority_export(export)
        try:
            current = reinspect_registered(_inspection_of(previous), export)
        except EnvironmentRepositoryRefused:
            raise
        except ConfigurationError as exc:
            if "facts changed" in str(exc):
                raise EnvironmentRefused(CHANGED_WORDS) from None
            raise
        if current.digest != previous.envelope["payload"]["inspection"]["payload_sha256"]:
            raise EnvironmentRefused(CHANGED_WORDS)
        prepared = edit_with_policy(previous, dict(params["changes"]), policy)
    except (EnvironmentRepositoryRefused, EnvironmentRefused):
        raise
    except (ConductorError, OSError, ValueError, KeyError, TypeError) as exc:
        raise _refuse("edited", exc, checkouts) from None
    return _answer(prepared, [member["repository_id"] for member in prepared.envelope["payload"]["inspection"]["payload"]["members"]])


def _inspection_of(previous: EnvironmentPreview) -> Any:
    from .environment_preview import EnvironmentInspection
    return EnvironmentInspection.from_object(previous.envelope["payload"]["inspection"])


# ------------------------------------------------------------------------------------------------ D7 reads (no host path anywhere)
BLOCKED_WORDS = {
    "NON_EXECUTABLE_NODE": "This part is not one the controller runs as agent work.",
    "MISSING_CONTROLLER_PROJECTION": "The controller has no record of this repository any more. Register it again, then ask for the parts to start.",
    "CHECKOUT_FACTS_MISMATCH": "The repository checkout is not the one this environment was confirmed against (it moved, changed or has uncommitted work). Put it back on its confirmed commit, then ask for the parts to start.",
    "CHECK_CATALOG_MISMATCH": ("The checks the controller offers changed since this environment was confirmed, so this part will not start. "
                               f"If a check was removed, put it back first. {ADD_CHECK_WORDS} Then draft and confirm the environment again. "
                               "The new draft is a new environment, because the checks are part of what identifies it."),
    "CHECK_OWNER_MISMATCH": ("A check this part runs does not fit the controller's check for its repository, although the checks have not changed since this environment was confirmed. "
                             f"{ADD_CHECK_WORDS} Then draft and confirm the environment again."),
    "POLICY_MISMATCH": ("The stored records of this environment do not agree about its policy, so this part will not start. "
                        "A change to the policy does not cause this. Ask an administrator to look at the stored records of this environment. Drafting the same plan again will not help."),
    "NO_ACTIVE_FLEET_EPOCH": "No set of models is active, so no part can start. Activate a Fleet, then ask for the parts to start.",
    "PLAN_REQUIREMENT_CORRUPT": "The stored plan for this part cannot be read. It will not start; ask an administrator to look at it.",
    "TASK_OVERRIDE_CORRUPT": "A model choice made for this part cannot be read. It will not start until that choice is removed.",
    "TASK_OVERRIDE_NOT_RECREATABLE": "A model choice made for this part no longer matches the active Fleet, so it will not start until the choice is removed.",
    "CAPABILITY_REQUIREMENT_MISMATCH": "No qualified model in the active Fleet fits what this part needs.",
    "CONFIGURED_ENDPOINT_NOT_IN_FLEET": "A configured model server is not part of the active Fleet.",
    "ASSISTANT_ENDPOINT_REVIEW_ONLY": "The only model server that fits is for review, not for making changes.",
    "NO_ENVIRONMENT_ELIGIBLE_RUNTIME": "No model server is ready to do this part now (not qualified, not healthy, or not allowed for this repository).",
    "RUNTIME_HEALTH_EVIDENCE_MISSING_OR_STALE": "The controller has no fresh health check of the model server for this part yet.",
    "RUNTIME_IDENTITY_MISMATCH": "The model server is not the one the active Fleet qualified.",
}
_ASK_ADMIN = " Ask an administrator."
_REQUALIFY_WORDS = "Requalify it: use Requalify on the Status page, or run `forgecommand qualification run --activate`, adding the model server's endpoint id (--endpoint), your name (--actor) and the reason (--reason)."
BLOCKED_WORDS.update({
    "FLEET_MANIFEST_MISMATCH": "The active Fleet's record cannot be read back exactly. It will not start." + _ASK_ADMIN,
    "NO_FRESH_EXACT_QUALIFICATION": f"The active Fleet has no current passing qualification for this model server. {_REQUALIFY_WORDS}",
    "QUALIFICATION_CONTROLLER_BUILD_MISMATCH": f"The model server was qualified by an earlier controller build. {_REQUALIFY_WORDS}",
    "QUALIFICATION_KIND_BELOW_MINIMUM": ("The model server's qualification is of a lower kind than the policy asks for, and qualifying again cannot raise it."
                                         " Ask an administrator to lower the profile's minimum qualification kind."),
    "AGENT_TOOL_UNRECORDED": f"The model server's qualification does not name the agent program it was run with. {_REQUALIFY_WORDS}",
    "AGENT_TOOL_ADAPTER_MISMATCH": f"The model server's qualification names an agent program for a different runtime than this part uses. {_REQUALIFY_WORDS}",
    "MACHINE_UNKNOWN": "The controller has no record of the machine that serves this model." + _ASK_ADMIN,
    "MACHINE_DISABLED": "The machine that serves this model is switched off." + _ASK_ADMIN,
    "MACHINE_TRUST_BELOW_REQUIRED": "The machine that serves this model is in a lower trust zone than this part needs." + _ASK_ADMIN,
    "MACHINE_NETWORK_ZONE_DENIED": "The machine that serves this model is in a network zone this work does not allow." + _ASK_ADMIN,
    "MACHINE_EGRESS_DENIED": "The machine that serves this model has an outbound network rule this work does not allow." + _ASK_ADMIN,
    "MACHINE_RUNTIME_ADAPTER_MISSING": "The machine that serves this model does not offer the runtime this part needs." + _ASK_ADMIN,
    "MACHINE_REPOSITORY_UNAVAILABLE": "The machine that serves this model has no access to this repository." + _ASK_ADMIN,
    "MACHINE_CREDENTIAL_NOT_READY": "The machine that serves this model does not have the credential this part needs ready." + _ASK_ADMIN,
    "MACHINE_UNREACHABLE": "The controller cannot reach the machine that serves this model. `forgecommand machine readiness --machine-id MACHINE_ID` says more." + _ASK_ADMIN,
    "MACHINE_READINESS_STALE": "The controller has no fresh report from the machine that serves this model. This clears when the machine reports again. If it does not, ask an administrator.",
    "MACHINE_CAPACITY_EXHAUSTED": "The machine that serves this model is running as many steps as it may. This part can start when one of them ends.",
})
_TOOLCHAIN_PREFIX = "MACHINE_TOOLCHAIN_MISSING_"
TOOLCHAIN_WORDS = "The machine that serves this model lacks a tool this part needs (the code names it)." + _ASK_ADMIN
DEPENDENCY_WORDS = "Waiting for the parts it depends on to finish and be accepted."
GENERIC_BLOCK_WORDS = "This part cannot start, and this page has no words for the reason the controller gave (see the code)." + _ASK_ADMIN
UNREADABLE_WORDS = "The controller could not read what this part needs just now. Select Start ready parts to check again. If it keeps happening, ask an administrator."


def blocked_words(code: str) -> str:
    return TOOLCHAIN_WORDS if code.startswith(_TOOLCHAIN_PREFIX) else BLOCKED_WORDS.get(code, GENERIC_BLOCK_WORDS)
MAX_WAITING = 32


PROGRESS_WORDS = {
    "RUNNING": "A worker has this part now.",
    "RUN_ENDED": "The worker's run has ended, and the part is not finished yet. This environment has not recorded how the run turned out.",
    "NOT_FINISHED": "This part is not finished, and its task is neither waiting to start nor shown as running. Open the Agent Map to see where the task stands.",
}
ASK_AGAIN_WORDS = " Select Start ready parts so the controller looks at it again."
_ENDED_TASK_STATES = frozenset({"RESULT_PENDING", "VERIFYING_CODE", "VERIFYING_DOCS", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING", "AUTOMATED_REVIEW", "READY_FOR_INTEGRATION",
                                "INTEGRATING", "REWORK", "HUMAN_APPROVAL_REQUIRED", "ACCEPTED"})


def part_progress(controller: Any, execution_id: str) -> dict[str, str]:
    """{node id: RUNNING, RUN_ENDED or NOT_FINISHED} for the nodes whose current attempt this execution bound and whose task is no longer waiting to start.

    The ledger has no running state: such a node stays QUEUED until its result is recorded.  This only reads the task, the run and whether the result file is there;
    a task that is queued again (a granted repair) has no entry.
    """
    rows = controller.db.query(
        """SELECT b.node_id,t.state,a.result_path,r.state AS run_state
             FROM environment_attempt_bindings b
             JOIN attempts a ON a.attempt_id=b.attempt_id
             JOIN tasks t ON t.task_id=a.task_id AND t.current_attempt=a.attempt_number
             LEFT JOIN runtime_runs r ON r.attempt_id=a.attempt_id AND r.dispatch_id=a.dispatch_id
            WHERE b.execution_id=?""", (execution_id,))
    found: dict[str, str] = {}
    for row in rows:
        state, run = str(row["state"]), str(row["run_state"])
        if state in {"QUEUED", "READY"}:
            continue
        if state in {"LEASED", "RUNNING"}:
            result_path = row["result_path"]
            if run in {"EXITED", "FAILED", "LOST"} or (bool(result_path) and Path(str(result_path)).exists()):
                progress = "RUN_ENDED"
            else:
                progress = "RUNNING" if run in {"STARTING", "READY", "RUNNING"} else "NOT_FINISHED"
        else:
            progress = "RUN_ENDED" if state in _ENDED_TASK_STATES else "NOT_FINISHED"
        found[str(row["node_id"])] = progress
    return found


def waiting_notes(controller: Any, execution_id: str) -> dict[str, dict[str, Any]]:
    """D7(b): for each node still queued in the ledger, where it stands now.  One whose task has moved on carries ``progress`` (see part_progress); the others say why they wait
    (live: the existing eligibility, the controller switches, holds and dependencies).  No path, digest or model name leaves."""
    status = controller.contract_ledger.environment_execution_status(execution_id)
    unfinished = [node for node in status["nodes"] if node.get("state") == "QUEUED"]
    if not unfinished:
        return {}
    with controller.db.transaction(immediate=False) as connection:
        switch = controller_switch_on(connection)
    moved = part_progress(controller, execution_id)
    can_ask = switch is None and status["state"] == "STARTED"
    notes: dict[str, dict[str, Any]] = {}
    for node in unfinished:
        progress = moved.get(str(node["node_id"]))
        if progress is not None:
            why = PROGRESS_WORDS[progress] + (ASK_AGAIN_WORDS if progress == "RUN_ENDED" and can_ask else "")
            notes[str(node["node_id"])] = {"progress": progress, "codes": [], "why": why}
    for node in [node for node in unfinished if str(node["node_id"]) not in moved][:MAX_WAITING]:
        node_id = str(node["node_id"])
        if switch is not None:
            notes[node_id] = {"waiting": True, "codes": ["CONTROLLER_SWITCH"], "why": CONTROLLER_SWITCH_WORDS[switch]}
            continue
        row = controller.db.query("SELECT node_id,task_id,node_kind,payload_json FROM environment_execution_nodes WHERE execution_id=? AND node_id=?", (execution_id, node_id))
        task_id = str(row[0]["task_id"]) if row and row[0]["task_id"] is not None else None
        if task_id is not None:
            with controller.db.transaction(immediate=False) as connection:
                held = task_holds.is_held(connection, task_id)
                paused = not held and project_holds.pause_of_task(connection, task_id) is not None
            if held or paused:
                notes[node_id] = {"waiting": True, "codes": ["HELD_BY_PERSON"], "why": task_holds.HELD_WORDS if held else project_holds.PAUSED_WORDS}
                continue
        try:
            decision = controller.environment_eligibility(execution_id, node_id)
        except (ConductorError, OSError):
            notes[node_id] = {"waiting": True, "codes": ["UNREADABLE"], "why": UNREADABLE_WORDS}
            continue
        if decision.get("availability") != "AVAILABLE":
            codes = [str(code) for code in decision.get("reason_codes", [])][:6]
            notes[node_id] = {"waiting": True, "codes": codes, "why": " ".join(blocked_words(code) for code in codes[:3]) or GENERIC_BLOCK_WORDS}
            continue
        try:
            _evidence, blockers = controller._environment_dependency_evidence(execution_id, row[0])    # noqa: SLF001 - the same rule the advance uses
        except (ConductorError, KeyError, TypeError, ValueError):
            blockers = ["unreadable"]
        if blockers:
            notes[node_id] = {"waiting": True, "codes": ["DEPENDENCIES_PENDING"], "why": DEPENDENCY_WORDS}
        else:
            notes[node_id] = {"waiting": False, "codes": [], "why": "Ready to start. Ask the controller to start the ready parts."}
    return notes


def repository_choices(controller: Any) -> dict[str, Any]:
    """D7(c): the registered repositories with whether their checkout can be used for a draft now, and why not.  Ids, branch names and plain words only; never a path."""
    from .workstation_setup import checkout_git_state
    rows = controller.db.query("SELECT repository_id,local_checkout,default_branch FROM repositories ORDER BY repository_id LIMIT 65")
    raw = controller.registry_body.get("repositories", {}) if isinstance(getattr(controller, "registry_body", None), dict) else {}
    items: list[dict[str, Any]] = []
    for row in rows[:64]:
        repository_id = str(row["repository_id"])
        profile = raw.get(repository_id, {}) if isinstance(raw, dict) else {}
        environment = profile.get("environment", {}) if isinstance(profile, dict) else {}
        member = environment.get("member_id") if isinstance(environment, dict) else None
        member = member if isinstance(member, str) else repository_id.rsplit("/", 1)[-1].replace("_", "-")
        branch = str(row["default_branch"])
        reason = None
        try:
            facts = checkout_git_state(Path(str(row["local_checkout"])).resolve())
            if facts.get("head_ref") != "refs/heads/" + branch:
                reason = f"Its checkout is not on its registered branch {branch}. Switch it back."
            elif facts.get("dirty"):
                reason = "Its checkout has uncommitted changes. Commit or set them aside."
        except (ConductorError, OSError, ValueError):
            reason = "Its checkout could not be read. Check that the directory exists and is a Git checkout."
        items.append({"repository_id": repository_id, "member_id": member, "default_branch": branch, "available": reason is None, "reason": reason})
    return {"repositories": items, "truncated": len(rows) > 64,
            "note": "Every registered repository must be on its registered branch before an environment can be drafted or confirmed."}
