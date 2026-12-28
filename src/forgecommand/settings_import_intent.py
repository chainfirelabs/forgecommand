"""FC-UPLOAD-INTENT W2: ``settings.import``, the first intent that carries an uploaded file.

The Admin page stages a settings export (``POST /api/v1/uploads``, purpose ``settings.import``), asks for a preview, then confirms with a step-up proof.  The preview and the confirm call the same
functions ``forgecommand settings import`` calls (``SettingsStore.import_plan``, ``import_refusal`` and ``change``), so the differences, the refusals and the CHANGED/outdated rule are the command
line's own.  The plan digest covers the file's SHA-256, the version the file was based on and the computed change; execute rereads the staged bytes, rebuilds the plan and compares.  A refused confirm
leaves the upload for a retry; only an applied (or already-identical) import spends it.  File content is never put in an audit row, a result or an error: names, sizes, digests and setting names are.
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from . import step_up as step_up_module
from . import uploads as uploads_module
from .settings_store import PROJECT_CACHE_CAP, AGENTS_CONFIGURATIONS, AGENTS_ENABLED, AGENTS_SELECTION, ASSESSMENTS, CALLBACK_HTTP, COMMAND_APPROVALS, CONNECTIONS, KEYS_ADMIN_ENTRY, MCP_CONNECTIONS, REMOTE_RESTARTS, REMOTE_SILENT, SKILL_ASSIGNMENTS, SKILLS_REGISTRY, STOP_UNCONFIRMED, VARIANTS, JOBS_COMMAND, JOBS_ASSIGNMENTS, KEYS_OPENBAO, KEYS_STORE_COMMAND, LOCK, MODELS_COMMAND, MODELS_CONNECTIONS, NEW_PROJECTS_DEFAULT, OIDC_COMMAND, OUTDATED, SIGN_IN_OIDC, UNATTENDED_RENEWAL, LockRefused, SettingsError, SettingsOutdated, SettingsPlan, SettingsStore, lock_removal_message

if TYPE_CHECKING:
    from .intents import IntentService, Principal

INTENT = "settings.import"
TARGET = "settings"
PARAMS = {"upload_id", "upload_sha256", "plan_digest", "reason", "step_up"}
REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
UNREADABLE_WORDS = ("The file no longer passes the same checks `forgecommand settings import` makes, so nothing was changed. Make a new preview to see why, fix the file and upload it again.")
CHANGED_WORDS = ("What the controller finds now is not what the preview showed (the settings or the file differ). Nothing was changed. "
                 "Make a new preview and read it again. " + OUTDATED)


# FC-UPLOAD-INTENT W4 (PX-6 D4): an import grants no more than the Admin page's own buttons.  It applies only a setting that has an app intent whose whole rule the settings store's own plan enforces
# (the value is checked, and the lock rule is kept in this module); every other setting that differs is listed, with its command, and left as it was.  A new settings key fails
# tests until it is placed in one of the two tables below.
APPLIED_KEYS: dict[str, str] = {
    CONNECTIONS: "admin.cloud.set_connections",
    LOCK: "admin.cloud.set_lock",               # turning it on only; removing it stays the emergency administrator's and the workstation's (checked in preview and execute)
    NEW_PROJECTS_DEFAULT: "admin.cloud.set_new_projects_default",
    UNATTENDED_RENEWAL: "admin.qualification.set_unattended_renewal",
    PROJECT_CACHE_CAP: "admin.workers.set_cache_setting",       # PX-11 W3: global only, a size in bytes the settings plan range-checks
    AGENTS_ENABLED: "admin.agent_setup.switch",            # the switch only; the settings plan refuses it on while no configuration is chosen
}
WORKSTATION_ONLY: dict[str, str] = {
    SIGN_IN_OIDC: "the sign-in provider is tested against the provider before it is saved (the file cannot carry that test)",
    KEYS_OPENBAO: "it names the stored keys the controller logs in with and has no app intent",
    KEYS_ADMIN_ENTRY: "entering a key on the Admin page is a workstation decision with no app intent",
    REMOTE_SILENT: "no app intent changes it",
    REMOTE_RESTARTS: "restarting model services on a remote machine is turned on only at the workstation",
    SKILLS_REGISTRY: "a skill's package must be validated and its enabling gated; the file carries neither",
    MCP_CONNECTIONS: "a tool-server connection is probed and gated by its own intent; the file carries neither",
    SKILL_ASSIGNMENTS: "an assignment is judged for the person's rights on each skill and project by its own intent",
    COMMAND_APPROVALS: "approving a script is an exact-script decision made with its own step-up; there is no import",
    VARIANTS: "adopting a variant is judged against the controller's records and Git by its own intent",
    MODELS_CONNECTIONS: "a model connection is checked against its qualification and the job lists by its own intent",
    JOBS_ASSIGNMENTS: "a job list is checked against the model connections and routes by its own intent",
    ASSESSMENTS: "an assessment connection is probed by its own intent",
    AGENTS_CONFIGURATIONS: "a configuration is registered with its digest and checks by its own intent",
    AGENTS_SELECTION: "which configuration applies is chosen with its own checks by its own intent",
    STOP_UNCONFIRMED: "no app intent changes it",
    CALLBACK_HTTP: "plain-http callbacks are a deployment decision with no app intent",
}
_NARROW_COMMANDS = {SIGN_IN_OIDC: OIDC_COMMAND, KEYS_OPENBAO: KEYS_STORE_COMMAND, MODELS_CONNECTIONS: MODELS_COMMAND, JOBS_ASSIGNMENTS: JOBS_COMMAND}
IMPORT_COMMAND = "forgecommand settings import (example: forgecommand settings import settings-export.json)"


def skipped_entries(keys: list[str]) -> list[dict[str, str]]:
    return [{"key": key, "command": _NARROW_COMMANDS.get(key, IMPORT_COMMAND)} for key in keys]


def skipped_lines(keys: list[str]) -> list[str]:
    return [f"Not changed here (change at the workstation): {key}: `{item['command']}`" for key, item in zip(keys, skipped_entries(keys), strict=True)]


def not_applied_words(keys: list[str]) -> str:
    count = len(keys)
    return (f"{count} setting{'s' if count != 1 else ''} in the file {'were' if count != 1 else 'was'} not changed, because the Admin page has no button for {'them' if count != 1 else 'it'}: "
            f"{', '.join(keys)}. Change {'them' if count != 1 else 'it'} at the workstation command line (see each one's command).")


def only_skipped_words(keys: list[str]) -> str:
    return "Nothing in this file can be imported here. " + not_applied_words(keys) + " Nothing was changed."


def _intents() -> Any:
    from . import intents
    return intents


def validate(service: IntentService, target: str, params: dict[str, Any]) -> None:
    intents = _intents()
    if target != TARGET:
        raise intents.IntentInvalid(f"The target of this change is {TARGET!r}.")
    extra = sorted(set(params) - PARAMS)
    if extra:
        raise intents.IntentInvalid(f"params has unsupported field(s): {', '.join(str(item)[:40] for item in extra)}. Give upload_id, upload_sha256, plan_digest (from the preview), reason and step_up.")
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > REASON_LIMIT or any(ord(char) < 32 for char in reason)):
        raise intents.IntentInvalid(f"params.reason is one line of at most {REASON_LIMIT} characters.")
    digest = params.get("plan_digest")
    if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
        raise intents.IntentInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")
    if params.get("step_up") is not None and not isinstance(params["step_up"], str):
        raise intents.IntentInvalid("params.step_up is the proof from the confirmation step.")
    service.upload_for(INTENT, params)


def facts(service: IntentService, target: str, params: dict[str, Any]) -> dict[str, Any]:
    """The staged file only (its digest, size and name).  The settings' own state is judged again at confirm, in the command line's words, so a moved base reads as CHANGED, not as a stale page."""
    resolved = service.upload_for(INTENT, params)
    return {"upload_sha256": resolved.sha256, "size": resolved.size, "name": resolved.name}


def _store(service: IntentService) -> SettingsStore:
    return SettingsStore(service.db)


def _plan(service: IntentService, params: dict[str, Any]) -> tuple[Any, SettingsPlan | None, dict[str, Any], str | None, list[str]]:
    """(resolved upload, the plan or None, the updates, the plain refusal or None, the skipped keys).  Only the keys of APPLIED_KEYS are planned, and the refusal judges only them.  Reads the staged bytes (re-checked against the SHA-256) and parses them; nothing is written."""
    intents = _intents()
    resolved = service.upload_for(INTENT, params)
    raw = service.read_upload(resolved)
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return resolved, None, {}, "This file is not valid JSON, so it is not a settings export. Nothing was changed. Create one with: forgecommand settings export settings.json", []
    del raw
    try:
        plan, updates, skipped = _store(service).import_plan_filtered(document, frozenset(APPLIED_KEYS))
    except SettingsOutdated as exc:
        return resolved, None, {}, str(exc), []
    except SettingsError as exc:
        return resolved, None, {}, str(exc), []
    except intents.ConductorError as exc:
        return resolved, None, {}, str(exc)[:600], []
    return resolved, plan, updates, _store(service).import_refusal(plan), skipped


def _may_remove_lock(principal: Any) -> bool:
    return principal.auth_method in {"emergency", "local", "socket"}


def applied_reason(params: dict[str, Any], resolved: Any) -> str:
    return ((params.get("reason") or "").strip() or f"imported from {resolved.name}")[:300]


def plan_digest(resolved: Any, plan: SettingsPlan, skipped: list[str], params: dict[str, Any], principal: Any) -> str:
    """S4: the canonical envelope (``uploads.envelope_digest``): the intent type, the target, the upload's id and SHA-256, every parameter that is applied (the recorded reason, and whether the
    request may remove the lock) and the base state (the version the file was based on, the before and after of each changed setting, and the skipped list)."""
    base = {"based_on": plan.based_on, "changed": {key: [plan.before.get(key), plan.after.get(key)] for key in plan.changed}, "skipped": sorted(skipped)}
    return uploads_module.envelope_digest(INTENT, TARGET, resolved.upload_id, resolved.sha256, resolved.size, {"reason": applied_reason(params, resolved), "may_remove_lock": _may_remove_lock(principal)}, base)


def _upload_record(resolved: Any) -> dict[str, Any]:
    return {"upload_id": resolved.upload_id, "purpose": INTENT, "size": resolved.size, "sha256": resolved.sha256, "name": resolved.name}


def preview(service: IntentService, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
    """What importing the staged file would change, in the command line's words, with the digest the confirm must carry."""
    validate(service, target, params)
    resolved, plan, _updates, refusal, skipped = _plan(service, params)
    name = re.sub(r"[^\x20-\x7e]", "?", str(resolved.name))[:120]
    head = f"The file {name} ({resolved.size} bytes, SHA-256 {resolved.sha256[:16]}…)"
    view: dict[str, Any] = {"title": "Import a settings file", "changes": [], "warnings": [], "blocked": None, "ends_your_session": False, "confirm_label": "Import these settings",
                            "upload": {"name": name, "size": resolved.size, "sha256": resolved.sha256}}
    if plan is None:
        view["changes"] = [head + " was read."]
        view["blocked"] = refusal
        return view
    view["changes"] = [f"{head} differs from the current settings (version {plan.based_on}):", *plan.lines, *plan.notes] if plan.changed else [head + " holds the settings the controller already has."]
    if skipped:
        view["skipped"] = skipped_entries(skipped)
    if refusal is not None:
        view["blocked"] = refusal
    elif not plan.changed and skipped:
        view["blocked"] = only_skipped_words(skipped)
    elif not plan.changed:
        view["blocked"] = "the file holds the settings the controller already has; nothing would change."
    elif plan.before.get(LOCK) and not plan.after.get(LOCK) and not _may_remove_lock(principal):
        view["blocked"] = lock_removal_message()
    view["plan_digest"] = plan_digest(resolved, plan, skipped, params, principal)
    return view


def execute(service: IntentService, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
    intents = _intents()
    resolved, plan, updates, refusal, skipped = _plan(service, params)
    if plan is None:
        if OUTDATED in str(refusal):
            raise intents.IntentConflict(str(refusal))
        raise intents.IntentInvalid(UNREADABLE_WORDS)      # (the preview shows the file's own problem to the person who sent it; the stored failure never repeats the file's values)
    if refusal is not None:
        raise intents.IntentInvalid(refusal if plan.blocked is None else UNREADABLE_WORDS)
    shown = params.get("plan_digest")
    if shown is None:
        raise intents.IntentInvalid("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back.")
    if shown != plan_digest(resolved, plan, skipped, params, principal):
        raise intents.IntentConflict(CHANGED_WORDS)
    if not plan.changed and skipped:
        raise intents.IntentInvalid(only_skipped_words(skipped))
    if not plan.changed:
        raise intents.IntentInvalid("The file holds the settings the controller already has, so there is nothing to change. Nothing was changed.")
    if plan.before.get(LOCK) and not plan.after.get(LOCK) and not _may_remove_lock(principal):
        raise intents.IntentForbidden(lock_removal_message())
    viewer = service.viewer(principal)
    if viewer.account is None:
        raise intents.IntentForbidden("This device does not belong to a person's account, so it cannot import settings. Nothing was changed.")
    proof = service._consume_step_up(principal, step_up_module.SETTINGS_IMPORT, shown, params, {"account_id": str(viewer.account["account_id"])})  # noqa: SLF001 - same-package private reuse by the settings import intent (part 57 join)
    reason = applied_reason(params, resolved)
    try:
        done = _store(service).change(updates, based_on=plan.based_on, actor=principal.principal_id, reason=reason, may_remove_lock=_may_remove_lock(principal),
                                      audit_extra={"actor_role": "admin", "account_id": str(viewer.account["account_id"]), "reauthenticated_by": proof["reauthenticated_by"],
                                                   "step_up_id": proof["step_up_id"], "upload": _upload_record(resolved)})
    except SettingsOutdated as exc:
        raise intents.IntentConflict(str(exc)) from None
    except LockRefused as exc:
        raise intents.IntentForbidden(str(exc)) from None
    except SettingsError as exc:
        raise intents.IntentInvalid(str(exc)[:900]) from None
    service.spend_upload(resolved)
    count = len(done["changed"])
    return {"version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"], "plan_digest": shown,
            "skipped": skipped_entries(skipped),
            "words": f"Imported: {count} setting{'s' if count != 1 else ''} changed." + (" " + not_applied_words(skipped) if skipped else ""), "upload": _upload_record(resolved)}
