"""The controller's stored settings, versioned (Stage 17a.3, D-027 and D-028).

The controller's durable state is the source of truth for these settings.  Every change appends one immutable version (the whole settings
document, its digest, who changed it, when and why); reading returns the newest version and its number; a change names the version it was
based on and is refused when that is no longer the newest.  With nothing stored the built-in defaults apply: cloud connections off and the
air-gapped lock off.  That holds on a fresh install and on an upgrade alike, because nothing is ever inferred from existing configuration.

Reading never raises: a record that cannot be read, fails its digest or holds an unknown key or value is reported as unreadable and the
caller must treat cloud connections as off (``SettingsRecord.cloud_connections_on`` is False).  The lock wins over everything: while it is
set, connections are off and cannot be turned on.

A document stored before a setting existed (version 1 of Stage 17a.3 held exactly two keys) is still read: the keys it lacks take their defaults, and its digest is
the digest of the document as it was stored.  Nothing here holds a key, a token, a client secret or a passphrase (the provider setting names where a client secret is
read from, never the secret); the export is plain settings.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from . import agent_configurations as agents_module
from . import connections as connections_module
from . import assessment_connections as assessments_module
from . import key_rules
from . import oidc as oidc_module
from . import skill_assignments as assignments_module
from . import skill_commands as commands_module
from . import skill_store as skill_module
from . import skill_variants as variants_module
from . import starter_skills
from .errors import ConductorError

POLICY = "settings-1"
CONNECTIONS = "cloud.connections"
LOCK = "cloud.air_gapped_lock"
NEW_PROJECTS_DEFAULT = "cloud.new_projects_default"
SIGN_IN_OIDC = "sign_in.oidc"
MODELS_CONNECTIONS = "models.connections"
JOBS_ASSIGNMENTS = "jobs.assignments"
KEYS_ADMIN_ENTRY = "keys.admin_entry"
KEYS_OPENBAO = "keys.openbao"
REMOTE_SILENT = "remote.silent_machine"
REMOTE_RESTARTS = "remote.service_restarts"
SKILLS_REGISTRY = skill_module.SKILLS_ARE
MCP_CONNECTIONS = skill_module.CONNECTIONS_ARE
SKILL_ASSIGNMENTS = assignments_module.SETTING
STOP_UNCONFIRMED = "work.stop_unconfirmed_after_seconds"
COMMAND_APPROVALS = commands_module.SETTING
VARIANTS = variants_module.SETTING
ASSESSMENTS = assessments_module.SETTING
CALLBACK_HTTP = "jobs.callback_plain_http"
UNATTENDED_RENEWAL = "qualification.unattended_renewal"   # FC-QUAL-FAST QF-6c: off by default; on lets a later slice renew an expiring qualification without a person (this slice only holds the setting)
PROJECT_CACHE_CAP = "workers.project_cache_cap_bytes"   # PX-11 W3 (D5 r1): the per-machine project cache cap, one global setting; 0 = off
AGENTS_ENABLED = agents_module.ENABLED
AGENTS_CONFIGURATIONS = agents_module.SETTING
AGENTS_SELECTION = agents_module.SELECTION
# Nothing is assumed: no model connection exists and no job has an entry until a person makes one (D-038); no key can be entered on the Admin page and no key store is set (D-040).
# Stage 18a (D-044): what happens to a step whose machine went silent: it is tried again on another qualified machine (retry, the default) or a person is offered the retry (offer).
# Stage 18c (D-046): restarting the model services declared on a remote machine is off, and only the workstation turns it on.
# FC-20.1 (D-050): no skill and no tool-server connection is registered until a person registers one, and registering grants no permission.
# FC-20.3 (D-052): nothing is assigned to anyone until a person assigns it, and an assignment loads nothing.
# FC-23.1 (D-070): no skill script may run until an administrator, at the controller's own command line, approves that exact script of that exact package; an approval grants nothing by itself.
# FC-24 (D-073): no skill has a derived variant until a person adopts one the pipeline produced and approved; a variant grants nothing and is never edited, only revoked.
# FC-27.1 (D-076): no assessment connection exists until an administrator registers one; registering one calls nothing, and no run is ever started by it.
# FC-28 (D-084): job-completion callbacks use https only; plain http is a deployment decision, off until an administrator turns it on, and it still needs the same opt-in on each principal.
# FC-34.1 (D-089): no agent configuration is applied until a person registers one, chooses it and switches the feature on; the switch is off by default, and a configuration only narrows.
# FC-22.4 (D-067): how long a stop request may stand before the Agent Map says "Unable to confirm the stop"; it only changes what is shown, never the task.
STOP_UNCONFIRMED_DEFAULT, STOP_UNCONFIRMED_MIN, STOP_UNCONFIRMED_MAX = 120, 30, 3_600
PROJECT_CACHE_CAP_DEFAULT, PROJECT_CACHE_CAP_MAX = 10 * 1024 ** 3, 1024 ** 4
DEFAULTS: dict[str, Any] = {CONNECTIONS: "off", LOCK: False, NEW_PROJECTS_DEFAULT: "local", SIGN_IN_OIDC: None, MODELS_CONNECTIONS: [], JOBS_ASSIGNMENTS: {},
                            KEYS_ADMIN_ENTRY: "off", KEYS_OPENBAO: None, REMOTE_SILENT: "retry", REMOTE_RESTARTS: "off", SKILLS_REGISTRY: [], MCP_CONNECTIONS: [], SKILL_ASSIGNMENTS: [],
                            STOP_UNCONFIRMED: STOP_UNCONFIRMED_DEFAULT, COMMAND_APPROVALS: [], VARIANTS: [], ASSESSMENTS: [], CALLBACK_HTTP: "off", UNATTENDED_RENEWAL: "off",
                            AGENTS_ENABLED: "off", AGENTS_CONFIGURATIONS: [], AGENTS_SELECTION: agents_module.default_selection(),
                            PROJECT_CACHE_CAP: PROJECT_CACHE_CAP_DEFAULT}
LEGACY_KEYS = frozenset({CONNECTIONS, LOCK})      # the keys of a document stored by Stage 17a.3 (before the settings of Stage 17a.5 and 17b.1)
PRE_JOBS_KEYS = frozenset({CONNECTIONS, LOCK, NEW_PROJECTS_DEFAULT, SIGN_IN_OIDC})   # the keys of a document stored by Stage 17a.5 (before the model connections and job lists of 17b.1)
PRE_KEYS_KEYS = frozenset({CONNECTIONS, LOCK, NEW_PROJECTS_DEFAULT, SIGN_IN_OIDC, MODELS_CONNECTIONS, JOBS_ASSIGNMENTS})   # the keys of a document stored by Stage 17b.1 (before the stored keys of 17b.2)
PRE_REMOTE_KEYS = frozenset({CONNECTIONS, LOCK, NEW_PROJECTS_DEFAULT, SIGN_IN_OIDC, MODELS_CONNECTIONS, JOBS_ASSIGNMENTS, KEYS_ADMIN_ENTRY, KEYS_OPENBAO})   # a document stored by Stage 17b.2 to 17b.3 (before 18a)
PRE_RESTARTS_KEYS = PRE_REMOTE_KEYS | {REMOTE_SILENT}   # a document stored by Stage 18a and 18b (before the model service restarts of 18c)
PRE_SKILLS_KEYS = PRE_RESTARTS_KEYS | {REMOTE_RESTARTS}   # a document stored from Stage 18c until FC-20.1 (before the skill and tool-server connection lists of FC-20.1); an older build refuses a document that has the two newer keys
PRE_ASSIGNMENTS_KEYS = PRE_SKILLS_KEYS | {SKILLS_REGISTRY, MCP_CONNECTIONS}   # a document stored from FC-20.1 until FC-20.3 (before the assignments of FC-20.3); an older build refuses a document that has the newer key
PRE_STOP_KEYS = PRE_ASSIGNMENTS_KEYS | {SKILL_ASSIGNMENTS}   # a document stored from FC-20.3 until FC-22.4 (before the stop-unconfirmed deadline); an older build refuses a document that has the newer key
PRE_COMMAND_APPROVALS_KEYS = PRE_STOP_KEYS | {STOP_UNCONFIRMED}   # a document stored from FC-22.4 until FC-23.1 (before the command approvals of FC-23.1); an older build refuses a document that has the newer key
PRE_VARIANTS_KEYS = PRE_COMMAND_APPROVALS_KEYS | {COMMAND_APPROVALS}   # a document stored from FC-23.1 until FC-24 (before the skill variants of FC-24); an older build refuses a document that has the newer key
PRE_ASSESSMENTS_KEYS = PRE_VARIANTS_KEYS | {VARIANTS}   # a document stored from FC-24 until FC-27.1 (before the assessment connections of FC-27.1); an older build refuses a document that has the newer key
PRE_CALLBACK_HTTP_KEYS = PRE_ASSESSMENTS_KEYS | {ASSESSMENTS}   # a document stored from FC-27.1 until FC-28 (before the plain-http callback setting of FC-28); an older build refuses a document that has the newer key
AGENT_KEYS = frozenset({AGENTS_ENABLED, AGENTS_CONFIGURATIONS, AGENTS_SELECTION})   # the keys FC-34.1 added
PRE_AGENTS_KEYS = PRE_CALLBACK_HTTP_KEYS | {CALLBACK_HTTP}   # a document stored from FC-28 until FC-34.1 (before the agent configuration settings of FC-34.1); an older build refuses a document that has the newer keys
PRE_UNATTENDED_KEYS = PRE_AGENTS_KEYS | AGENT_KEYS   # a document stored from FC-34.1 until FC-QUAL-FAST QF-6c (before the unattended-renewal setting); an older build refuses a document that has the newer key
PRE_CACHE_KEYS = PRE_UNATTENDED_KEYS | {UNATTENDED_RENEWAL}   # a document stored from QF-6c until PX-11 W3 (before the two project-cache settings); an older build refuses a document that has the newer keys
SILENT_VALUES = ("retry", "offer")
# The keys ``forgecommand settings set`` takes itself (the other settings have their own command); its help names these.
SETTINGS_SET_KEYS = (CONNECTIONS, LOCK, NEW_PROJECTS_DEFAULT, KEYS_ADMIN_ENTRY, REMOTE_SILENT, REMOTE_RESTARTS, STOP_UNCONFIRMED, CALLBACK_HTTP, UNATTENDED_RENEWAL, AGENTS_ENABLED, PROJECT_CACHE_CAP)
STRUCTURED_KEYS = frozenset({SIGN_IN_OIDC, MODELS_CONNECTIONS, JOBS_ASSIGNMENTS, KEYS_OPENBAO, SKILLS_REGISTRY, MCP_CONNECTIONS, SKILL_ASSIGNMENTS, COMMAND_APPROVALS, VARIANTS, ASSESSMENTS, AGENTS_CONFIGURATIONS, AGENTS_SELECTION})   # settings that hold several values and have their own command
CONNECTION_VALUES = ("off", "on")
NEW_PROJECTS_VALUES = ("local", "cloud")
SETTING_WORDS = {
    CONNECTIONS: "Cloud connections (agent command-line tools and hosted APIs)",
    LOCK: "Air-gapped lock (forbids every cloud connection)",
    NEW_PROJECTS_DEFAULT: "New projects on the request form",
    SIGN_IN_OIDC: "Sign-in with an identity provider",
    MODELS_CONNECTIONS: "Model connections",
    JOBS_ASSIGNMENTS: "Job lists",
    KEYS_ADMIN_ENTRY: "Entering a key on the Admin page",
    KEYS_OPENBAO: "Key store (OpenBao/Vault-compatible)",
    REMOTE_SILENT: "A step whose machine went silent",
    REMOTE_RESTARTS: "Restarting the model services declared on a remote machine",
    SKILLS_REGISTRY: "Skills registered with the controller",
    MCP_CONNECTIONS: "Tool-server (MCP) connections",
    SKILL_ASSIGNMENTS: "Skill and tool-server assignments",
    COMMAND_APPROVALS: "Approved skill commands",
    VARIANTS: "Adopted skill variants (derived instruction files for one agent tool)",
    ASSESSMENTS: "Security-assessment connections (the controller's own calls to an assessment service)",
    CALLBACK_HTTP: "Job-completion callbacks over plain http",
    UNATTENDED_RENEWAL: "Unattended renewal of an expiring model qualification",
    AGENTS_ENABLED: "Agent configurations (narrowing what the planner, the reviewer and workers are given)",
    AGENTS_CONFIGURATIONS: "Registered agent configurations",
    AGENTS_SELECTION: "Which agent configuration applies to which work",
    PROJECT_CACHE_CAP: "Project copy cache on each machine (the most disk one machine keeps for shipped project copies; 0 turns it off)",
    STOP_UNCONFIRMED: "How long a stop request may stand before the Agent Map says the stop is unconfirmed",
}
OIDC_COMMAND = "forgecommand sign-in oidc configure"
MODELS_COMMAND = "forgecommand models add"
JOBS_COMMAND = "forgecommand jobs assign"
KEYS_STORE_COMMAND = "forgecommand secrets store set"
EXPORT_KIND = "forgecommand-settings"
EXPORT_SCHEMA = "1.0"
OUTDATED = "These settings changed since you looked; review them again."
LOCK_REMOVAL_COMMAND = "forgecommand settings set cloud.air_gapped_lock false"
MAX_HISTORY = 50
MAX_DOCUMENT_BYTES = 262_144     # the most one stored settings document may hold, 256 KiB (the column limit set by migration 059); a change that would pass it is refused in plain words before it is stored


class SettingsError(ConductorError):
    """A plain refusal about the stored settings; nothing was changed."""


class SettingsInvalid(SettingsError):
    """A setting name or value that is not allowed."""


class SettingsOutdated(SettingsError):
    """The change was based on a version that is no longer the newest."""


class LockRefused(SettingsError):
    """The air-gapped lock may only be removed at the workstation command line or by the emergency administrator."""


def defaults() -> dict[str, Any]:
    """A fresh copy of the built-in defaults (the structured values are never shared)."""
    return copy.deepcopy(DEFAULTS)


def _size_words(value: Any) -> str:
    for unit, name in ((1024 ** 4, "TiB"), (1024 ** 3, "GiB"), (1024 ** 2, "MiB")):
        if isinstance(value, int) and value >= unit:
            amount = value / unit
            return f"{amount:g} {name}" if amount == int(amount) else f"{amount:.2f} {name}"
    return f"{value} bytes"


def _parse_size(key: str, raw: Any, low: int, high: int, example: str) -> int:
    """A size in bytes: a whole number, or a number with KiB/MiB/GiB/TiB (or K/M/G/T) as a person types it."""
    value: int | None = None
    if isinstance(raw, int) and not isinstance(raw, bool):
        value = raw
    elif isinstance(raw, str):
        match = re.fullmatch(r"\s*(\d{1,15})\s*([kmgt]?)(?:i?b)?\s*", raw.lower())
        if match:
            value = int(match.group(1)) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[match.group(2)]
    if value is None or not low <= value <= high:
        floor = "0 (off) or " if low == 0 else ""
        raise SettingsInvalid(f"{key} is a size in bytes (or with KiB, MiB, GiB, TiB), {floor}from {_size_words(low) if low else '1 byte'} to {_size_words(high)}, not {str(raw)[:40]!r}. "
                              f"Nothing was changed. Example: forgecommand settings set {key} {example}")
    return value


def display_lines(lines: Any) -> list[str]:
    """The change lines a person reads at a terminal: the whole-setting line of a model-connection or job-list change (every connection, or all four job lists, before and after)
    is left out, because the lines that follow it name only what changes.  The stored plan and the JSON keep every line."""
    skipped = tuple(f"{SETTING_WORDS[key]}: " for key in (MODELS_CONNECTIONS, JOBS_ASSIGNMENTS))
    return [str(line) for line in lines or [] if not str(line).startswith(skipped)]


def value_words(key: str, value: Any) -> str:
    if key == MODELS_CONNECTIONS:
        return connections_module.words_connections(value)
    if key == JOBS_ASSIGNMENTS:
        return connections_module.words_jobs(value)
    if key == LOCK:
        return "on (every cloud connection is forbidden)" if value else "off"
    if key == KEYS_ADMIN_ENTRY:
        return ("on (an administrator who is a person can enter or rotate a key on the Admin page)" if value == "on" else "off (keys are entered at the workstation command line only)")
    if key == KEYS_OPENBAO:
        return "none" if not value else f"{value.get('address')} (AppRole mount {value.get('approle_mount')}; role ID in `{value.get('role_id_key')}`, secret ID in `{value.get('secret_id_key')}`)"
    if key == REMOTE_SILENT:
        return ("retry (the step is tried again on another qualified machine, within its attempt limit)" if value == "retry" else
                "offer (the step stops and a person is offered the retry)")
    if key == STOP_UNCONFIRMED:
        return f"{value} seconds (after this long without a confirmed stop, the Agent Map says it is unable to confirm the stop)"
    if key == SKILLS_REGISTRY:
        return skill_module.words_skills(value)
    if key == MCP_CONNECTIONS:
        return skill_module.words_connections(value)
    if key == SKILL_ASSIGNMENTS:
        return assignments_module.words_assignments(value)
    if key == COMMAND_APPROVALS:
        return commands_module.words_approvals(value)
    if key == VARIANTS:
        return variants_module.words_variants(value)
    if key == ASSESSMENTS:
        return assessments_module.words_connections(value)
    if key == CALLBACK_HTTP:
        return ("on (a job-completion callback may use plain http, but only for an automation principal whose administrator also allowed http for it)" if value == "on"
                else "off (job-completion callbacks use https only)")
    if key == UNATTENDED_RENEWAL:
        return ("on (the controller starts a renewal of an expiring model qualification by itself when nothing is queued or running; it may leave activating the result to a person; a model that fails the checks stops taking work until it passes again)" if value == "on"
                else "off (you are asked to renew an expiring model qualification)")
    if key == PROJECT_CACHE_CAP:
        return "0 (off: no machine keeps project copies for later jobs)" if value == 0 else f"{_size_words(value)} per machine ({value} bytes)"
    if key == AGENTS_ENABLED:
        return agents_module.words_enabled(value)
    if key == AGENTS_CONFIGURATIONS:
        return agents_module.words_configurations(value)
    if key == AGENTS_SELECTION:
        return agents_module.words_selection(value)
    if key == REMOTE_RESTARTS:
        return ("on (an administrator or an operator can ask for a declared model service to be restarted on a remote machine)" if value == "on"
                else "off (no model service is restarted on a remote machine, whatever is declared)")
    if key == NEW_PROJECTS_DEFAULT:
        return ("cloud (the request form pre-selects cloud planning and review)" if value == "cloud"
                else "local (the request form does not pre-select cloud; the person chooses)")
    if key == SIGN_IN_OIDC:
        return oidc_module.words(value)
    return "on" if value == "on" else "off"


def audit_value(key: str, value: Any) -> Any:
    """A setting's value as the audit trail keeps it: the structured provider setting is reduced to what identifies it (never more than the digest of the rest)."""
    if key == SIGN_IN_OIDC:
        return oidc_module.audit_summary(value)
    if key in (SKILLS_REGISTRY, MCP_CONNECTIONS):
        return skill_module.audit_summary(value)    # (ids, statuses, digests and key names, never a command or an address; bounded)
    if key == COMMAND_APPROVALS:
        return commands_module.audit_summary(value)    # (ids, skills, asset names, short digests and who approved; never a template or a script)
    if key == VARIANTS:
        return variants_module.audit_summary(value)    # (ids, skills, kinds, short digests, the task and who adopted; never a note or a file)
    if key == ASSESSMENTS:
        return assessments_module.audit_summary(value)    # (ids, statuses, scopes, key names, target counts and profile names; never an address or a profile's options)
    if key == AGENTS_CONFIGURATIONS:
        return agents_module.audit_summary_configurations(value)    # (ids, versions, short digests and adapters; never the instructions)
    if key == SKILL_ASSIGNMENTS:
        return assignments_module.audit_summary(value)    # (subjects, targets and effects, checked identifiers; bounded)
    return connections_module.audit_summary(value) if key == MODELS_CONNECTIONS else value   # (keys.openbao names the store and two key names, never a value)


def digest_of_values(values: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(dict(values), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def parse_value(key: str, raw: Any) -> Any:
    """The stored form of one setting from what a person typed or a file held; refuses anything else in plain words."""
    if key == CONNECTIONS:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{CONNECTIONS} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {CONNECTIONS} on")
        return text
    if key == LOCK:
        if isinstance(raw, bool):
            return raw
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text in {"true", "on", "yes"}:
            return True
        if text in {"false", "off", "no"}:
            return False
        raise SettingsInvalid(f"{LOCK} is either true or false, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {LOCK} true")
    if key == NEW_PROJECTS_DEFAULT:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in NEW_PROJECTS_VALUES:
            raise SettingsInvalid(f"{NEW_PROJECTS_DEFAULT} is either local or cloud, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {NEW_PROJECTS_DEFAULT} cloud")
        return text
    if key == SIGN_IN_OIDC:
        if raw is None or (isinstance(raw, str) and raw.strip().lower() in {"off", "none"}):
            return None
        if not isinstance(raw, dict):
            raise SettingsInvalid(f"{SIGN_IN_OIDC} is set with its own command, because it holds several values: {OIDC_COMMAND} (or `forgecommand sign-in oidc disable` to turn it off). Nothing was changed.")
        try:
            return oidc_module.canonical_config(raw)
        except oidc_module.OidcConfigInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == REMOTE_SILENT:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in SILENT_VALUES:
            raise SettingsInvalid(f"{REMOTE_SILENT} is either retry or offer, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {REMOTE_SILENT} offer")
        return text
    if key == STOP_UNCONFIRMED:
        if isinstance(raw, bool) or not isinstance(raw, int) or not STOP_UNCONFIRMED_MIN <= raw <= STOP_UNCONFIRMED_MAX:
            raise SettingsInvalid(f"{STOP_UNCONFIRMED} is a whole number of seconds from {STOP_UNCONFIRMED_MIN} to {STOP_UNCONFIRMED_MAX:,}, not {str(raw)[:40]!r}. Nothing was changed. "
                                  f"Example: forgecommand settings set {STOP_UNCONFIRMED} 120")
        return raw
    if key == REMOTE_RESTARTS:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{REMOTE_RESTARTS} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {REMOTE_RESTARTS} on")
        return text
    if key == CALLBACK_HTTP:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{CALLBACK_HTTP} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {CALLBACK_HTTP} on")
        return text
    if key == UNATTENDED_RENEWAL:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{UNATTENDED_RENEWAL} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {UNATTENDED_RENEWAL} on")
        return text
    if key == PROJECT_CACHE_CAP:
        return _parse_size(key, raw, 0, PROJECT_CACHE_CAP_MAX, "10GiB")
    if key == AGENTS_ENABLED:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{AGENTS_ENABLED} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {AGENTS_ENABLED} on")
        return text
    if key in (AGENTS_CONFIGURATIONS, AGENTS_SELECTION):
        try:
            return agents_module.canonical_records(raw) if key == AGENTS_CONFIGURATIONS else agents_module.canonical_selection(raw)
        except agents_module.AgentConfigurationInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == KEYS_ADMIN_ENTRY:
        text = str(raw).strip().lower() if isinstance(raw, str) else None
        if text not in CONNECTION_VALUES:
            raise SettingsInvalid(f"{KEYS_ADMIN_ENTRY} is either on or off, not {str(raw)[:40]!r}. Nothing was changed. Example: forgecommand settings set {KEYS_ADMIN_ENTRY} on")
        return text
    if key == KEYS_OPENBAO:
        if isinstance(raw, dict):
            try:
                return key_rules.canonical_openbao(raw)
            except key_rules.KeyInvalid as exc:
                raise SettingsInvalid(str(exc)) from None
        if raw is None or (isinstance(raw, str) and raw.strip().lower() in {"off", "none"}):
            return None
        raise SettingsInvalid(f"{KEYS_OPENBAO} holds several values and has its own command: {KEYS_STORE_COMMAND} (or `forgecommand secrets store clear`). Nothing was changed.")
    if key == MODELS_CONNECTIONS:
        try:
            value = connections_module.canonical_connections(raw)
        except connections_module.ConnectionInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
        if len(json.dumps(value, sort_keys=True, separators=(",", ":"))) > connections_module.MAX_ENCODED_BYTES:
            raise SettingsInvalid("The model connections are too large to keep. Remove one you do not use (forgecommand models remove). Nothing was changed.")
        return value
    if key == JOBS_ASSIGNMENTS:
        try:
            return connections_module.canonical_assignments(raw)
        except connections_module.ConnectionInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key in (SKILLS_REGISTRY, MCP_CONNECTIONS):
        try:
            return skill_module.canonical_skills(raw) if key == SKILLS_REGISTRY else skill_module.canonical_connections(raw)
        except skill_module.SkillEntryInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == SKILL_ASSIGNMENTS:
        try:
            return assignments_module.canonical_assignments(raw)
        except skill_module.SkillEntryInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == COMMAND_APPROVALS:
        try:
            return commands_module.canonical_approvals(raw)
        except skill_module.SkillEntryInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == VARIANTS:
        try:
            return variants_module.canonical_variants(raw)
        except skill_module.SkillEntryInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    if key == ASSESSMENTS:
        try:
            return assessments_module.canonical_connections(raw)
        except skill_module.SkillEntryInvalid as exc:
            raise SettingsInvalid(str(exc)) from None
    raise SettingsInvalid(f"{str(key)[:60]!r} is not a setting this controller has. The settings are: {', '.join(DEFAULTS)}. Nothing was changed.")


def checked_updates(updates: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(updates, Mapping) or not updates:
        raise SettingsInvalid("There is nothing to change: name at least one setting. Nothing was changed.")
    return {str(key): parse_value(str(key), value) for key, value in updates.items()}


def _strict_values(document: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """A stored document as exact values, ``(values, stored)``: ``values`` holds every setting (a key the document predates takes its default) and ``stored`` holds only the keys
    the document had, which is what its digest covers.  Raises ``SettingsInvalid`` for a missing or unknown key or a value that is not in its canonical form."""
    if not isinstance(document, dict) or set(document) not in (set(DEFAULTS), set(PRE_CACHE_KEYS), set(PRE_UNATTENDED_KEYS), set(PRE_AGENTS_KEYS), set(PRE_CALLBACK_HTTP_KEYS), set(PRE_ASSESSMENTS_KEYS), set(PRE_VARIANTS_KEYS), set(PRE_COMMAND_APPROVALS_KEYS), set(PRE_STOP_KEYS), set(PRE_ASSIGNMENTS_KEYS), set(PRE_SKILLS_KEYS), set(PRE_RESTARTS_KEYS), set(PRE_REMOTE_KEYS), set(PRE_KEYS_KEYS), set(PRE_JOBS_KEYS), set(LEGACY_KEYS)):
        raise SettingsInvalid("the stored settings do not hold exactly the known settings")
    stored = {key: parse_value(key, document[key]) for key in document}
    for key in document:
        if document[key] != stored[key] or (key == LOCK and document[key] is not stored[key]):
            raise SettingsInvalid("a stored setting is not in its canonical form")
    return {**defaults(), **stored}, stored


@dataclass(frozen=True)
class SettingsRecord:
    """The newest settings.  ``version`` 0 means nothing was ever stored (the built-in defaults)."""
    version: int
    values: dict[str, Any]
    digest: str | None
    changed_at: str | None
    changed_by: str | None
    reason: str | None
    readable: bool = True
    problem: str | None = None

    @property
    def locked(self) -> bool:
        return not self.readable or bool(self.values.get(LOCK))

    @property
    def cloud_connections_on(self) -> bool:
        """True only for a readable record that says on while the lock is off.  Anything else is off."""
        return self.readable and self.values.get(CONNECTIONS) == "on" and self.values.get(LOCK) is False

    @property
    def new_projects_default(self) -> str:
        """``cloud`` only for a readable record that says so; anything else is ``local`` (the request form pre-selects nothing)."""
        return "cloud" if self.readable and self.values.get(NEW_PROJECTS_DEFAULT) == "cloud" else "local"

    @property
    def oidc(self) -> dict[str, Any] | None:
        """The sign-in provider setting, or ``None`` when it is off or the record cannot be trusted."""
        return dict(self.values[SIGN_IN_OIDC]) if self.readable and isinstance(self.values.get(SIGN_IN_OIDC), dict) else None

    @property
    def connections(self) -> list[dict[str, Any]]:
        """The model connections, or none when the record cannot be trusted (an unreadable record uses no model at all)."""
        return copy.deepcopy(self.values[MODELS_CONNECTIONS]) if self.readable and isinstance(self.values.get(MODELS_CONNECTIONS), list) else []

    @property
    def assignments(self) -> dict[str, list[str]]:
        """The job lists (each an ordered list of connection ids), or none when the record cannot be trusted."""
        return copy.deepcopy(self.values[JOBS_ASSIGNMENTS]) if self.readable and isinstance(self.values.get(JOBS_ASSIGNMENTS), dict) else {}

    @property
    def skills(self) -> list[dict[str, Any]]:
        """The registered skills, or none when the record cannot be trusted.  A registered skill is a record, not a permission."""
        return copy.deepcopy(self.values[SKILLS_REGISTRY]) if self.readable and isinstance(self.values.get(SKILLS_REGISTRY), list) else []

    @property
    def mcp_connections(self) -> list[dict[str, Any]]:
        """The registered tool-server connections, or none when the record cannot be trusted.  A registered connection is a record, not a permission."""
        return copy.deepcopy(self.values[MCP_CONNECTIONS]) if self.readable and isinstance(self.values.get(MCP_CONNECTIONS), list) else []

    @property
    def skill_assignments(self) -> list[dict[str, Any]]:
        """The assignments of skills and tool-server connections, or none when the record cannot be trusted (nothing is then effective).  An assignment is a record, not a permission."""
        return copy.deepcopy(self.values[SKILL_ASSIGNMENTS]) if self.readable and isinstance(self.values.get(SKILL_ASSIGNMENTS), list) else []

    @property
    def command_approvals(self) -> list[dict[str, Any]]:
        """The approved skill commands, or none when the record cannot be trusted (nothing is then approved).  An approval grants nothing unless its skill is allowed for the step and its package is current."""
        return copy.deepcopy(self.values[COMMAND_APPROVALS]) if self.readable and isinstance(self.values.get(COMMAND_APPROVALS), list) else []

    @property
    def variants(self) -> list[dict[str, Any]]:
        """The adopted skill variants, or none when the record cannot be trusted (nothing is then placed).  A variant grants nothing; it is placed only for an allowed skill and only while it is active."""
        return copy.deepcopy(self.values[VARIANTS]) if self.readable and isinstance(self.values.get(VARIANTS), list) else []

    @property
    def assessment_connections(self) -> list[dict[str, Any]]:
        """The registered security-assessment connections, or none when the record cannot be trusted.  A registered connection is a record, not a permission, and starts no run."""
        return copy.deepcopy(self.values[ASSESSMENTS]) if self.readable and isinstance(self.values.get(ASSESSMENTS), list) else []

    @property
    def agent_configurations_enabled(self) -> bool:
        """True only for a readable record that switched agent configurations on; anything else is off (nothing is applied)."""
        return self.readable and self.values.get(AGENTS_ENABLED) == "on"

    @property
    def agent_configurations(self) -> list[dict[str, Any]]:
        """The registered agent configurations (their current versions), or none when the record cannot be trusted."""
        return copy.deepcopy(self.values[AGENTS_CONFIGURATIONS]) if self.readable and isinstance(self.values.get(AGENTS_CONFIGURATIONS), list) else []

    @property
    def agent_selection(self) -> dict[str, Any]:
        """Which agent configuration applies to which work, or nothing chosen when the record cannot be trusted."""
        return copy.deepcopy(self.values[AGENTS_SELECTION]) if self.readable and isinstance(self.values.get(AGENTS_SELECTION), dict) else agents_module.default_selection()

    @property
    def keys_admin_entry(self) -> bool:
        """True only for a readable record that turned the Admin page entry of keys on; anything else is off."""
        return self.readable and self.values.get(KEYS_ADMIN_ENTRY) == "on"

    @property
    def silent_machine(self) -> str:
        """``offer`` only for a readable record that says so; anything else is ``retry`` (the step is tried again on another machine, within its attempt limit)."""
        return "offer" if self.readable and self.values.get(REMOTE_SILENT) == "offer" else "retry"

    @property
    def stop_unconfirmed_after_seconds(self) -> int:
        """How many seconds a stop request may stand before the Agent Map says the stop could not be confirmed.  A record that cannot be trusted gives the default."""
        value = self.values.get(STOP_UNCONFIRMED)
        if self.readable and isinstance(value, int) and not isinstance(value, bool) and STOP_UNCONFIRMED_MIN <= value <= STOP_UNCONFIRMED_MAX:
            return value
        return STOP_UNCONFIRMED_DEFAULT

    @property
    def callback_plain_http(self) -> bool:
        """True only for a readable record that turned plain-http job callbacks on; anything else is off."""
        return self.readable and self.values.get(CALLBACK_HTTP) == "on"

    @property
    def project_cache_cap_bytes(self) -> int:
        """The project cache cap in bytes (0 = off).  A record that cannot be trusted gives the default."""
        value = self.values.get(PROJECT_CACHE_CAP)
        if self.readable and isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= PROJECT_CACHE_CAP_MAX:
            return value
        return PROJECT_CACHE_CAP_DEFAULT

    @property
    def unattended_renewal(self) -> bool:
        """True only for a readable record that turned unattended renewal on; anything else is off."""
        return self.readable and self.values.get(UNATTENDED_RENEWAL) == "on"

    @property
    def service_restarts(self) -> bool:
        """True only for a readable record that turned model service restarts on; anything else is off."""
        return self.readable and self.values.get(REMOTE_RESTARTS) == "on"

    @property
    def keys_openbao(self) -> dict[str, Any] | None:
        """The key store setting, or ``None`` when none is set or the record cannot be trusted."""
        return dict(self.values[KEYS_OPENBAO]) if self.readable and isinstance(self.values.get(KEYS_OPENBAO), dict) else None

    @property
    def state(self) -> str:
        """``unreadable``, ``locked``, ``on`` or ``off``: what everything else should believe."""
        if not self.readable:
            return "unreadable"
        if self.values.get(LOCK):
            return "locked"
        return "on" if self.cloud_connections_on else "off"

    def public(self) -> dict[str, Any]:
        return {"version": self.version, "settings": dict(self.values), "digest": self.digest, "changed_at": self.changed_at, "changed_by": self.changed_by,
                "reason": self.reason, "readable": self.readable, "problem": self.problem, "state": self.state}


def unreadable_record(problem: str) -> SettingsRecord:
    return SettingsRecord(0, defaults(), None, None, None, None, False, problem)


@dataclass(frozen=True)
class SettingsPlan:
    """What a change would do, before it is made."""
    before: dict[str, Any]
    after: dict[str, Any]
    changed: tuple[str, ...]
    lines: tuple[str, ...]
    notes: tuple[str, ...] = ()
    blocked: str | None = None
    based_on: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


def lock_removal_message(*, action: str = "remove the lock") -> str:
    return (f"The air-gapped lock can be removed only at the workstation command line or by the emergency administrator, not from an admin device. Nothing was changed. "
            f"To {action}, run this on the workstation: {LOCK_REMOVAL_COMMAND}")


def locked_message() -> str:
    return ("The air-gapped lock is on, so cloud connections stay off and cannot be turned on. Nothing was changed. "
            f"To remove the lock, run this on the workstation: {LOCK_REMOVAL_COMMAND}")


class SettingsStore:
    """Read, plan and change the stored settings.  Every change is one transaction with one new version and one audit row."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, skills: skill_module.SkillStore | None = None, settings: Any | None = None) -> None:
        self.db = database
        self.settings = settings      # the controller settings (FC-34.1): needed to judge whether a connection is qualified for a job; with none, an agent configuration cannot name a planner or reviewer model (fail closed)
        self.skills = skills      # the skill store a registered skill's package is checked against; with none, a skill cannot be added or changed (fail closed)
        self._clock = clock or (lambda: datetime.now(UTC))

    # ---- reading
    @staticmethod
    def _record(row: Any) -> SettingsRecord:
        try:
            document = json.loads(row["document_json"])
            values, stored = _strict_values(document)
            digest = digest_of_values(stored)
            if digest != row["document_digest"]:
                raise SettingsInvalid("the stored settings do not match their digest")
        except (ValueError, TypeError, SettingsInvalid) as exc:
            return SettingsRecord(int(row["version"]), defaults(), None, row["changed_at"], row["changed_by"], row["reason"], False,
                                  f"the stored settings (version {int(row['version'])}) cannot be trusted: {str(exc)[:160]}")
        return SettingsRecord(int(row["version"]), values, digest, row["changed_at"], row["changed_by"], row["reason"])

    def current(self, connection: Any | None = None) -> SettingsRecord:
        """The newest settings.  Never raises: a record that cannot be read is returned as unreadable, which means no cloud."""
        try:
            rows = self.db.query("SELECT * FROM controller_settings_versions ORDER BY version DESC LIMIT 1", connection=connection)
            if not rows:
                return SettingsRecord(0, defaults(), digest_of_values(DEFAULTS), None, None, None)
            return self._record(rows[0])
        except Exception as exc:  # noqa: BLE001 - any failure to read means no cloud, never a guess
            return unreadable_record(f"the stored settings could not be read ({type(exc).__name__})")

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        """The versions, newest first, each with what it changed from the one before.  Raises ``SettingsError`` when the history cannot be read."""
        limit = max(1, min(int(limit), MAX_HISTORY))
        try:
            rows = self.db.query("SELECT * FROM controller_settings_versions ORDER BY version DESC LIMIT ?", (limit + 1,))
        except Exception as exc:  # noqa: BLE001
            raise SettingsError(f"The settings history could not be read ({type(exc).__name__}). Nothing was changed.") from exc
        records = [self._record(row) for row in rows]
        items: list[dict[str, Any]] = []
        for index, record in enumerate(records[:limit]):
            earlier = records[index + 1] if index + 1 < len(records) else None
            before = earlier.values if earlier is not None else defaults()
            changes = [f"{key}: {value_words(key, before.get(key))} → {value_words(key, record.values[key])}" for key in DEFAULTS if record.values.get(key) != before.get(key)]
            items.append({**record.public(), "based_on": earlier.version if earlier is not None else 0, "changes": changes})
        return items

    # ---- planning
    def plan(self, updates: Mapping[str, Any], *, record: SettingsRecord | None = None, enable_gate_applied: bool = False) -> SettingsPlan:
        """What changing these settings from the current ones would do, in plain words.  Read-only; ``blocked`` says why it cannot be done.  ``enable_gate_applied`` is set only by the ``skills.change`` intent path,
        which has already applied the FC-25 enable gate (fixture evidence or an administrator's override); no other path (an import above all) sets it."""
        record = record or self.current()
        changes = checked_updates(updates)
        before = copy.deepcopy(record.values)
        after = {**before, **copy.deepcopy(changes)}
        notes: list[str] = []
        blocked: str | None = None
        if not record.readable:
            blocked = (f"The stored settings cannot be read safely ({record.problem}), so cloud connections stay off and nothing can be changed. "
                       "Restore the controller database from a backup (forgecommand backup verify, then forgecommand restore).")
        elif after[LOCK] and changes.get(CONNECTIONS) == "on":
            blocked = locked_message() if before[LOCK] else ("The air-gapped lock forbids every cloud connection, so it cannot be set and cloud connections turned on together. "
                                                              "Nothing was changed. Turn the lock off first, or leave connections off.")
        if blocked is None:
            blocked = (connections_module.refusal_for_used([item["id"] for item in before[MODELS_CONNECTIONS] if item["id"] not in connections_module.by_id(after[MODELS_CONNECTIONS])],
                                                           before[JOBS_ASSIGNMENTS] if JOBS_ASSIGNMENTS not in changes else after[JOBS_ASSIGNMENTS])
                       or connections_module.refusal_for_unknown(after[JOBS_ASSIGNMENTS], after[MODELS_CONNECTIONS]))
        if blocked is None:
            blocked = self._host_binding_refusal(before, after)
        if blocked is None:
            blocked = self._registry_refusal(before, after, enable_gate_applied)
        if blocked is None:
            blocked = self._assignment_refusal(before, after)
        if blocked is None:
            blocked = self._approval_refusal(before, after)
        if blocked is None:
            blocked = self._variant_refusal(before, after)
        if blocked is None:
            blocked = self._assessment_refusal(before, after)
        if blocked is None:
            blocked = agents_module.cross_refusal(before, after, self.db, self._agent_route_check(), self.settings)
        if blocked is None and len(json.dumps(after, sort_keys=True, separators=(",", ":"))) > MAX_DOCUMENT_BYTES:
            blocked = (f"These settings are too large to keep: all of them together may hold at most {MAX_DOCUMENT_BYTES // 1024} KiB. Remove a skill, a connection or a model you do not use, "
                       "or shorten the longest values. Nothing was changed.")
        if blocked is None and after[LOCK]:
            if after[CONNECTIONS] != "off":
                after[CONNECTIONS] = "off"
                notes.append("The lock turns cloud connections off.")
        changed = tuple(key for key in DEFAULTS if after[key] != before[key])
        lines = []
        for key in changed:
            lines.append(f"{SETTING_WORDS[key]}: {value_words(key, before[key])} → {value_words(key, after[key])}")
            if key == SIGN_IN_OIDC:
                lines.extend(oidc_module.change_lines(before[key], after[key]))
            if key == MODELS_CONNECTIONS:
                lines.extend(connections_module.connection_change_lines(before[key], after[key]))
            if key == JOBS_ASSIGNMENTS:
                lines.extend(connections_module.assignment_change_lines(before[key], after[key], after[MODELS_CONNECTIONS]))
            if key == SKILLS_REGISTRY:
                lines.extend(skill_module.skill_change_lines(before[key], after[key]))
            if key == MCP_CONNECTIONS:
                lines.extend(skill_module.connection_change_lines(before[key], after[key]))
            if key == SKILL_ASSIGNMENTS:
                lines.extend(assignments_module.assignment_change_lines(before[key], after[key]))
            if key == COMMAND_APPROVALS:
                lines.extend(commands_module.change_lines(before[key], after[key]))
            if key == VARIANTS:
                lines.extend(variants_module.change_lines(before[key], after[key]))
            if key == ASSESSMENTS:
                lines.extend(assessments_module.change_lines(before[key], after[key]))
            if key == AGENTS_CONFIGURATIONS:
                lines.extend(agents_module.change_lines_configurations(before[key], after[key]))
            if key == AGENTS_SELECTION:
                lines.extend(agents_module.change_lines_selection(before[key], after[key]))
        if blocked is None and not changed:
            notes.append("These settings already have these values; nothing would change.")
        if blocked is None and LOCK in changed and after[LOCK]:
            notes.append("While the lock is on, no planner, reviewer or other cloud call is started, whatever is configured. Only the workstation command line "
                         f"or the emergency administrator can remove it ({LOCK_REMOVAL_COMMAND}).")
        if blocked is None and CONNECTIONS in changed and after[CONNECTIONS] == "on":
            notes.append("Repositories stay local-only until each one is granted cloud access (see them with: forgecommand repo cloud list).")
        if blocked is None and NEW_PROJECTS_DEFAULT in changed:
            notes.append("This only chooses what the request form shows first. A project is allowed to use cloud planning and review only when the person submitting the request "
                         "confirms it, and only while cloud connections are on." if after[NEW_PROJECTS_DEFAULT] == "cloud" else
                         "The request form no longer pre-selects cloud planning and review; a person who wants a new project to use the cloud selects that choice.")
        if blocked is None and SIGN_IN_OIDC in changed:
            notes.extend(oidc_module.change_notes(before[SIGN_IN_OIDC], after[SIGN_IN_OIDC]))
        if blocked is None and MODELS_CONNECTIONS in changed:
            added = [item for item in after[MODELS_CONNECTIONS] if item["id"] not in connections_module.by_id(before[MODELS_CONNECTIONS])]
            if any(connections_module.is_cloud(item) for item in added) and after[CONNECTIONS] != "on":
                notes.append("An agent command-line tool or a hosted API is a cloud route. While cloud connections are off or locked it is skipped; turn cloud connections on to use it "
                             "(forgecommand settings set cloud.connections on).")
            from . import agent_tools
            for item in added:
                reason = agent_tools.unsupported_reason(str(item.get("kind")))
                if reason is not None:
                    notes.append(f"{item['id']}: {reason}")
            if added:
                notes.append("A new connection does nothing until a job list names it, and a job list uses it only after it is qualified for that job (forgecommand jobs show).")
        if blocked is None and KEYS_ADMIN_ENTRY in changed:
            notes.append("An administrator who is a person (never a device token) can now enter or rotate a key on the Admin page, with a fresh proof of presence. The value is never shown again." if after[KEYS_ADMIN_ENTRY] == "on" else
                         "Keys can now be entered only at the workstation command line (forgecommand secrets add or rotate).")
        if blocked is None and REMOTE_SILENT in changed:
            notes.append("A step whose machine stopped answering for ten minutes is tried again on another qualified machine, within its attempt limit." if after[REMOTE_SILENT] == "retry" else
                         "A step whose machine stopped answering for ten minutes now stops, and a person is offered the retry. Any partial work that comes back later is kept as evidence and never applied.")
        if blocked is None and STOP_UNCONFIRMED in changed:
            notes.append(f"A stop request that stands for {after[STOP_UNCONFIRMED]} seconds without the worker being proven stopped is now shown on the Agent Map as unable to confirm the stop. "
                         "This changes only what is shown: it never changes the task, and the stop itself is unchanged.")
        if blocked is None and KEYS_OPENBAO in changed and after[KEYS_OPENBAO]:
            notes.append("A key kept in the store is read fresh at every use; nothing of it is written to disk. Test it with: forgecommand secrets store test")
        if blocked is None and (AGENTS_CONFIGURATIONS in changed or AGENTS_SELECTION in changed or AGENTS_ENABLED in changed):
            notes.append(agents_module.change_notes_configurations())
        if blocked is None and SKILLS_REGISTRY in changed:
            notes.append("A registered skill is only a record. It does not let any agent run a program, and it changes neither the sandbox command policy nor the adapter tool policy; "
                         "nothing loads it into an agent yet, and an entry marked enabled records a decision, not a permission.")
        if blocked is None and MCP_CONNECTIONS in changed:
            notes.append("A registered tool-server connection is only a record. Registering starts no command, reaches no address and reads no key, and it grants no permission; "
                         "only `forgecommand mcp probe` does either, to see which tools it lists: it contacts the address (with the key it names, looked up then and never kept in these settings) or starts the "
                         "program in a sandbox with no network and no key.")
        if blocked is None and SKILL_ASSIGNMENTS in changed:
            notes.append("An assignment is only a record. Nothing loads a skill into an agent or starts a connection yet, and it changes neither the sandbox command policy nor the adapter tool policy; "
                         "a deny always wins over an allow, and an item that is not enabled is never effective (forgecommand skill effective shows the result for a project).")
        if blocked is None and COMMAND_APPROVALS in changed:
            notes.append("An approval lets an agent run one exact script of one exact package, only inside the networkless command sandbox with the working copy read-only, and only while its skill is allowed "
                         "for the step. It does not change the command policy for any other command. An approval whose package was replaced is stale and is never applied "
                         "(forgecommand skill commands shows each approval and its status).")
        if blocked is None and VARIANTS in changed:
            notes.append("A variant is a different set of instruction files for one skill and one kind of agent tool. It grants nothing: the skill's assignments, approvals and the sandbox stay as they are. "
                         "A step is given it only while its status is active (the skill's package and the format adapter are the ones it was made for); a stale variant is kept, shown and never placed "
                         "(forgecommand skill variants shows each variant and its status).")
        if blocked is None and ASSESSMENTS in changed:
            notes.append("A registered assessment connection is only a record. Registering it starts no scan, reaches no address and reads no key, and it grants no permission; only "
                         "`assessments.probe` contacts the service (read-only: it lists the targets and scanners, and never starts a run), with the key the entry names, looked up then and never kept "
                         "in these settings. Agents never call the service: only the controller does.")
        if blocked is None and JOBS_ASSIGNMENTS in changed:
            notes.append("Each entry is used only while it is qualified for its job; an entry that is not qualified, or whose model changed, is skipped and the next one is tried "
                         "(forgecommand jobs show says which).")
        if blocked is None and CONNECTIONS in changed and after[CONNECTIONS] == "off":
            notes.append("A request already running does not start a new cloud call after this; work that is waiting uses the local route.")
        return SettingsPlan(before, after, changed, tuple(lines), tuple(notes), blocked, record.version)

    def _agent_route_check(self) -> Callable[[str, str], str | None] | None:
        """FC-34.1: ``check(job, connection_id)`` returns why the connection is not qualified for the job (the words of ``JobRoutes.assignment_refusal``, the rule the job lists use), or ``None``."""
        if self.settings is None:
            return None

        def check(job: str, connection_id: str) -> str | None:
            import types
            from .job_routes import JobRoutes
            found = JobRoutes(lambda: types.SimpleNamespace(db=self.db, settings=self.settings)).assignment_refusal(job, [connection_id])
            return None if found is None else found[1]
        return check

    def _host_binding_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """A hosted API connection that is added or changed must use a stored key that exists and is bound to the connection's host; the key store setting must name keys of the right kind.
        Judged for every change, whoever sends it (the command line, the Admin page, an import)."""
        old = connections_module.by_id(before.get(MODELS_CONNECTIONS))
        config = after.get(KEYS_OPENBAO)
        login_keys = {str(config[field]) for field in ("role_id_key", "secret_id_key")} if config else set()
        for item in after.get(MODELS_CONNECTIONS) or []:
            if item.get("kind") != "hosted-api":
                continue
            if str(item.get("key")) in login_keys:       # the keys the controller logs in to the key store with are never sent to a model provider
                return (f"The stored key `{item.get('key')}` is the one the controller logs in to the key store with, so it cannot be the key of the connection {item['id']!r}. "
                        "Choose another key. Nothing was changed.")
            if old.get(item["id"]) == item:
                continue
            name, host = str(item.get("key")), connections_module.base_host(str(item.get("base_url")))
            hosts = key_rules.hosts_in(self.db, name)
            if hosts is None:
                return (f"The connection {item['id']!r} names the stored key `{name}`, which does not exist. Add the key first (forgecommand secrets add {name} --source encrypted --host {host}), "
                        "or choose one from `forgecommand secrets list`. Nothing was changed.")
            if key_rules.purpose_of(self.db, name) != "api":
                return (f"The connection {item['id']!r} names the stored key `{name}`, which is an SSH key (it signs in to a machine), not an API key, so it can never be sent to a provider. "
                        "Choose a key made for the provider (forgecommand secrets list). Nothing was changed.")
            if host not in hosts:
                return (f"The connection {item['id']!r} is at {host}, but the stored key `{name}` may be sent only to {', '.join(hosts)}. A key is bound to the hosts it was entered for, so "
                        f"nothing was sent or changed. To let it go to {host}, enter the key again for that host: forgecommand secrets rotate {name} --host {host}")
        if after.get(KEYS_OPENBAO) != before.get(KEYS_OPENBAO) and after.get(KEYS_OPENBAO):
            config = after[KEYS_OPENBAO]
            host = key_rules.openbao_host(config)
            for field in ("role_id_key", "secret_id_key"):
                name = str(config[field])
                source = key_rules.source_of(self.db, name)
                hosts = key_rules.hosts_in(self.db, name)
                if source is None or hosts is None:
                    return (f"The key store setting names the stored key `{name}` for its {field.replace('_key', '').replace('_', ' ')}, which does not exist. Add it first (forgecommand secrets add {name} "
                            f"--source encrypted --host {host}). Nothing was changed.")
                if source == "openbao":
                    return f"The key store logs in with `{name}`, so it cannot be kept in the key store itself. Use a systemd or encrypted key. Nothing was changed."
                if host not in hosts:
                    return (f"The stored key `{name}` is bound to {', '.join(hosts)}, not to the key store's host {host}, so the controller would not send it there. Enter it again for that host: "
                            f"forgecommand secrets rotate {name} --host {host}")
        return None

    def _registry_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any], enable_gate_applied: bool = False) -> str | None:
        """A skill that is added or changed must name a package that is in the skill store with every digest intact; a connection that is added or changed must name a stored key that exists
        and is not an SSH key; a key that cannot be looked up is refused, nothing is assumed.  Judged for every change, whoever sends it.  Entries left as they were are not looked at again, so a
        damaged store never makes the settings unreadable."""
        old = skill_module.by_id(before.get(SKILLS_REGISTRY))
        for item in after.get(SKILLS_REGISTRY) or []:
            if old.get(item["id"]) == item:
                continue
            if self.skills is None:
                return (f"The skill {item['id']!r} cannot be added or changed here because the skill store is not available to this command, so its package could not be checked. "
                        "Nothing was changed.")
            try:
                present = self.skills.has(item["digest"])
            except skill_module.SkillStoreRefused as exc:
                return f"The skill {item['id']!r} could not be checked: {exc}"
            if not present:
                return (f"The skill {item['id']!r} names a package ({item['digest'][:12]}) that is not in the skill store, or whose stored copy fails its integrity check. "
                        "Add the package to the skill store first, then register it. Nothing was changed.")
        blocked = self._agent_created_refusal(before, after, enable_gate_applied)
        if blocked is not None:
            return blocked
        blocked = self._shipped_refusal(before, after)
        if blocked is not None:
            return blocked
        old = skill_module.by_id(before.get(MCP_CONNECTIONS))
        for item in after.get(MCP_CONNECTIONS) or []:
            name = item.get("auth_key")
            if name is None or old.get(item["id"]) == item:
                continue
            try:
                source, purpose = key_rules.source_of(self.db, name), key_rules.purpose_of(self.db, name)
            except Exception:  # noqa: BLE001 - what cannot be looked up is refused, never assumed (FC-MCP-KEY-FAILCLOSED)
                return (f"The key `{name}` named by the tool-server connection {item['id']!r} could not be looked up here, so it could not be checked that the key exists and is not "
                        "an SSH key. Check the key store (forgecommand secrets list) and try again. Nothing was changed.")
            if source is None:
                return (f"The connection {item['id']!r} names the stored key `{name}`, which does not exist. Add the key first (forgecommand secrets add {name}), "
                        "or choose one from `forgecommand secrets list`. Nothing was changed.")
            if purpose != "api":
                return (f"The connection {item['id']!r} names the stored key `{name}`, which is an SSH key (it signs in to a machine), so it can never be sent to a tool server. "
                        "Choose another key (forgecommand secrets list). Nothing was changed.")
        return None

    def _agent_created_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any], enable_gate_applied: bool) -> str | None:
        """FC-25 (D-075), judged here so that EVERY write path is covered (an import included).  For a skill whose provenance is ``agent-created``:

        * it is moved to ``enabled`` (or ``validated``) only by the ``skills.change`` intent, which has applied the enable gate (``enable_gate_applied``); a write from any other path is refused;
        * ``declared_tools``, ``declared_executables`` and ``adapter_kinds`` stay empty: a change that sets them is refused;
        * a changed package must pass the candidate rule (Markdown only outside ``fixtures/``, front matter with a name and a description, fixtures that parse);
        * its provenance cannot change (nor can another skill's become ``agent-created``).
        Entries left as they were are not looked at again."""
        from . import skill_candidates
        old = skill_module.by_id(before.get(SKILLS_REGISTRY))
        for item in after.get(SKILLS_REGISTRY) or []:
            was = old.get(item["id"])
            if was == item:
                continue
            created = (item.get("provenance") or {}).get("kind") == skill_candidates.PROVENANCE_KIND
            if was is not None and (was.get("provenance") or {}) != (item.get("provenance") or {}) and (created or (was.get("provenance") or {}).get("kind") == skill_candidates.PROVENANCE_KIND):
                return (f"The skill {item['id']!r} cannot change where it came from: an agent-created skill stays agent-created, and no other skill becomes one. "
                        "Register a new skill instead. Nothing was changed.")
            if not created:
                continue
            if item.get("status") in ("enabled", "validated") and (was or {}).get("status") != item.get("status") and not enable_gate_applied:
                return (f"The skill {item['id']!r} was created by an agent: an agent-created skill is enabled only with `forgecommand skill enable` (fixture evidence or an administrator's override); "
                        "nothing was imported. Nothing was changed.")
            for field in ("declared_tools", "declared_executables", "adapter_kinds"):
                if item.get(field) and item.get(field) != (was or {}).get(field):
                    return (f"The skill {item['id']!r} was created by an agent, so it declares no programs or tools and no agent tool kinds (`{field}` must stay empty). "
                            "An instruction package is guidance only. Nothing was changed.")
            if was is not None and was.get("digest") != item.get("digest") and self.skills is not None:
                try:
                    skill_candidates.candidate_facts(skill_module.checked_files(self.skills.read_package(item["digest"])))
                except (skill_module.SkillStoreRefused, skill_module.SkillEntryInvalid) as exc:
                    return (f"The skill {item['id']!r} was created by an agent, so its package can be replaced only by one that passes the candidate rule (Markdown files only outside fixtures/, "
                            f"front matter with a name and a description, fixtures that parse): {str(exc)[:240]} Nothing was changed.")
        return None

    def _shipped_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """FC-45 (D6), judged here so that EVERY write path is covered (an import included).  For a skill whose provenance is ``shipped`` (a starter skill the product ships):

        * its ``(ref, digest)`` must be a pair the product's catalog knows, current or earlier, when the entry is new;
        * its provenance never changes to or from ``shipped``, and its package is never replaced (remove it, then turn it on again);
        * ``declared_tools``, ``declared_executables`` and ``adapter_kinds`` stay empty.
        A change of the status alone is not judged against the catalog again, so an entry made from an earlier release still turns on and off.  Entries left as they were are not looked at again."""
        old = skill_module.by_id(before.get(SKILLS_REGISTRY))
        for item in after.get(SKILLS_REGISTRY) or []:
            was = old.get(item["id"])
            if was == item:
                continue
            provenance = item.get("provenance") or {}
            shipped = provenance.get("kind") == skill_module.SHIPPED_KIND
            if was is not None and (was.get("provenance") or {}) != provenance and (shipped or (was.get("provenance") or {}).get("kind") == skill_module.SHIPPED_KIND):
                return (f"The skill {item['id']!r} cannot change where it came from: a skill the product ships stays shipped, and no other skill becomes one. "
                        "Remove it and turn the starter skill on again, or register a new skill. Nothing was changed.")
            if not shipped:
                continue
            if was is not None and was.get("digest") != item.get("digest"):
                return (f"The skill {item['id']!r} is a starter skill the product ships, so its package cannot be replaced: the files are always the ones ForgeCommand shipped. "
                        "Remove the skill and turn it on again. Nothing was changed.")
            for field in ("declared_tools", "declared_executables", "adapter_kinds"):
                if item.get(field) and item.get(field) != (was or {}).get(field):
                    return (f"The skill {item['id']!r} is a starter skill the product ships, so it declares no programs or tools and no agent tool kinds (`{field}` must stay empty). "
                            "A starter skill is guidance only. Nothing was changed.")
            if was is None and not starter_skills.known_pair(str(provenance.get("ref")), str(item.get("digest"))):
                return (f"The skill {item['id']!r} says it is a starter skill the product ships, but its package ({str(item.get('digest'))[:12]}) is not one this release knows for {str(provenance.get('ref'))[:80]}. "
                        "Only ForgeCommand's own starter skills can be marked as shipped, so nothing was added. Turn a starter skill on from the Skills and Tools page, or register your own skill without that mark. Nothing was changed.")
        return None

    def _assignment_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """Every assignment must name a registered item, keep a project-scoped item inside its project, and (when added or changed) name a target that exists: a registered repository, an
        account that has not been removed, or a model connection.  An item, or a model connection, that assignments still name cannot be removed.  Judged for every change, whoever sends it."""
        entries = after.get(SKILL_ASSIGNMENTS) or []
        removed_models = [item_id for item_id in connections_module.by_id(before.get(MODELS_CONNECTIONS)) if item_id not in connections_module.by_id(after.get(MODELS_CONNECTIONS))]
        if not entries:
            return None
        registries = {"skill": (skill_module.by_id(after.get(SKILLS_REGISTRY)), skill_module.by_id(before.get(SKILLS_REGISTRY)), "forgecommand skill unassign", "skill"),
                      "mcp": (skill_module.by_id(after.get(MCP_CONNECTIONS)), skill_module.by_id(before.get(MCP_CONNECTIONS)), "forgecommand mcp unassign", "tool-server connection")}
        old = assignments_module.by_pair(before.get(SKILL_ASSIGNMENTS))
        for entry in entries:
            kind, item_id = assignments_module.split_subject(entry["subject"])
            now, was, command, noun = registries[kind]
            found = now.get(item_id)
            if found is None:
                if item_id in was:
                    naming = assignments_module.assignments_of(entries, entry["subject"])
                    return (f"The {noun} {item_id!r} is named by {len(naming)} assignment{'s' if len(naming) != 1 else ''}, so it cannot be removed. Unassign it first, "
                            f"for example: {command} {item_id} --to {naming[0]['target']}. Nothing was changed.")
                return (f"The {noun} {item_id!r} is not registered, so it cannot be assigned. See what is registered with: forgecommand {'skill' if kind == 'skill' else 'mcp'} list. "
                        "Nothing was changed.")
            if not assignments_module.target_allowed_for_scope(str(found.get("scope")), entry["target"]):
                return (f"The {noun} {item_id!r} is limited to {str(found.get('scope')).replace('project:', 'the repository ')}, so it can be assigned only to that project or to a role, an account or an "
                        f"agent connection, never to {assignments_module.describe_target(entry['target'])}. Nothing was changed.")
            if old.get((entry["subject"], entry["target"])) == entry:
                continue
            missing = self._missing_target(entry["target"], after)
            if missing is not None:
                return missing
        for item_id in removed_models:
            naming = [entry for entry in entries if entry["target"] == f"agent:{item_id}"]
            if naming:
                return (f"The model connection {item_id!r} is named by {len(naming)} skill or tool-server assignment{'s' if len(naming) != 1 else ''}, so it cannot be removed. Unassign "
                        f"{'it' if len(naming) == 1 else 'them'} first, for example: forgecommand {'skill' if naming[0]['subject'].startswith('skill:') else 'mcp'} unassign "
                        f"{assignments_module.split_subject(naming[0]['subject'])[1]} --to agent:{item_id}. Nothing was changed.")
        return None

    def _approval_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """An approval that is added must name a registered skill whose current package is the one it names, and a script that package holds with the digest it names (read from the skill store).
        Approvals left as they were are not looked at again (a stale one stays, so a replaced package never makes the settings unreadable).  Judged for every change, whoever sends it."""
        old = commands_module.by_id(before.get(COMMAND_APPROVALS))
        added = [item for item in after.get(COMMAND_APPROVALS) or [] if old.get(item["id"]) != item]
        if not added:
            return None
        registered = skill_module.by_id(after.get(SKILLS_REGISTRY))
        for item in added:
            skill = registered.get(item["skill"])
            if skill is None:
                return (f"The skill {item['skill']!r} is not registered, so a script of it cannot be approved. See what is registered with: forgecommand skill list. Nothing was changed.")
            if skill["digest"] != item["package_digest"]:
                return (f"The approval names the package {item['package_digest'][:12]} of the skill {item['skill']!r}, but the skill's package is now {skill['digest'][:12]}. "
                        "Approve the script again, from the current package. Nothing was changed.")
            if self.skills is None:
                return ("A command cannot be approved here because the skill store is not available to this command, so the script could not be checked. Nothing was changed.")
            try:
                files = self.skills.read_package(item["package_digest"])
            except skill_module.SkillStoreRefused as exc:
                return f"The skill {item['skill']!r} could not be checked: {exc}"
            data = files.get(item["asset"])
            if data is None or hashlib.sha256(data).hexdigest() != item["asset_digest"]:
                return (f"The package of the skill {item['skill']!r} holds no script {item['asset']!r} with the digest the approval names, so nothing was approved. "
                        f"See the package's files with: forgecommand skill inspect {item['skill']}. Nothing was changed.")
        return None

    def _variant_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """A variant that is added must name a registered skill whose current package is the one it was made from, and a variant package in the skill store that still obeys the variant rule against that
        source (only Markdown differs).  Variants left as they were are not looked at again (a stale one stays, so a replaced package never makes the settings unreadable).  Judged for every change,
        whoever sends it."""
        old = variants_module.by_id(before.get(VARIANTS))
        added = [item for item in after.get(VARIANTS) or [] if old.get(item["id"]) != item]
        if not added:
            return None
        registered = skill_module.by_id(after.get(SKILLS_REGISTRY))
        for item in added:
            skill = registered.get(item["skill"])
            if skill is None:
                return (f"The skill {item['skill']!r} is not registered, so a variant of it cannot be adopted. See what is registered with: forgecommand skill list. Nothing was changed.")
            if (skill.get("provenance") or {}).get("kind") == skill_module.SHIPPED_KIND:
                return (f"The skill {item['skill']!r} is a starter skill the product ships, so no variant of it can be adopted: what agents are given for it is always ForgeCommand's own text. "
                        "Register your own skill if you want a changed version. Nothing was changed.")
            if skill["digest"] != item["source_digest"]:
                return (f"The variant was made from the package {item['source_digest'][:12]} of the skill {item['skill']!r}, but the skill's package is now {skill['digest'][:12]}. "
                        "Ask for a new variant from the current package. Nothing was changed.")
            if self.skills is None:
                return "A variant cannot be adopted here because the skill store is not available to this command, so its package could not be checked. Nothing was changed."
            from . import skill_adapters
            try:
                source = self.skills.read_package(item["source_digest"])
                variant = self.skills.read_package(item["variant_digest"])
            except skill_module.SkillStoreRefused as exc:
                return f"The variant of the skill {item['skill']!r} could not be checked: {exc}"
            problems = skill_adapters.variant_problems(source, variant)
            if problems:
                return f"The variant of the skill {item['skill']!r} breaks the variant rule: {'; '.join(problems)}. Nothing was changed."
        return None

    def _assessment_refusal(self, before: Mapping[str, Any], after: Mapping[str, Any]) -> str | None:
        """An assessment connection that is added or changed must name a stored key that exists, is an API key (never an SSH key) and is bound to the host of the connection's address, so the key
        can never be sent anywhere else; the keys the controller logs in to the key store with are never sent to a service; and a connection that something still refers to cannot be removed
        (unfinished work whose confirmed plan steps name it, since FC-27.2).  Judged for every change, whoever sends it (the command line, the Admin page, an import).  Entries left as they were are not
        looked at again, so a key that was later removed never makes the settings unreadable.  A key that cannot be looked up is refused: nothing is assumed."""
        old = assessments_module.by_id(before.get(ASSESSMENTS))
        new = assessments_module.by_id(after.get(ASSESSMENTS))
        for entry_id in old:
            if entry_id not in new:
                naming = assessments_module.referrers(after, entry_id, self.db)
                if naming:
                    return (f"The assessment connection {entry_id!r} is still referred to ({'; '.join(naming[:3])}), so it cannot be removed. Remove what refers to it first. Nothing was changed.")
        config = after.get(KEYS_OPENBAO)
        login_keys = {str(config[field]) for field in ("role_id_key", "secret_id_key")} if config else set()
        for item in after.get(ASSESSMENTS) or []:
            name = str(item.get("auth_key"))
            if name in login_keys:
                return (f"The stored key `{name}` is the one the controller logs in to the key store with, so it cannot be the key of the assessment connection {item['id']!r}. "
                        "Choose another key. Nothing was changed.")
            if old.get(item["id"]) == item:
                continue
            host = assessments_module.host_of(item)
            try:
                hosts, purpose = key_rules.hosts_in(self.db, name), key_rules.purpose_of(self.db, name)
            except Exception:  # noqa: BLE001 - what cannot be looked up is refused, never assumed
                return (f"The key `{name}` named by the assessment connection {item['id']!r} could not be looked up here, so nothing was added or changed. "
                        "Check the key store (forgecommand secrets list) and try again. Nothing was changed.")
            if hosts is None:
                return (f"The assessment connection {item['id']!r} names the stored key `{name}`, which does not exist. Add the key first (forgecommand secrets add {name} --source encrypted "
                        f"--host {host}), or choose one from `forgecommand secrets list`. Nothing was changed.")
            if purpose != "api":
                return (f"The assessment connection {item['id']!r} names the stored key `{name}`, which is an SSH key (it signs in to a machine), not an API key, so it can never be sent to a service. "
                        "Choose an API key (forgecommand secrets list). Nothing was changed.")
            if host not in hosts:
                return (f"The assessment connection {item['id']!r} is at {host}, but the stored key `{name}` may be sent only to {', '.join(hosts)}. A key is bound to the hosts it was entered for, "
                        f"so nothing was sent or changed. To let it go to {host}, enter the key again for that host: forgecommand secrets rotate {name} --host {host}")
        return None

    def _missing_target(self, target: str, after: Mapping[str, Any]) -> str | None:
        """Why this target does not exist (so nothing can be assigned to it), or ``None``.  A role is only a name and is matched when a task has it; what cannot be checked is refused."""
        kind, value = assignments_module.split_target(target)
        if kind == "agent" and value not in connections_module.by_id(after.get(MODELS_CONNECTIONS)):
            return f"{value!r} is not a model connection, so nothing can be assigned to it. See them with: forgecommand models list. Nothing was changed."
        if kind not in {"project", "account"}:
            return None
        try:
            if kind == "project":
                found = bool(self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (value,)))
            else:
                found = bool(self.db.query("SELECT 1 FROM accounts a WHERE a.account_id=? AND NOT EXISTS(SELECT 1 FROM account_removals r WHERE r.account_id=a.account_id)", (value,)))
        except Exception:  # noqa: BLE001 - what cannot be looked up is refused, never assumed
            return f"The {kind} {value!r} could not be looked up here, so nothing was assigned to it. Nothing was changed."
        if found:
            return None
        return (f"{value!r} is not a registered repository, so nothing can be assigned to it. See the registered repositories with: forgecommand repo list. Nothing was changed." if kind == "project" else
                f"{value!r} is not an account of this controller (or it was removed), so nothing can be assigned to it. See the accounts with: forgecommand account list. Nothing was changed.")

    # ---- changing
    def change(self, updates: Mapping[str, Any], *, based_on: int, actor: str, reason: str, may_remove_lock: bool, enable_gate_applied: bool = False,
               audit_extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Append a new version.  ``based_on`` is the version the caller looked at; ``may_remove_lock`` is True only for the workstation command line
        and the emergency administrator.  Refuses in plain words; an unchanged request appends nothing.  ``audit_extra`` (FC-25.2) adds facts about who acted (their role, how they
        re-authenticated) to the audit row's details; never a secret."""
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise SettingsInvalid("The version these settings were based on is missing. Look at the settings again. Nothing was changed.")
        changes = checked_updates(updates)
        with self.db.transaction() as connection:
            record = self.current(connection)
            if record.version != based_on:
                raise SettingsOutdated(OUTDATED + " Nothing was changed.")
            plan = self.plan(changes, record=record, enable_gate_applied=enable_gate_applied)
            if plan.blocked is not None:
                raise SettingsError(plan.blocked)
            if plan.before[LOCK] and not plan.after[LOCK] and not may_remove_lock:
                raise LockRefused(lock_removal_message())
            if not plan.changed:
                return {"version": record.version, "was_version": record.version, "settings": dict(record.values), "was": dict(record.values), "changed": [], "unchanged": True}
            now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
            version = record.version + 1
            text = json.dumps(plan.after, sort_keys=True, separators=(",", ":"))
            try:
                connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?,?,?,?)",
                                   (version, text, digest_of_values(plan.after), record.version, now, actor, reason[:300] or "settings changed"))
            except sqlite3.IntegrityError as exc:
                if "UNIQUE constraint failed: controller_settings_versions.version" in str(exc):   # another writer took this version first: the caller looked at settings that are no longer current
                    raise SettingsOutdated(OUTDATED + " Nothing was changed.") from None
                raise SettingsError("The settings could not be stored because they do not fit (for example they are too large). Shorten the longest values and try again. Nothing was changed.") from None
            self.db.audit(connection, actor=actor, event_type="CLOUD_SETTINGS_CHANGED", reason=reason[:300] or "settings changed", controller_version=__version__, policy_version=POLICY,
                          details={"version": version, "was_version": record.version, "changes": {key: {"was": audit_value(key, plan.before[key]), "now": audit_value(key, plan.after[key])} for key in plan.changed},
                                   **dict(audit_extra or {})})
        return {"version": version, "was_version": record.version, "settings": dict(plan.after), "was": dict(plan.before), "changed": list(plan.changed), "unchanged": False}

    # ---- export and import
    def export(self) -> dict[str, Any]:
        """The current version and its values, as a plain document with no secret.  Refuses when the record cannot be read."""
        record = self.current()
        if not record.readable:
            raise SettingsError(f"The stored settings cannot be read safely ({record.problem}), so they were not exported. Nothing was changed.")
        return {"schema_version": EXPORT_SCHEMA, "kind": EXPORT_KIND, "version": record.version, "digest": record.digest, "settings": dict(record.values)}

    def import_plan(self, document: Any) -> tuple[SettingsPlan, dict[str, Any]]:
        """Check an exported document and show what importing it would change.  Refuses an unknown shape or a file based on an outdated version."""
        plan, parsed, _skipped = self.import_plan_filtered(document, None)
        return plan, parsed

    def import_plan_filtered(self, document: Any, apply_keys: frozenset[str] | None) -> tuple[SettingsPlan, dict[str, Any], list[str]]:
        """``import_plan`` for a caller that applies only ``apply_keys`` (the Admin page's upload): the whole file is still checked and parsed, the plan covers only those keys, and the keys of
        the file that differ from the stored value but are not applied are returned, sorted, as the third item."""
        if not isinstance(document, dict) or document.get("kind") != EXPORT_KIND or document.get("schema_version") != EXPORT_SCHEMA:
            raise SettingsInvalid(f"This file is not a ForgeCommand settings export (kind {EXPORT_KIND!r}, schema {EXPORT_SCHEMA}). Nothing was changed. "
                                  "Create one with: forgecommand settings export settings.json")
        extra = sorted(set(document) - {"schema_version", "kind", "version", "digest", "settings"})
        if extra:
            raise SettingsInvalid(f"This settings file has unsupported field(s): {', '.join(str(item)[:40] for item in extra)}. Nothing was changed.")
        values = document.get("settings")
        if not isinstance(values, dict) or not values:
            raise SettingsInvalid("This settings file has no settings in it. Nothing was changed.")
        version = document.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            raise SettingsInvalid("This settings file does not say which version it was based on, so it cannot be imported safely. Export again and edit that file. Nothing was changed.")
        record = self.current()
        if version != record.version:
            raise SettingsOutdated(f"This file is based on settings version {version}, but the controller is at version {record.version}. {OUTDATED} "
                                   "Export again, make your edits in the new file, and import that. Nothing was changed.")
        updates = {str(key): value for key, value in values.items()}
        parsed = {key: parse_value(key, value) for key, value in updates.items()}
        if apply_keys is None:
            return self.plan(updates, record=record), parsed, []
        skipped = sorted(key for key, value in parsed.items() if key not in apply_keys and key in DEFAULTS and record.values.get(key) != value)
        applied = {key: value for key, value in updates.items() if key in apply_keys}
        return self.plan(applied, record=record), {key: parsed[key] for key in applied}, skipped

    @staticmethod
    def import_refusal(plan: SettingsPlan) -> str | None:
        """The plain reason an imported file may not change what it changes (the settings that have their own commands, and a plan that is blocked), or ``None``.  The command line and the Admin page's
        upload use this one judgement, so a refusal reads the same in both."""
        if plan.blocked is not None:
            return plan.blocked
        if SIGN_IN_OIDC in plan.changed:
            return (f"The file changes {SIGN_IN_OIDC}, which is tested before it is saved, so it cannot be imported. Change it with "
                    "`forgecommand sign-in oidc configure` (or `disable`), or remove it from the file. Nothing was changed.")
        if KEYS_OPENBAO in plan.changed:
            return (f"The file changes {KEYS_OPENBAO}, which names the stored keys the controller logs in with and is set with its own command, so it cannot be imported. "
                    "Change it with `forgecommand secrets store set` (or `clear`), or remove it from the file. Nothing was changed.")
        if MODELS_CONNECTIONS in plan.changed or JOBS_ASSIGNMENTS in plan.changed:
            return (f"The file changes {MODELS_CONNECTIONS if MODELS_CONNECTIONS in plan.changed else JOBS_ASSIGNMENTS}, which is checked against the qualifications and the "
                    "job lists before it is saved, so it cannot be imported. Change it with `forgecommand models add|change|remove` or `forgecommand jobs assign`, "
                    "or remove it from the file. Nothing was changed.")
        return None

    def import_document(self, document: Any, *, actor: str, reason: str, may_remove_lock: bool = False) -> dict[str, Any]:
        plan, updates = self.import_plan(document)
        return self.change(updates, based_on=plan.based_on, actor=actor, reason=reason, may_remove_lock=may_remove_lock)
