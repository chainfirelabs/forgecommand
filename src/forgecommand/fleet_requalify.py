"""Requalify and activate the active Fleet from the dashboard (Stage 16f, D-029).

When the active Fleet's qualification has expired, is about to expire, or no longer matches the installed controller build, one confirmed
action pauses new work, lets running work finish (it is never stopped), requalifies each model of the Fleet one at a time with the existing
``qualification_run`` code, and, only after a person has seen the results and said yes, activates the new qualification.  Dispatch is then
put back exactly as it was recorded.

Authority and safety rules this module keeps:

* The durable job record (``fleet_requalify_jobs``) is the truth of a job.  Worker, model and terminal output never decide anything: the
  controller's own verification decides every role, exactly as for ``forgecommand qualification run``.
* Running work is never stopped.  The job only stops *new* work (the existing ``paused`` and ``workers_drain`` switches) and waits.
* The previous Fleet stays active on any failure, cancel, restart or refusal.  The only thing that changes the Fleet is the activation step,
  which needs the plan digest the person saw and the controller's own re-derivation of that plan.
* Dispatch switches the job turned on are turned off again on every path out of the job except "ready, waiting for the person", and a
  restart restores them from the record.
* Unknown or unreadable facts fail closed: an unknown cause, an endpoint whose service unit is not configured or unreadable telemetry
  makes the action unavailable, with a plain message and the guided steps.
* Nothing here writes a route: the dashboard reaches this module only through the intents ``fleet.requalify``, ``fleet.activate_requalified``
  and ``fleet.requalify_cancel``, and reads it through one bounded GET.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shlex
import sqlite3
import threading
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from . import __version__, time_words
from . import qualification_run as qrun
from . import operator_commands as oc
from . import qualification_suite as suite
from .build_identity import controller_build
from .config import MachineServiceSource, Settings
from .policy_store import live_policies_body
from .workstation_setup import container_mode, host_compose_command
from .environment_contracts import _time
from .errors import ConductorError, ConfigurationError
from .qualification_gate import (
    AGENT_TOOL_UNRECORDED, CONTROLLER_MACHINE, DEFAULT_MIN_KIND, KIND_ORDER, NO_FRESH_EXACT_QUALIFICATION, QUALIFICATION_CONTROLLER_BUILD_MISMATCH, QUALIFICATION_KIND_BELOW_MINIMUM,
    endpoint_identity_matches, endpoint_machine, exact_qualification, load_active_fleet, record_from_connection, runtime_adapter_of,
)
from .environment_contracts import FleetManifest
from .qualification_suite import EXPIRY_WARNING_DAYS

LOG = logging.getLogger("forgecommand")


# Shown before every start (operator decision 2026-10-09): a failed check is trusted over an older pass.
FAILURE_NOTE = ("If a model fails, it stops taking work until it passes again, even if its earlier qualification "
                "had time left.")

SCHEMA_VERSION = "1.0"
POLICY_VERSION = "fleet-requalify-1"
JOB_ID_PREFIX = "rj-"

# ---- job states
PREPARING, WAITING_FOR_WORK, REQUALIFYING = "PREPARING", "WAITING_FOR_WORK", "REQUALIFYING"
READY_TO_ACTIVATE, ACTIVATING = "READY_TO_ACTIVATE", "ACTIVATING"
ACTIVATED, DECLINED, FAILED, CANCELED, INTERRUPTED = "ACTIVATED", "DECLINED", "FAILED", "CANCELED", "INTERRUPTED"
# QF-6d1: a renewal that was started without a person present and could not finish on its own; it is done, and a person renews from the Status page.
NEEDS_PERSON = "NEEDS_PERSON"
# QF-6d1: how a job was started.  Both are recorded once, when the job is recorded.
ATTENDED, UNATTENDED = "attended", "unattended"
RUNNING_STATES = (PREPARING, WAITING_FOR_WORK, REQUALIFYING)
ACTIVE_STATES = (*RUNNING_STATES, READY_TO_ACTIVATE, ACTIVATING)
TERMINAL_STATES = (ACTIVATED, DECLINED, FAILED, CANCELED, INTERRUPTED, NEEDS_PERSON)
STATE_WORDS = {
    PREPARING: "Starting", WAITING_FOR_WORK: "Waiting for running work to finish", REQUALIFYING: "Requalifying the models",
    READY_TO_ACTIVATE: "Passed, waiting for your decision", ACTIVATING: "Activating", ACTIVATED: "Activated", DECLINED: "Not activated (you declined)",
    FAILED: "Failed", CANCELED: "Canceled", INTERRUPTED: "Interrupted",
    NEEDS_PERSON: "Needs a person: renew from the Status page",
}

# ---- why the one button can or cannot fix a qualification notice
EXPIRED, EXPIRING, BUILD_MISMATCH = "EXPIRED", "EXPIRING", "BUILD_MISMATCH"
IDENTITY_CHANGED, NO_ACTIVE_FLEET, NO_VALID_RECORD = "IDENTITY_CHANGED", "NO_ACTIVE_FLEET", "NO_VALID_RECORD"
MISSING = "MISSING"  # F-053: a model in the active Fleet has no record at all in its snapshot (no FAIL or REVOKED evidence), so requalifying fixes it
POLICY_MINIMUM, SERVICE_UNIT_UNKNOWN, UNREADABLE, NOTHING_TO_DO = "POLICY_MINIMUM", "SERVICE_UNIT_UNKNOWN", "UNREADABLE", "NONE"
UNSUPPORTED_SUITE = "UNSUPPORTED_SUITE"  # F-075: the active Fleet requires a suite version this release cannot run, so one button cannot requalify it
# FC-43d1 (scope ECO-D-057): a person retrying a check.  RETRY_FAILED: the newest FAIL for the exact identity and role has no later PASS.  RETRY_REVOKED: a record for the
# exact identity and role was revoked.  The old evidence stays as it is; a new PASS counts only after the person's own activation.  Unreadable evidence stays NO_VALID_RECORD.
RETRY_FAILED, RETRY_REVOKED = "RETRY_FAILED", "RETRY_REVOKED"
# FC-43d1c: a Fleet that was imported but never activated.  FIRST_ACTIVATION is the one cause in this group a button fixes; the other two are guided only.  FIRST_FLEET_AMBIGUOUS: more than one Fleet id is
# imported and no activation event exists, so which one is meant is not a guess for a button to make.  FLEET_DEACTIVATED: the newest activation event is a deactivation, which a person did on purpose.
FIRST_ACTIVATION, FIRST_FLEET_AMBIGUOUS, FLEET_DEACTIVATED = "FIRST_ACTIVATION", "FIRST_FLEET_AMBIGUOUS", "FLEET_DEACTIVATED"
NOTHING_ACTIVATED = "No Fleet was activated, so nothing can run on these models yet."  # said instead of "the previous Fleet is still active" when the job was a first activation
ELIGIBLE_CAUSES = (MISSING, RETRY_REVOKED, RETRY_FAILED, BUILD_MISMATCH, EXPIRED, EXPIRING, FIRST_ACTIVATION)  # most to least urgent; the only causes one button can fix
# FC-48f6: a new agent tool copy to qualify on a Fleet whose models are all current.  Only ever the cause when a caller names candidates; it is not part of ELIGIBLE_CAUSES' urgency.
AGENT_TOOL_CANDIDATE = "AGENT_TOOL_CANDIDATE"
# FC-QT-ADMIN A2.5 (QTA-d1a): a CANDIDATE Fleet version (the active Fleet with other case time limits) whose models must pass again under it.  Only ever the cause of a job that ``start`` was
# given a ``candidate`` for; the assessment never offers it.
LIMITS_CHANGED = "LIMITS_CHANGED"
# R22-ADD-ROLES-ADMIN (ECO-D-226, ECO-D-227): an imported, never-activated Fleet version that adds roles to the active one, qualified in full (every required role of every server,
# nothing carried).  Only ``start_version`` makes a job with this cause, always for a person.  It activates only when a person says yes through the existing activate
# step, which needs fleet:requalify, not an administrator.
ROLES_ADDED = "ROLES_ADDED"
_BLOCKING_ORDER = (NO_ACTIVE_FLEET, UNREADABLE, IDENTITY_CHANGED, UNSUPPORTED_SUITE, NO_VALID_RECORD, AGENT_TOOL_UNRECORDED, POLICY_MINIMUM)

# ---- bounds
READY_EXPIRY_SECONDS = 7200.0           # a passed job waits this long for a person; then it is treated as declined and dispatch is restored
HOLD_DEFAULT_SECONDS = 4 * 3600.0       # QTA-d1b: how long a job may keep new work paused, from its start; then it ends as failed and dispatch is restored
HOLD_MAX_SECONDS = 24 * 3600.0          # the longest hold a caller may ask for at the start; a deadline is never extended automatically (only a person may raise it, QTA-d2, up to 24 h from the start)
DRAIN_TIMEOUT_SECONDS = 6 * 3600.0      # how long the job waits for running work before giving up (it never stops that work)
DRAIN_POLL_SECONDS = 2.0
VIEW_RECENT_SECONDS = 86_400.0          # a finished job stays visible on the Status page for a day
MAX_MESSAGE = 1500
MAX_READY_MESSAGE = 2000  # the message column's own limit: a job that waits for the workstation carries its three commands
MAX_WHY = 1000  # a reason quoted inside a job message: it leaves room for the words around it within MAX_MESSAGE
SWITCHES = ("paused", "workers_drain")


def running_claims(db: Any, endpoint_ids: list[str], *, machine_id: str | None = None) -> int:
    """How many ACTIVE claims run on the named endpoints (a claim's capability id ends in ``:<endpoint id>``); ``machine_id`` limits the count to capabilities of that machine (FC-43c2a)."""
    total = 0
    for endpoint_id in endpoint_ids:
        escaped = endpoint_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        if machine_id is None:
            total += int(db.query("SELECT COUNT(*) c FROM capability_claims WHERE state='ACTIVE' AND capability_id LIKE ? ESCAPE '\\'", ("%:" + escaped,))[0]["c"])
        else:
            total += int(db.query("SELECT COUNT(*) c FROM capability_claims WHERE state='ACTIVE' AND machine_id=? AND capability_id LIKE ? ESCAPE '\\'", (machine_id, "%:" + escaped))[0]["c"])
    return total


class RequalifyRefused(ConductorError):
    """A plain, already-worded refusal with a stable code; nothing was started or changed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _kept(cause: Any, end: str = ".") -> str:
    """The clause that says the Fleet was not changed: the previous Fleet is still active, or, for a first activation, that no Fleet was ever activated (FC-43d1c)."""
    return (NOTHING_ACTIVATED[:-1] if cause == FIRST_ACTIVATION else "The previous Fleet is still active and was not changed") + end


def retry_step(job: dict[str, Any], *, capital: bool = False) -> str:
    """The step that tries a job again.  A ROLES_ADDED job is started again with Qualify version on the Admin page; every other cause is requalified again."""
    words = f"select Qualify version {job['fleet_id']} on the Admin page" if job["cause"] == ROLES_ADDED else "requalify again"
    return words[0].upper() + words[1:] if capital else words


def refused(code: str, what: str, why: str, nxt: str) -> RequalifyRefused:
    return RequalifyRefused(code, f"{what} {why} Next: {nxt}")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _bounded(value: Any, limit: int = MAX_MESSAGE) -> str:
    return " ".join(str(value).split())[:limit]


def _shown(value: Any, limit: int) -> str:
    """``value`` on one line for a person to read: whole within ``limit``, else shortened by ``operator_commands.bounded_words``, never inside a word or a command."""
    return oc.bounded_words(" ".join(str(value).split()), limit)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def new_job_id() -> str:
    return JOB_ID_PREFIX + uuid.uuid4().hex[:16]


def is_job_id(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 19 and value.startswith(JOB_ID_PREFIX) and all(character in "0123456789abcdef" for character in value[3:])


# ------------------------------------------------------------------------------------------------ process identity
def start_ticks(pid: int) -> int | None:
    """The kernel start time of a process (clock ticks since boot), or None when it cannot be read.  With the pid it identifies one process."""
    try:
        text = Path(f"/proc/{int(pid)}/stat").read_text()
        return int(text.rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def owner_alive(pid: Any, ticks: Any) -> bool:
    """Whether the process that owns a job is still the same running process.  Unknown means alive, so a job is never taken from a live owner."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return ticks is None or start_ticks(pid) in (None, ticks)
    current = start_ticks(pid)
    if current is not None:
        return ticks is None or current == ticks
    if Path("/proc/self/stat").exists():
        return False  # /proc works and this pid is not in it: the process is gone
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# ---------------------------------------------------------------------------------------------------- eligibility
def _requirement(connection: Any, settings: Settings) -> tuple[bool, str]:
    """(some repository's policy requires qualified dispatch, the strongest minimum qualification kind the policies ask for)."""
    from .profiles import effective_policy_for
    policies = live_policies_body(settings, connection)
    required, minimum = False, DEFAULT_MIN_KIND
    for row in connection.execute("SELECT repository_id,policy_profile FROM repositories ORDER BY repository_id"):
        flag, kind = effective_policy_for(policies, str(row["policy_profile"])).qualification_requirement()
        if flag:
            required, minimum = True, max(minimum, kind, key=KIND_ORDER.__getitem__)
    return required, minimum


def _matching_records(connection: Any, fleet: Any, endpoint: dict[str, Any], role: str) -> list[Any]:
    """Records of the active Fleet's snapshot that name this endpoint's exact identity and role (whatever their state)."""
    found = []
    for qualification_id, digest in fleet.snapshot.items():
        try:
            record = record_from_connection(connection, qualification_id, digest)
        except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError):
            continue
        if record is None:
            continue
        q = record.envelope.payload
        if (q["capability_id"] == endpoint["capability_id"] and q["endpoint_id"] == endpoint["endpoint_id"] and q["provider"] == endpoint["provider"]
                and q["build"] == endpoint["build"] and q["catalog_digest"] == endpoint["catalog_digest"] and q["config_digest"] == endpoint["config_digest"]
                and q["harness_digest"] == endpoint["harness_digest"] and q["resource_profile"] == endpoint["resource_profile"] and role in q["roles"]):
            found.append(record)
    return found


def _expired_only(connection: Any, fleet: Any, endpoint: dict[str, Any], role: str, now: datetime) -> bool:
    """True when the only thing wrong with this role is that its PASS record has expired (a revoked or failed record is a different matter)."""
    for record in _matching_records(connection, fleet, endpoint, role):
        q = record.envelope.payload
        if q["result"] != "PASS" or q["manifest_digest"] != fleet.manifest.digest or _time(q["expires_at"], "expires_at") > now:
            continue
        revoked = connection.execute("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='REVOKED' LIMIT 1", (record.envelope.object_id,)).fetchone()
        if revoked is None:
            return True
    return False


def _bad_evidence_kind(connection: Any, fleet: Any, endpoint: dict[str, Any], role: str) -> str | None:
    """What the ledger holds against this endpoint's exact identity and role under the active manifest: ``RETRY_REVOKED``, ``RETRY_FAILED``, ``NO_VALID_RECORD`` or None.

    A revoked record counts always (and wins over a FAIL); a FAIL counts unless a PASS was observed after it; anything unreadable is ``NO_VALID_RECORD``, so unknown is
    never "missing" and never a retry."""
    try:
        newest_pass: datetime | None = None
        newest_fail: datetime | None = None
        revoked = False
        for row in connection.execute("SELECT qualification_id,payload_json FROM qualification_records WHERE manifest_digest=? AND capability_id=? AND endpoint_id=?",
                                      (fleet.manifest.digest, endpoint["capability_id"], endpoint["endpoint_id"])).fetchall():
            q = json.loads(str(row["payload_json"]))
            if not (q["provider"] == endpoint["provider"] and q["build"] == endpoint["build"] and q["catalog_digest"] == endpoint["catalog_digest"]
                    and q["config_digest"] == endpoint["config_digest"] and q["harness_digest"] == endpoint["harness_digest"]
                    and q["resource_profile"] == endpoint["resource_profile"] and role in q["roles"]):
                continue
            if connection.execute("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='REVOKED' LIMIT 1", (row["qualification_id"],)).fetchone() is not None:
                revoked = True
                continue
            observed = _time(q["observed_at"], "observed_at")
            if q["result"] == "FAIL":
                newest_fail = observed if newest_fail is None else max(newest_fail, observed)
            else:
                newest_pass = observed if newest_pass is None else max(newest_pass, observed)
        if revoked:
            return RETRY_REVOKED
        return RETRY_FAILED if newest_fail is not None and (newest_pass is None or newest_pass < newest_fail) else None
    except Exception:  # noqa: BLE001 - unreadable evidence is never "simply missing" and never a retry
        return NO_VALID_RECORD


def _bad_evidence(connection: Any, fleet: Any, endpoint: dict[str, Any], role: str) -> bool:
    """True when the ledger holds FAILED or REVOKED (or unreadable) evidence for this endpoint's exact identity and role under the active manifest."""
    return _bad_evidence_kind(connection, fleet, endpoint, role) is not None


def _role_cause(connection: Any, fleet: Any, endpoint: dict[str, Any], role: str, now: datetime, minimum: str, build: str,
                runtime_adapter: str) -> tuple[str, datetime | None]:
    """``runtime_adapter`` (FC-48s5b) is the adapter of the dispatch capability (the configured transport), never the Fleet manifest's capability id."""
    record, code = exact_qualification(connection, fleet, endpoint, role=role, now=now, min_kind=minimum, controller_build=build,
                                          runtime_adapter=runtime_adapter)
    if record is not None:
        expiry = _time(record.envelope.payload["expires_at"], "expires_at")
        return (EXPIRING if expiry - now <= timedelta(days=EXPIRY_WARNING_DAYS) else NOTHING_TO_DO), expiry
    if code == QUALIFICATION_CONTROLLER_BUILD_MISMATCH:
        return BUILD_MISMATCH, None
    if code == QUALIFICATION_KIND_BELOW_MINIMUM:
        return POLICY_MINIMUM, None
    if code == AGENT_TOOL_UNRECORDED:   # a readable PASS from before agent tools were recorded (pane transport), now judged under the agent-tool transport
        return AGENT_TOOL_UNRECORDED, None
    if code == NO_FRESH_EXACT_QUALIFICATION and _expired_only(connection, fleet, endpoint, role, now):
        return EXPIRED, None
    if code == NO_FRESH_EXACT_QUALIFICATION:
        bad = _bad_evidence_kind(connection, fleet, endpoint, role)
        if bad is None and not _matching_records(connection, fleet, endpoint, role):
            return MISSING, None
        if bad in (RETRY_REVOKED, RETRY_FAILED):
            return bad, None
    return NO_VALID_RECORD, None


def _guided(code: str, reason_endpoints: str, fleet_id: str | None, settings: Settings | None = None, profile_id: str | None = None,
            _fleet_endpoints: list[tuple[str, str]] | None = None) -> tuple[str, list[str]]:
    """The guided steps, with each printed ``forgecommand`` command in the container form (``docker compose exec forgecommand forgecommand ...``) in a container."""
    words, steps = _guided_plain(code, reason_endpoints, fleet_id, settings, profile_id, _fleet_endpoints)
    if container_mode():
        steps = [step.replace("`forgecommand ", f"`{host_compose_command()} exec forgecommand forgecommand ") for step in steps]
    return words, steps


def _guided_plain(code: str, reason_endpoints: str, fleet_id: str | None, settings: Settings | None = None, profile_id: str | None = None,
                  _fleet_endpoints: list[tuple[str, str]] | None = None) -> tuple[str, list[str]]:
    """(what is wrong in plain words, the guided steps) for a cause the one button cannot fix.  Every command is complete (F-054): the
    endpoint, Fleet, service unit, actor and reason are filled in from what ForgeCommand knows, or shown as a labelled example."""
    endpoints = [name.strip() for name in reason_endpoints.split(",") if name.strip()]
    _fleet_endpoints = _fleet_endpoints or []
    if code == NO_ACTIVE_FLEET:
        endpoint = oc.primary_endpoint_id(settings)
        return ("No Fleet is active, so there is no qualification for one button to renew.",
                ["Draft and import a Fleet (`forgecommand fleet draft`, `forgecommand fleet import`) or run the setup wizard (`forgecommand setup wizard`), then qualify and activate it on the workstation: "
                 f"`{oc.qualification_run_command(settings, endpoint)}` (fleet qualification guide, 'The run, stage by stage')."])
    if code == FIRST_FLEET_AMBIGUOUS:
        commands = " and ".join(f"`{oc.qualification_run_command(settings, endpoint, name)}`" for name, endpoint in _fleet_endpoints)
        return (f"More than one Fleet has been imported ({', '.join(name for name, _ in _fleet_endpoints)}) and none was ever activated, so ForgeCommand cannot tell which one you mean. "
                "A button must not guess which models may take work.",
                [f"Choose one on the workstation and qualify and activate it: {commands} (fleet qualification guide, 'The run, stage by stage')."])
    if code == FLEET_DEACTIVATED:
        name, endpoint = _fleet_endpoints[0] if _fleet_endpoints else (fleet_id or "my-fleet", oc.primary_endpoint_id(settings))
        return (f"Every model was turned off on purpose (Fleet {name} was deactivated), and one button must not undo that.",
                ["To turn models on again, plan and activate a Fleet on the workstation: "
                 f"`{oc.qualification_run_command(settings, endpoint, name)}` (it qualifies, plans and activates; fleet qualification guide, 'The run, stage by stage')."])
    if code == IDENTITY_CHANGED:
        commands = " and ".join(f"`{oc.model_change_command(settings, name)}`" for name in (endpoints or [oc.primary_endpoint_id(settings)]))
        return (f"A model server no longer matches the active Fleet ({reason_endpoints}). A button cannot vouch for a different model, so it is not offered.",
                [f"On the workstation, record the change and requalify it: {commands} "
                 "(model server changes guide, 'Change a model'). The dashboard can hold a model server before the change and release the hold afterward; the change itself is recorded on the workstation."])
    if code == UNSUPPORTED_SUITE:
        endpoint = endpoints[0] if endpoints else oc.primary_endpoint_id(settings)
        return (f"The active Fleet requires a qualification suite version that this release of ForgeCommand cannot run ({reason_endpoints}), so the models cannot be requalified.",
                [f"Draft the next Fleet version with `{oc.fleet_draft_command(endpoint, fleet_id or 'my-fleet', profile_id)}`, import it, then qualify and activate it "
                 f"with `{oc.qualification_run_command(settings, endpoint)}` (install guide, 'Upgrade later')."])
    if code == POLICY_MINIMUM:
        return ("Your policy asks for a stronger qualification than the built-in suite produces (QUICK only), so one button cannot satisfy it.",
                ["To lower the minimum, run `forgecommand policy set profile-option PROFILE --min-qualification-kind QUICK` (it shows the change and asks first). "
                 "A stronger qualification from your own longer suite is the advanced path (fleet qualification guide, 'Requalify the Fleet')."])
    if code == SERVICE_UNIT_UNKNOWN:
        name = endpoints[0] if endpoints else oc.primary_endpoint_id(settings)
        return (f"ForgeCommand does not know which service unit serves {reason_endpoints}, and a qualification with unknown restart telemetry is never valid, so the button is not offered.",
                [f"On the workstation, run `forgecommand setup wizard` and choose the qualification step for {name}: it finds the service that serves it (and its container, if it runs in one) and asks you to confirm it, "
                 "then use the button again (fleet qualification guide, 'Requalify the Fleet')."])
    if code == AGENT_TOOL_UNRECORDED:
        return (f"The qualification for {reason_endpoints or 'the Fleet'} does not record which agent tool it ran with, and work now runs through an agent tool, "
                "so ForgeCommand cannot tell whether the tool that would do the work is the one that was tested. One button does not choose a tool for you, so it is not offered.",
                ["On the workstation, qualify the agent tool: run `forgecommand agent-tool qualify`. It copies the configured tool and requalifies the active Fleet with it; "
                 "then say yes with `forgecommand agent-tool activate JOB_ID` (agent tool guide, 'Qualify a candidate')."])
    if code == UNREADABLE:
        return ("The Fleet's qualification state could not be read, so it is not safe to offer the button.",
                ["Run `forgecommand doctor` on the workstation, fix what it reports, then select Refresh."])
    # NO_VALID_RECORD: evidence that could not be read, or is unhealthy in a way a retry cannot judge
    commands = " and ".join(f"`{oc.qualification_run_command(settings, name, fleet_id)}`" for name in (endpoints or [oc.primary_endpoint_id(settings)]))
    return (f"A qualification for {reason_endpoints or 'the Fleet'} could not be read or is not in a state one button can judge, which is more than an expiry. A button should not paper over that, so it is not offered.",
            [f"Look at the result on the workstation, then run {commands} (fleet qualification guide, 'Requalify the Fleet')."])


def _plain_http_off_loopback(manifest: FleetManifest) -> bool:
    """The same test the activation uses for its LAN_HTTP_DATA_BOUNDARY confirmation (a confirmation only the workstation gives)."""
    payload = manifest.envelope.payload
    return bool(payload["network"] in {"PRIVATE", "WIREGUARD"} and any(str(item["url"]).startswith("http://") for item in payload["endpoints"]))


def _newest_manifest(connection: Any, fleet_id: str) -> FleetManifest:
    row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? ORDER BY sequence_id DESC LIMIT 1", (fleet_id,)).fetchone()
    return FleetManifest.from_object({"schema_version": row["schema_version"], "object_id": row["fleet_id"], "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]})


def _fleet_endpoint(connection: Any, fleet_id: str) -> tuple[str, str]:
    """(Fleet id, one of its endpoint ids) for a guided command; an unreadable manifest gives an example endpoint name."""
    try:
        names = sorted(str(item["endpoint_id"]) for item in _newest_manifest(connection, fleet_id).envelope.payload["endpoints"] if "assistant_endpoint" not in item)
        if names:
            return fleet_id, names[0]
    except Exception:  # noqa: BLE001 - only the wording of a guided step depends on it
        pass
    return fleet_id, "my-model"


def _never_activated(connection: Any) -> tuple[FleetManifest | None, str, list[tuple[str, str]]]:
    """No Fleet is active.  (the manifest a first activation would qualify, FIRST_ACTIVATION, []) when no activation event exists at all and exactly one Fleet id is imported (its newest version);
    otherwise (None, the guided code, the Fleets to name): NO_ACTIVE_FLEET (none imported), FIRST_FLEET_AMBIGUOUS (several), FLEET_DEACTIVATED (the newest event is a deactivation, a person's choice)."""
    newest = connection.execute("SELECT event_type,fleet_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    if newest is not None:
        if newest["event_type"] != "DEACTIVATED":
            return None, UNREADABLE, []
        return None, FLEET_DEACTIVATED, [_fleet_endpoint(connection, str(newest["fleet_id"]))]
    ids = [str(row["fleet_id"]) for row in connection.execute("SELECT DISTINCT fleet_id FROM fleet_manifests ORDER BY fleet_id")]
    if not ids:
        return None, NO_ACTIVE_FLEET, []
    if len(ids) > 1:
        return None, FIRST_FLEET_AMBIGUOUS, [_fleet_endpoint(connection, name) for name in ids]
    return _newest_manifest(connection, ids[0]), FIRST_ACTIVATION, []


# QF-6e3b / POSTM2-ASSIST-BIND: an enabled assistant adapter's binding carries across an activation that keeps the same Fleet manifest and qualification evidence (the binding check, B1).  The notice is built here and
# only here: it names the adapters that THIS activation would make need a rebind (`adapter rebind`, QF-6e3a), and separately the adapters that are not usable now for a reason a rebind does not fix.
# A later guided flow changes these lines (or `rebind_notice`) and every surface (the answer, the dashboard text, the command line) follows.
REBIND_NOTICE_LINE = ("After activation, enabled assistant adapters must be bound again: run `forgecommand adapter rebind {adapter_id} --plan`, "
                      "then `--confirm <digest> --actor <your-name> --reason <text>`")
UNUSABLE_NOTICE_LINE = "Adapter {adapter_id} is not usable now: {reason}; a rebind will not fix this; see `forgecommand adapter probe {adapter_id}`"
UNREADABLE_NOTICE_LINE = "Adapter {adapter_id}: its state could not be read, so it may need `forgecommand adapter rebind {adapter_id} --plan` after activation"
UNREADABLE_LIST_LINE = "Enabled assistant adapters could not be listed, so they may need a rebind after activation: run `forgecommand adapter status`, then `forgecommand adapter rebind ADAPTER_ID --plan` for each enabled assistant adapter"


def rebind_notice(connection: Any, *, manifest_digest: str | None = None, qualification_snapshot: list[dict[str, str]] | None = None) -> list[str]:
    """Plain lines for the enabled assistant adapters (runtime adapters share the event table and are left out), read-only, never raises, never ``[]`` on a read failure.

    Each adapter is judged on its own against the activation to come: the same Fleet chain with ``manifest_digest`` and ``qualification_snapshot`` (default: those of the newest activation event,
    that is, an activation that changes nothing).  A binding that would not carry gets the rebind line; one whose evidence fails now gets the "not usable" line instead (a rebind does not fix it);
    one whose profile or evidence cannot be read gets a conservative line.  No line means the adapter keeps working.  An unreadable list of enabled adapters gives one generic line."""
    from .adapter_contracts import AssistantAdapterProfile, structural_registry
    from .adapter_ledger import AdapterEvidenceLedger
    from .fleet_lifecycle import FleetLifecycle
    try:
        ids = [str(row[0]) for row in connection.execute(
            "SELECT adapter_id FROM adapter_enablement_events e WHERE event_type='ENABLED' AND adapter_id IN (SELECT adapter_id FROM assistant_adapter_profiles) AND sequence_id="
            "(SELECT MAX(sequence_id) FROM adapter_enablement_events WHERE adapter_id=e.adapter_id) ORDER BY adapter_id").fetchall()]
    except Exception:  # noqa: BLE001 - a notice must never break the eligibility answer
        return [UNREADABLE_LIST_LINE]
    prospective: tuple[str, list[dict[str, str]]] | None = None
    prospective_failed = False
    if ids:
        try:
            if manifest_digest is None or qualification_snapshot is None:
                head_body = FleetLifecycle._payload(AdapterEvidenceLedger._global_activation_head(connection))  # noqa: SLF001 - the one validated reader of the newest activation event and its payload; the notice must judge the same head the binding check uses
                manifest_digest = str(head_body["manifest_digest"]) if manifest_digest is None else manifest_digest
                qualification_snapshot = list(head_body["qualification_snapshot"]) if qualification_snapshot is None else qualification_snapshot
            prospective = (manifest_digest, list(qualification_snapshot))
        except Exception:  # noqa: BLE001
            prospective_failed = True
    lines: list[str] = []
    for adapter_id in ids:
        try:
            if prospective is None or prospective_failed:
                raise ValueError("no activation to judge against")
            row = connection.execute("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=?", (adapter_id,)).fetchone()
            profile = AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": adapter_id, "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]}, structural_registry())
            state, reason = AdapterEvidenceLedger.prospective_binding_state(connection, profile, prospective[0], prospective[1])
        except Exception:  # noqa: BLE001 - one adapter that cannot be read never hides the others
            lines.append(UNREADABLE_NOTICE_LINE.format(adapter_id=adapter_id))
            continue
        if state == "REBIND":
            lines.append(REBIND_NOTICE_LINE.format(adapter_id=adapter_id))
        elif state == "UNUSABLE":
            lines.append(UNUSABLE_NOTICE_LINE.format(adapter_id=adapter_id, reason=reason))
    return lines


def assess(connection: Any, settings: Settings, *, now: datetime | None = None, agent_tool_candidates: dict[str, Any] | None = None) -> dict[str, Any]:
    """Can one button fix what the qualification notice says?  Read-only, on the caller's snapshot; never raises, unknown is "no".

    The answer names the cause (MISSING, RETRY_REVOKED, RETRY_FAILED, BUILD_MISMATCH, EXPIRED, EXPIRING are the only ones one button can fix), the Fleet it is about, each
    endpoint with its own cause, and, when it cannot be fixed here, why and the guided steps.  ``digest`` covers exactly the facts a person
    decided on, so a precondition bound to it goes stale when any of them moves.

    ``agent_tool_candidates`` (FC-48f6, machine -> "source" or an exact triple) makes a new agent tool copy its own eligible cause, AGENT_TOOL_CANDIDATE, when no model needs anything else;
    the request map is part of the digest.  Nothing is hashed or copied here.  Without it the answer and digest are exactly as before."""
    current = (now or datetime.now(UTC)).astimezone(UTC)
    result: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "code": NOTHING_TO_DO, "eligible": False, "fleet_id": None, "manifest_digest": None,
                              "activation_event_id": None, "activation_event_digest": None, "endpoints": [], "reason": "", "steps": [], "adapter_notice": [], "digest": ""}

    prospective_activation: dict[str, Any] = {}   # the manifest digest and snapshot the activation to come would hold, once known

    def finish(code: str, eligible: bool, reason: str = "", steps: list[str] | None = None) -> dict[str, Any]:
        result.update(code=code, eligible=eligible, reason=reason, steps=list(steps or []), adapter_notice=rebind_notice(connection, **prospective_activation))   # not part of the digest: it is advice, not a fact a person decided on
        facts = {"code": code, "eligible": eligible, "fleet_id": result["fleet_id"], "manifest_digest": result["manifest_digest"], "activation_event_digest": result["activation_event_digest"],
                 "endpoints": [{key: entry[key] for key in ("endpoint_id", "cause", "expires_at")} for entry in result["endpoints"]]}
        if agent_tool_candidates:
            facts["agent_tool_candidates"] = agent_tool_candidates
        result["digest"] = hashlib.sha256(_canonical(facts)).hexdigest()
        return result

    try:
        fleet, why = load_active_fleet(connection)
        candidate: FleetManifest | None = None
        if fleet is None:
            if why not in (None, "NO_ACTIVE_FLEET_EPOCH"):
                words, steps = _guided(UNREADABLE, "", None, settings)
                return finish(UNREADABLE, False, words, steps)
            candidate, code, named = _never_activated(connection)
            if candidate is None:
                words, steps = _guided(code, "", named[0][0] if named else None, settings, None, named)
                return finish(code, False, words, steps)
            result.update(fleet_id=str(candidate.envelope.object_id), manifest_digest=str(candidate.digest))
            manifest = candidate
        else:
            result.update(fleet_id=str(fleet.activation["fleet_id"]), manifest_digest=str(fleet.activation["manifest_digest"]),
                          activation_event_id=str(fleet.activation["event_id"]), activation_event_digest=str(fleet.activation["payload_sha256"]))
            manifest = fleet.manifest
            prospective_activation.update(manifest_digest=str(manifest.digest), qualification_snapshot=[{"qualification_id": str(k), "payload_sha256": str(v)} for k, v in sorted(fleet.snapshot.items())])
        _required, minimum = _requirement(connection, settings)
        build = controller_build()
        unsupported = sorted({str(item["endpoint_id"]) for item in manifest.envelope.payload["endpoints"] if "assistant_endpoint" not in item
                              for need in manifest.envelope.payload["activation_policy"]["required_suites"]
                              if need["capability_id"] == item["capability_id"] and need["suite_id"] == suite.SUITE_ID and not suite.is_supported_version(str(need["suite_version"]))})
        entries: list[dict[str, Any]] = []
        for endpoint in sorted(manifest.envelope.payload["endpoints"], key=lambda item: str(item["endpoint_id"])):
            if "assistant_endpoint" in endpoint:
                continue  # a review-only assistant endpoint is qualified by its own evidence and never runs this suite
            endpoint_id = str(endpoint["endpoint_id"])
            configured = next((item for item in settings.inference_endpoints if item.endpoint_id == endpoint_id), None)
            entry: dict[str, Any] = {"endpoint_id": endpoint_id, "capability_id": str(endpoint["capability_id"]), "roles": list(endpoint["roles"]), "cause": NOTHING_TO_DO,
                                     "expires_at": None}
            entry["service_unit_known"] = settings.telemetry_source(endpoint_id) is not None
            if configured is None or not endpoint_identity_matches(configured, endpoint):
                entry["cause"] = IDENTITY_CHANGED
            elif endpoint_id in unsupported:
                entry["cause"] = UNSUPPORTED_SUITE
            elif fleet is None:
                entry["cause"] = FIRST_ACTIVATION  # nothing was ever qualified into an active Fleet, so there is no record to judge; the run qualifies every role
            else:
                causes: list[str] = []
                expiries: list[datetime] = []
                for role in endpoint["roles"]:
                    cause, expiry = _role_cause(connection, fleet, endpoint, str(role), current, minimum, build,
                                                runtime_adapter_of(qrun.dispatch_capability_id(settings, endpoint_id)))
                    causes.append(cause)
                    if cause == MISSING:
                        entry.setdefault("missing_roles", []).append(str(role))
                    if expiry is not None:
                        expiries.append(expiry)
                entry["cause"] = next((code for code in (*_BLOCKING_ORDER, *ELIGIBLE_CAUSES) if code in causes), NOTHING_TO_DO)
                if expiries:
                    entry["expires_at"] = _iso(min(expiries))
            entries.append(entry)
        result["endpoints"] = entries
        causes = [entry["cause"] for entry in entries]
        if not entries:
            return finish(NOTHING_TO_DO, False, "The active Fleet has no model server that needs this suite.")
        blocker = next((code for code in _BLOCKING_ORDER if code in causes), None)
        if blocker is not None:
            names = ", ".join(entry["endpoint_id"] for entry in entries if entry["cause"] == blocker)
            words, steps = _guided(blocker, names, result["fleet_id"], settings, str(manifest.envelope.payload["deployment_profile_id"]))
            return finish(blocker, False, words, steps)
        fixable = next((code for code in ELIGIBLE_CAUSES if code in causes), None)
        if fixable is None and agent_tool_candidates:
            named = [entry for entry in entries if machine_of(settings, entry["endpoint_id"]) in agent_tool_candidates]
            for entry in named:
                entry["cause"] = AGENT_TOOL_CANDIDATE
            fixable = AGENT_TOOL_CANDIDATE if named else None
        if fixable is None:
            return finish(NOTHING_TO_DO, False, "Every model in the active Fleet holds a valid qualification for this controller build.")
        if KIND_ORDER[minimum] > KIND_ORDER[suite.KIND]:
            words, steps = _guided(POLICY_MINIMUM, "", result["fleet_id"], settings)
            return finish(POLICY_MINIMUM, False, words, steps)
        missing = [entry["endpoint_id"] for entry in entries if not entry["service_unit_known"]]
        if missing:
            words, steps = _guided(SERVICE_UNIT_UNKNOWN, ", ".join(missing), result["fleet_id"], settings)
            return finish(SERVICE_UNIT_UNKNOWN, False, words, steps)
        return finish(fixable, True, _cause_words(fixable, entries, fleet_id=result["fleet_id"], plain_http=candidate is not None and _plain_http_off_loopback(candidate)))
    except Exception:  # noqa: BLE001 - unknown is never eligible
        words, steps = _guided(UNREADABLE, "", result.get("fleet_id"), settings)
        return finish(UNREADABLE, False, words, steps)


def _cause_words(code: str, entries: list[dict[str, Any]], *, fleet_id: str | None = None, plain_http: bool = False) -> str:
    if code == AGENT_TOOL_CANDIDATE:
        names = ", ".join(entry["endpoint_id"] for entry in entries if entry["cause"] == code)
        return (f"Every model is qualified; this qualifies the agent tool copy with {names} before it can be used. Nothing switches until you have seen the results and said yes; "
                "the current tool keeps running work until then.")
    if code == LIMITS_CHANGED:
        names = ", ".join(entry["endpoint_id"] for entry in entries if entry["cause"] == code)
        return (f"The case time limits changed, so {names} must pass its checks again under them before the new Fleet version {fleet_id} can be activated. "
                "Nothing switches until you have seen the results and said yes; the current Fleet keeps running work until then.")
    if code == FIRST_ACTIVATION:
        names = ", ".join(entry["endpoint_id"] for entry in entries)
        text = (f"Fleet {fleet_id} was imported but never activated, so nothing can run on {names} yet. Qualifying checks each model of it one at a time with the full check; "
                "nothing is activated until you have seen the results and said yes.")
        if plain_http:
            text += (" This Fleet reaches its models over plain HTTP on a local network, so the last step, confirming that network boundary, is finished at the workstation; "
                     "the results are still recorded here.")
        return text
    if code == MISSING:
        lacking = [entry for entry in entries if entry["cause"] == MISSING]
        return ("; ".join(f"{entry['endpoint_id']} is in the Fleet but cannot take work: it has no qualification recorded in the active Fleet for "
                          f"{', '.join(entry.get('missing_roles') or entry['roles'])}" for entry in lacking)
                + ". Requalifying qualifies every model of the Fleet again and activates the result, which fixes it.")
    names = ", ".join(entry["endpoint_id"] for entry in entries)
    if code == BUILD_MISMATCH:
        return f"The controller was upgraded since {names} was qualified, so its qualification no longer matches this build. Requalifying it with the installed build fixes that."
    if code in (RETRY_FAILED, RETRY_REVOKED):
        names = ", ".join(entry["endpoint_id"] for entry in entries if entry["cause"] == code)
    if code == RETRY_FAILED:
        return (f"The last qualification check of {names} failed, so new work to it is refused. Retrying runs the full check again on the same suite and safeguards. "
                "Nothing changes until you activate a passing result; the failed record stays as evidence.")
    if code == RETRY_REVOKED:
        return (f"A qualification of {names} was revoked, so new work to it is refused. Retrying runs the full check again on the same suite and safeguards. "
                "Nothing changes until you activate a passing result; the revoked record stays revoked and is not deleted.")
    if code == EXPIRED:
        return f"The qualification of {names} has expired, so new work to it is refused. Requalifying renews it."
    return f"The qualification of {names} is about to expire. Requalifying now renews it before work to it is refused."


# ------------------------------------------------------------------------------------------------------ job rows
_ROW_COLUMNS = ("job_id", "state", "fleet_id", "manifest_digest", "activation_event_id", "cause", "actor", "owner_pid", "owner_start_ticks", "dispatch_before_json",
                "dispatch_changed_json", "dispatch_restored_at", "endpoints_json", "plan_json", "plan_digest", "message", "cancel_requested_at", "created_at", "updated_at",
                "finished_at", "hold_deadline_at", "trigger", "renewal_setting_version", "renewal_enabled_by", "renewal_key")


def _row_to_job(row: Any) -> dict[str, Any]:
    job = {key: row[key] for key in _ROW_COLUMNS}
    job["dispatch_before"] = json.loads(job.pop("dispatch_before_json"))
    job["dispatch_changed"] = json.loads(job.pop("dispatch_changed_json"))
    job["endpoints"] = json.loads(job.pop("endpoints_json"))
    stored = job.pop("plan_json")
    job["plan_bundle"] = None if stored is None else json.loads(stored)
    return job


def read_active_job(connection: Any) -> dict[str, Any] | None:
    """The active job on a caller's snapshot (SELECT only), for the attention list and the health summary."""
    row = connection.execute(f"SELECT {','.join(_ROW_COLUMNS)} FROM fleet_requalify_jobs WHERE state IN ({','.join('?' for _ in ACTIVE_STATES)}) LIMIT 1", ACTIVE_STATES).fetchone()
    return None if row is None else _row_to_job(row)


def read_latest_job(connection: Any) -> dict[str, Any] | None:
    row = connection.execute(f"SELECT {','.join(_ROW_COLUMNS)} FROM fleet_requalify_jobs ORDER BY created_at DESC, job_id DESC LIMIT 1").fetchone()
    return None if row is None else _row_to_job(row)


def get_job(db: Any, job_id: str) -> dict[str, Any] | None:
    rows = db.query(f"SELECT {','.join(_ROW_COLUMNS)} FROM fleet_requalify_jobs WHERE job_id=?", (job_id,))
    return _row_to_job(rows[0]) if rows else None


def active_job(db: Any) -> dict[str, Any] | None:
    rows = db.query(f"SELECT {','.join(_ROW_COLUMNS)} FROM fleet_requalify_jobs WHERE state IN ({','.join('?' for _ in ACTIVE_STATES)}) LIMIT 1", ACTIVE_STATES)
    return _row_to_job(rows[0]) if rows else None


def fleet_mutation_conflict(connection: Any, *, activation_event_id: str | None, check_job: bool) -> str | None:
    """FC-QT-ADMIN S4: the one decisive check a Fleet change makes INSIDE its own ``BEGIN IMMEDIATE`` transaction, so a raise of the case time limits and the start of a
    requalification cannot both go ahead on the same Fleet.  ``activation_event_id`` is the activation the caller judged (``None`` when it judged that no Fleet was active); the
    newest activation event must still be exactly that one.  ``check_job`` also refuses while a requalification job is active (the raise needs it; the job's own INSERT is already
    held to one active job by its unique index).  Returns the plain reason, or ``None`` when nothing moved."""
    head = connection.execute("SELECT event_id,event_type FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    current = str(head["event_id"]) if head is not None and str(head["event_type"]) == "ACTIVATED" else None
    if current != activation_event_id:
        return "The Fleet's activation changed while this was being prepared."
    if check_job and connection.execute(f"SELECT 1 FROM fleet_requalify_jobs WHERE state IN ({','.join('?' for _ in ACTIVE_STATES)}) LIMIT 1", ACTIVE_STATES).fetchone() is not None:
        return "A Fleet requalification is in progress."
    return None



UNATTENDED_ACTOR = "controller (unattended renewal)"      # QF-6d2: the actor of a job the controller starts and activates itself
# What a renewed record must keep identical to the record it replaces (QF-6d2, R5): the endpoint's identity, the controller build, the agent tool triple, the roles and the suite.
_RENEWAL_IDENTITY = ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "provider", "model", "build", "catalog_digest", "config_digest", "harness_digest",
                     "tier", "context", "max_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages", "suite_id", "suite_version",
                     "controller_build", "agent_tool")


class UnattendedRefused(ConfigurationError):
    """The unattended-activation predicate failed; ``clause`` says which part, in plain words.  Raised inside the activation's write lock, so nothing is written."""

    def __init__(self, clause: str) -> None:
        super().__init__(clause)
        self.clause = clause


def _renewal_key(payload: dict[str, Any]) -> str:
    return json.dumps({**{name: payload.get(name) for name in _RENEWAL_IDENTITY}, "roles": sorted(payload.get("roles") or [])}, sort_keys=True)


def _snapshot_records(connection: Any, refs: Any) -> dict[str, dict[str, Any]] | None:
    """{qualification id: payload} for every reference, read on ``connection``; ``None`` when a reference is malformed or names no stored record."""
    found: dict[str, dict[str, Any]] = {}
    try:
        for ref in refs:
            row = connection.execute("SELECT payload_json FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (ref["qualification_id"], ref["payload_sha256"])).fetchone()
            if row is None:
                return None
            found[str(ref["qualification_id"])] = json.loads(row["payload_json"])
    except (KeyError, TypeError, ValueError):
        return None
    return found


def unattended_failure(db: Any, connection: Any, job_id: str) -> str | None:
    """QF-6d2 (R5): the plain name of the first clause of the unattended-activation predicate that does not hold, or ``None`` when every one holds.

    Read on ``connection``, so inside the activation's write lock it is the decisive look.  Anything unreadable or unexpected fails (fail closed).  The setting clause is strict:
    any settings version after the one the job started under fails, even one that left the setting on (a limit: it asks a person once more rather than guess what changed)."""
    from .settings_store import SettingsStore
    row = connection.execute("SELECT * FROM fleet_requalify_jobs WHERE job_id=?", (job_id,)).fetchone()
    if row is None or row["trigger"] != UNATTENDED or row["renewal_setting_version"] is None:
        return "this job was not started for unattended renewal"
    record = SettingsStore(db).current(connection)
    if not record.readable or not record.unattended_renewal:
        return "unattended renewal is turned off now (or the settings cannot be read)"
    if record.version != row["renewal_setting_version"] or record.changed_by != row["renewal_enabled_by"]:
        return (f"the settings changed after this job started (it started under settings version {row['renewal_setting_version']}, enabled by {row['renewal_enabled_by']}; "
                f"they are now at version {record.version}), so the permission it started under is no longer certain")
    head = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    if head is None or head["event_type"] != "ACTIVATED" or head["event_id"] != row["activation_event_id"]:
        return "the Fleet was activated or changed after this job started"
    if head["fleet_id"] != row["fleet_id"] or head["manifest_digest"] != row["manifest_digest"]:
        return "the Fleet or its manifest is not the one this job started from"
    try:
        entries = json.loads(row["endpoints_json"])
        bundle = json.loads(row["plan_json"])
        plan = bundle["plan"]
        previous = json.loads(head["payload_json"])["qualification_snapshot"]
        manifest = connection.execute("SELECT payload_json FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (row["fleet_id"], row["manifest_digest"])).fetchone()
        endpoints = json.loads(manifest["payload_json"])["endpoints"]
    except (TypeError, ValueError, KeyError):
        return "the job's results, plan or the Fleet's records could not be read"
    if not entries or any(entry.get("state") != "PASSED" or any(role.get("result") != "PASS" for role in entry.get("roles", [])) for entry in entries):
        return "not every role of every model passed"
    if any("assistant_endpoint" in item for item in endpoints):
        return "this Fleet has assistant endpoints, whose bindings an unattended renewal does not carry over yet"
    if bundle.get("needs_workstation") or sorted(bundle.get("required") or []) != ["FLEET_ACTIVATION"] or sorted(bundle.get("confirmations") or {}) != ["FLEET_ACTIVATION"]:
        return "activating needs a confirmation that only a person at the workstation can give"
    if plan.get("plan_digest") != row["plan_digest"] or plan.get("fleet_id") != row["fleet_id"] or plan.get("manifest_digest") != row["manifest_digest"]:
        return "the stored activation plan does not match the job"
    renewed = [str(entry["qualification"]["qualification_id"]) for entry in entries if isinstance(entry.get("qualification"), dict)]
    old, new = _snapshot_records(connection, previous), _snapshot_records(connection, plan.get("qualification_snapshot") or [])
    if old is None or new is None:
        return "a qualification record in the plan or in the active Fleet could not be read"
    added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    if added != sorted(renewed) or len(added) != len(removed):
        return "the plan changes more than the renewed records (each renewed record must replace exactly one earlier one and nothing else may change)"
    taken: set[str] = set()
    for record_id in added:
        twins = [other for other in removed if _renewal_key(old[other]) == _renewal_key(new[record_id])]
        if len(twins) != 1 or twins[0] in taken:
            return f"the renewed record {record_id} does not replace exactly one earlier record of the same model, roles, suite, build and agent tool"
        if KIND_ORDER.get(new[record_id].get("kind"), -1) < KIND_ORDER.get(old[twins[0]].get("kind"), 99):
            return f"the renewed record {record_id} is a weaker kind of qualification ({new[record_id].get('kind')}) than the one it replaces ({old[twins[0]].get('kind')})"
        taken.add(twins[0])
    return None


def renewal_key(records: Any) -> str:
    """QF-6e1 (R7, S7): the once-per-window marker of an unattended renewal.

    ``records`` is one ``(snapshot record id, record digest, expires_at)`` triple for every EXPIRING record the job would renew (``expires_at`` is a text or a datetime).  The key is the
    SHA-256 of their canonical JSON, sorted, so the order they are given in does not matter and any change to an id, a digest or an expiry changes it.  It is not the activation event id, which moves
    whenever anything is activated.  An empty list or a malformed triple is refused (``ValueError``): a renewal of nothing has no key."""
    triples: list[list[str]] = []
    for item in records:
        try:
            record_id, digest, expires_at = item
        except (TypeError, ValueError) as exc:
            raise ValueError("a renewal key is made from (record id, record digest, expires_at) triples") from exc
        text = _iso(expires_at) if isinstance(expires_at, datetime) else expires_at
        if not all(isinstance(part, str) and part for part in (record_id, digest, text)):
            raise ValueError("a renewal key needs a record id, a record digest and an expiry, each as text")
        triples.append([record_id, digest, text])
    if not triples:
        raise ValueError("a renewal key needs at least one expiring record")
    return hashlib.sha256(_canonical(sorted(triples))).hexdigest()


def is_renewal_key(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and not set(value) - set("0123456789abcdef")


def unattended_suppressed(connection: Any, fleet_id: str, key: str) -> str | None:
    """QF-6e1 (R7): the id of the earlier unattended job that suppresses a new unattended start for ``fleet_id`` with ``key``, or ``None``.

    The newest unattended job for that Fleet with that key suppresses, whatever state it ended in (failed, cancelled, needing a person, even activated), unless an attended job for the same Fleet was
    recorded after it (a person renewed from the Status page, which lifts it).  Order is the order the rows were recorded in (rowid; the ledger never deletes), not the clock.  A newer passing job
    that was not activated does not lift it, because that would retry every cycle; a newer activation changes what is expiring, so the key changes and the old key is not asked about.  Read on
    ``connection``, so inside the INSERT's write lock it is the decisive look."""
    row = connection.execute("SELECT job_id, rowid FROM fleet_requalify_jobs WHERE fleet_id=? AND trigger=? AND renewal_key=? ORDER BY rowid DESC LIMIT 1", (fleet_id, UNATTENDED, key)).fetchone()
    if row is None:
        return None
    if connection.execute("SELECT 1 FROM fleet_requalify_jobs WHERE fleet_id=? AND trigger=? AND rowid>? LIMIT 1", (fleet_id, ATTENDED, row[1])).fetchone() is not None:
        return None
    return str(row[0])


class FleetMoved(ConfigurationError):
    """The newest activation is no longer the one a job started from (S3).  Raised inside the activation's write lock, so the activation is refused and rolled back."""


def is_assistant_payload(payload: dict[str, Any]) -> bool:
    return any("assistant_endpoint" in item for item in payload["endpoints"])


def is_assistant_fleet(manifest: FleetManifest) -> bool:
    return is_assistant_payload(manifest.envelope.payload)


def fleet_moved_refusal(moved: str) -> RequalifyRefused:
    """S3: the plain refusal for a job whose starting activation is no longer the Fleet's newest.  ``moved`` is the shared check's own sentence."""
    return refused("REQUALIFY_FLEET_MOVED", "The Fleet's activation changed while this requalification was running.",
                   f"{moved} Its results were prepared for the Fleet as it was, so activating them now could undo or overwrite what changed. Nothing was activated by this job.",
                   "look at the Fleet card, and start a new requalification if one is still needed. New work was allowed again as before.")


def _candidate_refusal(code: str, what: str, why: str, nxt: str) -> RequalifyRefused:
    return refused(code, what, why + " Nothing was recorded or changed.", nxt)


def _stripped(payload: dict[str, Any]) -> dict[str, Any]:
    """A Fleet payload without the two things a candidate may differ in: its id and its case time limits."""
    body = json.loads(json.dumps(payload))
    body.pop("fleet_id", None)
    body.get("activation_policy", {}).get("health_policy", {}).pop("time_limits", None)
    return body


def _envelope_of(item: Any) -> dict[str, Any]:
    envelope = item.envelope
    return {"schema_version": envelope.schema_version, "object_id": envelope.object_id, "payload": envelope.payload, "payload_sha256": envelope.payload_sha256}


def check_candidate(connection: Any, settings: Settings, candidate: Any, *, actor: str, now: datetime) -> dict[str, Any]:
    """Judge a candidate Fleet version completely, in memory, on the caller's connection (reads only).  Returns what the reservation writes; raises ``RequalifyRefused`` otherwise.

    The candidate is ``{"manifest": FleetManifest, "carried": [QualificationRecord, ...], "roles": {endpoint_id: [role, ...]}}``.  The manifest must equal the active one except its
    Fleet id and its case time limits; every carried record must be a carried record that is AVAILABLE for the candidate against its own source (the one ledger-level rule, with the record's
    events); the roles to run must be roles of the candidate that no carried record already covers; together they must cover every role the candidate requires."""
    from .carried_source import connection_query, resolve_source
    from .environment_contracts import QualificationEvent, QualificationRecord, qualification_availability, validate_qualification_binding

    def invalid(what: str, why: str, nxt: str = "give the manifest, the carried records and the roles to run again, correctly.") -> RequalifyRefused:
        return _candidate_refusal("CANDIDATE_INVALID", what, why, nxt)
    if not isinstance(candidate, dict) or set(candidate) != {"manifest", "carried", "roles"}:
        raise invalid("The candidate Fleet version is not complete.", "It needs exactly a manifest, its carried records and the roles to run.")
    try:
        manifest = FleetManifest.from_object(_envelope_of(candidate["manifest"]))
        carried = [QualificationRecord.from_object(_envelope_of(item)) for item in candidate["carried"]]
    except (ConfigurationError, AttributeError, TypeError, KeyError) as exc:
        raise invalid("The candidate Fleet version could not be read.", f"{_bounded(exc, 300)}.") from exc
    wanted = candidate["roles"]
    if (not isinstance(wanted, dict) or not wanted or any(not isinstance(key, str) or not isinstance(value, list) or not value or any(not isinstance(role, str) for role in value)
                                                           or len(set(value)) != len(value) for key, value in wanted.items())):
        raise invalid("The roles to run are not usable.", "They must name each endpoint once with a non-empty list of distinct role names, and at least one endpoint.")
    fleet, reason = load_active_fleet(connection)
    if fleet is None:
        raise _candidate_refusal("CANDIDATE_NO_ACTIVE_FLEET", "No Fleet is active." if reason in (None, "NO_ACTIVE_FLEET_EPOCH") else "The active Fleet could not be read.",
                                 "A candidate version is a change to the active Fleet, so there is nothing to change.", "select Refresh to see the current state.")
    active = fleet.manifest
    if is_assistant_fleet(active) or is_assistant_fleet(manifest):
        raise _candidate_refusal("CANDIDATE_ASSISTANT_FLEET", "This Fleet holds an assistant endpoint.", "Assistant results are recorded differently and are not carried to a new version.",
                                 "use Requalify to record fresh results.")
    if manifest.envelope.object_id == active.envelope.object_id or manifest.digest == active.digest:
        raise _candidate_refusal("CANDIDATE_NOT_NEW", f"The candidate is the active Fleet version {active.envelope.object_id!r} itself.", "A Fleet id is taken while that Fleet is active, so a new version needs a new id.",
                                 "give the candidate a new Fleet id.")
    if _stripped(manifest.envelope.payload) != _stripped(active.envelope.payload):
        raise _candidate_refusal("CANDIDATE_DIFFERS", "The candidate differs from the active Fleet in more than its Fleet id and case time limits.",
                                 "Only those two may change here; any other change is a different Fleet that needs its own qualification and review.", "change only the id and the time limits, or draft the new Fleet separately.")
    endpoints = {str(item["endpoint_id"]): item for item in manifest.envelope.payload["endpoints"]}
    required = {(str(item["capability_id"]), str(item["role"])) for item in manifest.envelope.payload["activation_policy"]["required_suites"]}
    query = connection_query(connection)
    covered: set[tuple[str, str]] = set()
    for record in carried:
        p = record.envelope.payload
        try:
            validate_qualification_binding(record, manifest)
        except ConfigurationError as exc:
            raise invalid(f"Carried record {record.envelope.object_id!r} does not belong to the candidate.", f"{_bounded(exc, 300)}.") from exc
        if "carried_from" not in p:
            raise invalid(f"Record {record.envelope.object_id!r} is not a carried record.", "Only a pass carried from an earlier, still-valid record may arrive with the candidate; a fresh result must be earned by running the check.")
        if p["actor"] != actor:
            raise invalid(f"Carried record {record.envelope.object_id!r} names another actor.", "A record is written under the person who asked for this.")
        if _time(p["observed_at"], "observed_at") > now:
            raise invalid(f"Carried record {record.envelope.object_id!r} is dated in the future.", "A record cannot be observed later than now.")
        events = [QualificationEvent.from_object({"schema_version": row["schema_version"], "object_id": row["event_id"], "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]})
                  for row in connection.execute("SELECT event_id,schema_version,payload_json,payload_sha256 FROM qualification_events WHERE record_id=? ORDER BY sequence_id", (record.envelope.object_id,))]
        if qualification_availability(record, manifest, events, now=now, source=resolve_source(query, record, now=now)) != "AVAILABLE":
            raise _candidate_refusal("CANDIDATE_RECORD_UNUSABLE", f"Carried record {record.envelope.object_id!r} cannot be used for the candidate.",
                                     "A pass that is revoked, expired, overtaken by a failure, from another controller build or no longer true against its source would show a model as ready that cannot take work.",
                                     "requalify those models instead of carrying them.")
        pairs = {(str(p["capability_id"]), role) for role in p["roles"]}
        if pairs & covered:
            raise invalid(f"Carried record {record.envelope.object_id!r} covers a role another carried record already covers.", "Each role is carried once.")
        covered |= pairs
    plan: list[tuple[str, str, list[str]]] = []
    to_run: set[tuple[str, str]] = set()
    for endpoint_id, roles in sorted(wanted.items()):
        endpoint = endpoints.get(endpoint_id)
        if endpoint is None:
            raise _candidate_refusal("CANDIDATE_ENDPOINT_UNKNOWN", f"Endpoint {endpoint_id!r} is not in the candidate Fleet.", "Only a model the candidate names can be requalified for it.",
                                     f"name one of: {', '.join(sorted(endpoints))}.")
        for role in roles:
            pair = (str(endpoint["capability_id"]), role)
            if role not in endpoint["roles"] or pair not in required:
                raise _candidate_refusal("CANDIDATE_ROLE_UNKNOWN", f"Role {role!r} is not a role the candidate requires of {endpoint_id!r}.", "A result for a role the Fleet does not require would never be used.",
                                         "name only roles the Fleet requires.")
            if pair in covered:
                raise _candidate_refusal("CANDIDATE_ROLE_CARRIED", f"Role {role!r} of {endpoint_id!r} is already covered by a carried record.", "Running it again would record a second result for the same role.",
                                         "leave it out of the roles to run, or do not carry it.")
            to_run.add(pair)
        if settings.telemetry_source(endpoint_id) is None:
            raise _candidate_refusal("SERVICE_UNIT_UNKNOWN", f"ForgeCommand does not know which service unit serves {endpoint_id}.", "Its restart telemetry cannot be read, and a qualification without it is never valid.",
                                     "run `forgecommand setup wizard` and choose the qualification step; it records where this server's telemetry comes from, then requalify again.")
        plan.append((endpoint_id, str(endpoint["capability_id"]), list(roles)))
    if not to_run:
        raise _candidate_refusal("CANDIDATE_NOTHING_TO_RUN", "No model is to be requalified.", "A requalification job exists to run checks.", "raise the limits with the time limit change instead.")
    uncovered = sorted(required - covered - to_run)
    if uncovered:
        raise _candidate_refusal("CANDIDATE_ROLES_UNCOVERED", "Some roles the candidate requires have neither a carried record nor a check to run: "
                                 + ", ".join(f"{capability}/{role}" for capability, role in uncovered) + ".", "Activating it would leave those roles unqualified.", "carry or requalify every required role.")
    return {"manifest": manifest, "carried": carried, "plan": plan, "activation_event_id": str(fleet.activation["event_id"]), "active_fleet_id": str(fleet.activation["fleet_id"])}


def _version_refusal(code: str, what: str, why: str, nxt: str) -> RequalifyRefused:
    return _candidate_refusal(f"ROLES_VERSION_{code}", what, why, nxt)


def check_roles_version(connection: Any, settings: Settings, fleet_id: Any, *, redraft: bool = True) -> dict[str, Any]:
    """R22-ADD-ROLES-ADMIN: judge an imported Fleet version that adds roles to the active one (reads only, on the caller's connection).  Returns what the job records; raises
    ``RequalifyRefused`` otherwise.

    The version counts as made by add-roles only when the data proves it: it was imported and never activated, it differs from the active version only by added roles
    (``setup_endpoint_add_roles.roles_only_difference``), and the configuration drafts exactly this version under its id now.  ``redraft`` is false only for the second look
    inside the write lock, where the stored digest is compared with the first look instead."""
    from . import setup_endpoint_add_roles as sear
    if not isinstance(fleet_id, str) or not fleet_id or len(fleet_id) > 128:
        raise _version_refusal("NOT_IMPORTED", "No Fleet version was named.", "The job qualifies one named Fleet version.", "name the Fleet version shown on the Admin page.")
    fleet, reason = load_active_fleet(connection)
    if fleet is None:
        raise _version_refusal("NO_ACTIVE_FLEET", "No Fleet is active." if reason in (None, "NO_ACTIVE_FLEET_EPOCH") else "The active Fleet could not be read.",
                               "A version that adds roles is a change to the active Fleet, so there is nothing to compare it with.", "finish guided setup first: forgecommand setup wizard.")
    active = fleet.manifest
    if fleet_id == active.envelope.object_id:
        raise _version_refusal("IS_ACTIVE", f"Fleet {fleet_id} is the active Fleet.", "This job qualifies a new version before it becomes active.", "use Requalify to renew the active Fleet.")
    if connection.execute("SELECT 1 FROM fleet_manifests WHERE fleet_id=? LIMIT 1", (fleet_id,)).fetchone() is None:
        raise _version_refusal("NOT_IMPORTED", f"Fleet {fleet_id} is not imported.", "Only an imported Fleet version can be qualified.", "add the roles first, which imports the new version.")
    manifest = _newest_manifest(connection, fleet_id)
    if is_assistant_fleet(active) or is_assistant_fleet(manifest):
        raise _version_refusal("ASSISTANT_FLEET", "This Fleet holds an assistant endpoint.", "Assistant results are recorded differently, so this job does not qualify it.",
                               "qualify it at the workstation with forgecommand qualification run.")
    if read_active_job(connection) is not None:
        raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers and record false failures. Nothing was recorded or changed.",
                      "watch it on the Status page, or cancel it there first.")
    added = None
    if connection.execute("SELECT 1 FROM fleet_activation_events WHERE fleet_id=? LIMIT 1", (fleet_id,)).fetchone() is None:
        added = sear.roles_only_difference(active.envelope.payload, manifest.envelope.payload)
    if not added:
        raise _version_refusal("NOT_ROLES", f"Fleet {fleet_id} is not a new version that only adds roles to the active Fleet {active.envelope.object_id}.",
                               "This job qualifies only a never-activated version with the same profile, servers and health limits, where servers only gain roles.",
                               "qualify that version at the workstation with forgecommand qualification run, or add the roles again from the Admin page.")
    endpoints = {str(item["endpoint_id"]): item for item in manifest.envelope.payload["endpoints"]}
    for endpoint_id in sorted(endpoints):
        try:
            settings.endpoint(endpoint_id)
        except ConfigurationError:
            raise _version_refusal("ENDPOINT_UNKNOWN", f"Model server {endpoint_id} of Fleet {fleet_id} is not in the configuration.", "A server that is not configured cannot be qualified.",
                                   "check the servers with: forgecommand setup endpoint list.") from None
    for endpoint_id, roles in sorted(added.items()):
        short = sear.tier_shortfalls(endpoints[endpoint_id].get("tier"), roles)
        if short:
            raise _version_refusal("TIER", sear.tier_words(endpoint_id, endpoints[endpoint_id].get("tier"), short), "A role the server's tier cannot take would fail its qualification.",
                                   "raise the tier with the command above and add the roles again, or leave those roles out.")
    missing = [endpoint_id for endpoint_id in sorted(endpoints) if settings.telemetry_source(endpoint_id) is None]
    if missing:
        raise _version_refusal("NO_TELEMETRY", f"No telemetry source is recorded for {', '.join(missing)}.", "A qualification without it is never valid.",
                               "record it on the Admin page (Telemetry source) or with forgecommand setup endpoint telemetry, then try again.")
    if redraft and sear.redraft_sha256(settings, active.envelope.payload, fleet_id) != manifest.digest:
        raise _version_refusal("NOT_ROLES", f"The configuration does not draft Fleet {fleet_id} as it was imported.", "The configuration changed since the version was imported, so it no longer proves what the version holds.",
                               "add the roles again from the Admin page, which drafts a new version from the configuration.")
    plan = [(str(item["endpoint_id"]), str(item["capability_id"]), [str(role) for role in item["roles"]]) for item in manifest.envelope.payload["endpoints"]]
    return {"manifest": manifest, "plan": plan, "added": added, "activation_event_id": str(fleet.activation["event_id"]), "active_fleet_id": str(fleet.activation["fleet_id"])}


def _version_digest(judged: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({"action": "qualify-version", "fleet_id": judged["manifest"].envelope.object_id, "manifest_digest": judged["manifest"].digest,
                                      "activation_event_id": judged["activation_event_id"], "plan": judged["plan"]})).hexdigest()


def latest_job(db: Any) -> dict[str, Any] | None:
    rows = db.query(f"SELECT {','.join(_ROW_COLUMNS)} FROM fleet_requalify_jobs ORDER BY created_at DESC, job_id DESC LIMIT 1")
    return _row_to_job(rows[0]) if rows else None


def read_switches(db: Any) -> dict[str, bool]:
    found = {row["key"]: row["value"] == "true" for row in db.query("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}
    return {key: bool(found.get(key, False)) for key in ("paused", "workers_drain", "emergency_stop")}


LEFT_ON_SUFFIX = ":left_on"          # a switch the job no longer owned at the end is kept in the job's changed list under this marker


def _job_owns_switch(db: Any, key: str, job_id: str) -> bool:
    """True only when the newest change to this switch is one this job wrote.  Any later change by a person or another process means it is theirs now."""
    rows = db.query("SELECT json_extract(details_json,'$.requalify_job_id') AS owner FROM audit_events WHERE event_type='KILL_SWITCH_CHANGED' "
                    "AND json_extract(details_json,'$.switch')=? ORDER BY audit_id DESC LIMIT 1", (key,))
    return bool(rows) and rows[0]["owner"] == job_id


def restore_dispatch_report(controller: Any, job: dict[str, Any], *, reason: str) -> tuple[list[str], list[str]]:
    """Put back the switches this job still owns; return ``(restored, left_on)``.

    A switch the job did not change is left alone, and one that is already back is a no-op.  A switch someone else changed after the job did (a person pausing
    while the job held it) is left exactly as it is, and so is one whose owner cannot be read (fail closed).  Never touches the emergency stop."""
    restored: list[str] = []
    left: list[str] = []
    before = job["dispatch_before"]
    listed = {key[:-len(LEFT_ON_SUFFIX)] if key.endswith(LEFT_ON_SUFFIX) else key for key in job["dispatch_changed"]}
    proven: list[str] = []  # a crash between a switch write and the job row update leaves the switch on without a listing; the owner mark on its newest audit row proves it is this job's
    for key in SWITCHES:
        if key in listed or read_switches(controller.db)[key] == bool(before.get(key, False)):
            continue
        try:
            if _job_owns_switch(controller.db, key, job["job_id"]):
                proven.append(key)
        except Exception:  # noqa: BLE001 - an unreadable record means ownership is unknown, so the switch stays as it is
            continue
    candidates = [*job["dispatch_changed"], *proven]
    for key in candidates:
        if key.endswith(LEFT_ON_SUFFIX):  # an earlier restore already found this switch is someone else's; say so again if the job ends only now
            base = key[:-len(LEFT_ON_SUFFIX)]
            if base in SWITCHES and read_switches(controller.db)[base] != bool(before.get(base, False)):
                left.append(base)
            continue
        if key not in SWITCHES:
            continue
        if read_switches(controller.db)[key] == bool(before.get(key, False)):
            continue
        try:
            owned = _job_owns_switch(controller.db, key, job["job_id"])
        except Exception:  # noqa: BLE001 - an unreadable record means ownership is unknown, so the switch stays as it is
            owned = False
        if not owned:
            left.append(key)
            continue
        controller.set_switch(key, bool(before.get(key, False)), actor="controller", reason=reason[:400], owner={"requalify_job_id": job["job_id"]})
        restored.append(key)
    changed = [key + LEFT_ON_SUFFIX if key in left and not key.endswith(LEFT_ON_SUFFIX) else key for key in candidates]
    with controller.db.transaction() as connection:
        if changed != job["dispatch_changed"]:
            connection.execute("UPDATE fleet_requalify_jobs SET dispatch_changed_json=? WHERE job_id=? AND finished_at IS NULL", (json.dumps(changed), job["job_id"]))
        connection.execute("UPDATE fleet_requalify_jobs SET dispatch_restored_at=COALESCE(dispatch_restored_at,?) WHERE job_id=? AND dispatch_restored_at IS NULL AND finished_at IS NULL",
                           (_iso(datetime.now(UTC)), job["job_id"]))
    job["dispatch_changed"] = changed
    return restored, left


def restore_dispatch(controller: Any, job: dict[str, Any], *, reason: str) -> list[str]:
    """Put back the switches this job still owns (see ``restore_dispatch_report``).  Returns the switches restored now."""
    return restore_dispatch_report(controller, job, reason=reason)[0]


_ALLOWED_AGAIN = re.compile(r"new work (?:was|is) allowed again as before\.?", re.IGNORECASE)
LEFT_ON_HOW = "Someone paused it while this job ran. Use Resume (and Resume workers) on the safety bar when work should start again."


def _say_left_on(message: str, left: list[str]) -> str:
    """The end message must not claim new work was allowed again when a switch a person set was left on."""
    said = {"paused": "new work stays paused", "workers_drain": "workers stay drained"}
    what = " and ".join(said[key] for key in left if key in said) or "new work stays paused"
    if _ALLOWED_AGAIN.search(message):
        message = _ALLOWED_AGAIN.sub(lambda m: (what[0].upper() + what[1:] if m.group(0)[0].isupper() else what) + ".", message, count=1).replace("..", ".")
        return message + " " + LEFT_ON_HOW
    return f"{message} {what[0].upper() + what[1:]}. {LEFT_ON_HOW}"


def _finish_row(controller: Any, job_id: str, state: str, message: str, *, event: str, details: dict[str, Any] | None = None, clock: Callable[[], datetime],
                unfinished: str | None = None) -> bool:
    """Move an active job to a finished state once.  False when it was already finished (a concurrent path won).

    ``unfinished`` relabels the model that was running (for example CANCELED) and marks models not reached NOT_RUN, so a finished job never claims
    one is still running or waiting."""
    now = _iso(clock())
    with controller.db.transaction() as connection:
        if unfinished is not None:
            rows = connection.execute("SELECT endpoints_json FROM fleet_requalify_jobs WHERE job_id=?", (job_id,)).fetchone()
            if rows is not None:
                entries = json.loads(rows["endpoints_json"])
                for entry in entries:
                    if entry.get("state") == "RUNNING":
                        entry["state"] = unfinished
                    elif entry.get("state") == "WAITING":
                        entry["state"] = "NOT_RUN"
                connection.execute(f"UPDATE fleet_requalify_jobs SET endpoints_json=? WHERE job_id=? AND state IN ({','.join('?' for _ in ACTIVE_STATES)})",
                                   (json.dumps(entries, sort_keys=True), job_id, *ACTIVE_STATES))
        changed = connection.execute(
            f"UPDATE fleet_requalify_jobs SET state=?,message=?,updated_at=?,finished_at=?,owner_pid=NULL,owner_start_ticks=NULL WHERE job_id=? AND state IN ({','.join('?' for _ in ACTIVE_STATES)})",
            (state, _bounded(message), now, now, job_id, *ACTIVE_STATES)).rowcount
        if changed:
            controller.db.audit(connection, actor="controller", event_type=event, reason=_bounded(message, 400), controller_version=__version__, policy_version=POLICY_VERSION,
                                details={"job_id": job_id, "state": state, **(details or {})})
    return bool(changed)


def settle(controller: Any, job: dict[str, Any], state: str, message: str, *, event: str, reason: str, details: dict[str, Any] | None = None,
           clock: Callable[[], datetime], unfinished: str | None = None, restore_with: Any = None) -> bool:
    """End a job on every path the same way: first put dispatch back as recorded, then write the final state once.

    Restoring first means a crash between the two leaves an active job with no owner, which startup recovery settles again (restoring is
    idempotent).  If dispatch cannot be restored the message says so and names the safety-bar control that does it by hand."""
    note = ""
    try:
        _restored, left = restore_dispatch_report(restore_with if restore_with is not None else controller, job, reason=reason)
        if left:
            message = _say_left_on(message, left)
            details = {**(details or {}), "left_on": left}
    except Exception as exc:  # noqa: BLE001 - the job still ends, but the person is told what to do
        note = (f" New work could not be allowed again automatically ({type(exc).__name__}). "
                "Use Resume (and Resume workers) on the safety bar to let work start again.")
    return _finish_row(controller, job["job_id"], state, message + note, event=event, details=details, clock=clock, unfinished=unfinished)


def hold_deadline_passed(job: dict[str, Any], now: datetime) -> bool:
    """QTA-d1b: True when an active job (except one ACTIVATING, which holds the activation lock) is past its dispatch-hold deadline.  A job recorded before the deadline existed has none.
    A deadline that cannot be read counts as passed: the job ends and dispatch is restored rather than staying paused for good."""
    if job["state"] not in ACTIVE_STATES or job["state"] == ACTIVATING or job.get("hold_deadline_at") is None:
        return False
    if job["state"] == READY_TO_ACTIVATE and job.get("dispatch_restored_at") is not None:   # P8-02: it no longer holds new work; the decision expiry ends it
        return False
    try:
        return now >= _time(job["hold_deadline_at"], "hold_deadline_at")
    except Exception:  # noqa: BLE001 - unreadable means ended, never paused forever
        return True


def settle_if_hold_over(controller: Any, job: dict[str, Any], *, clock: Callable[[], datetime], restore_with: Any = None) -> bool:
    """End a job that kept new work paused past its deadline as FAILED, through ``settle`` (dispatch is put back as recorded; a switch a person changed is left as they set it).  False when nothing was due."""
    if not hold_deadline_passed(job, clock()):
        return False
    try:
        held = (_time(job['hold_deadline_at'], 'hold_deadline_at') - _time(job['created_at'], 'created_at')).total_seconds()
        hours = f"{round(held / 60) / 60:g}"   # to the minute: the deadline and created_at are read a moment apart, so the raw difference can say 3.99972
    except Exception:  # noqa: BLE001
        hours = "its"
    limit = f"{hours} hours" if hours != "its" else "its time limit"
    message = (f"This requalification kept new work paused for {limit}, the longest it was allowed to, so it was ended as failed. Results recorded so far are kept as evidence. "
               f"{_kept(job['cause'], '.')} New work was allowed again as before. {retry_step(job, capital=True)} when you are ready.")
    return settle(controller, job, FAILED, message, event="FLEET_REQUALIFY_FAILED", details={"reason": "hold_deadline_passed", "hold_deadline_at": job["hold_deadline_at"]}, clock=clock,
                  reason=f"Fleet requalification {job['job_id']} passed its dispatch-hold deadline; dispatch restored as recorded", unfinished=INTERRUPTED, restore_with=restore_with)


def _needs_person_message(job: dict[str, Any], clause: str) -> str:
    """The plain words of a job that could not renew on its own: what failed, what is unchanged, and the one thing to do."""
    return _bounded(f"The controller could not activate the new results without a person: {clause}. The new results are recorded as evidence. {_kept(job['cause'])} "
                    "New work was allowed again as before. Renew from the Status page (Requalify and activate).")


def recover_jobs(controller: Any, *, clock: Callable[[], datetime] | None = None) -> list[str]:
    """Startup recovery: a job whose owning process is gone is INTERRUPTED and its dispatch switches are restored from the record.

    The Fleet is never changed here.  An ACTIVATING job is settled by what the ledger shows: the Fleet is ACTIVATED only when the activation
    event this job names exists.  A job waiting for a person (READY_TO_ACTIVATE) keeps waiting; it needs no owner, and it expires on its own."""
    clock = clock or (lambda: datetime.now(UTC))
    settled: list[str] = []
    job = active_job(controller.db)
    if job is not None and settle_if_hold_over(controller, job, clock=clock):   # QTA-d1b: past its hold deadline, whatever the owner is doing
        return [job["job_id"]]
    unattended = job is not None and job["trigger"] == UNATTENDED
    if job is None or (job["state"] == READY_TO_ACTIVATE and not unattended) or owner_alive(job["owner_pid"], job["owner_start_ticks"]):
        return settled
    job_id = job["job_id"]
    if unattended and job["state"] == READY_TO_ACTIVATE:       # QF-6d2: nobody is coming to decide, so a dead owner here means a person must
        if settle(controller, job, NEEDS_PERSON, _needs_person_message(job, "the controller stopped before it could activate the new results"), event="FLEET_REQUALIFY_NEEDS_PERSON",
                  details={"unattended": True, "stage": "ready"}, clock=clock, reason=f"Fleet requalification {job_id} needs a person; dispatch restored as recorded", unfinished=NEEDS_PERSON):
            settled.append(job_id)
        return settled
    if job["state"] == ACTIVATING:
        head = controller.db.query("SELECT event_id,event_type FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
        done = bool(head) and head[0]["event_id"] == f"activate-{job_id}" and head[0]["event_type"] == "ACTIVATED"
        if unattended and not done:       # QF-6d2: no activation event, so the Fleet was not changed; a person renews from the Status page
            state, message, event = NEEDS_PERSON, _needs_person_message(job, "the controller stopped while activating, and the Fleet was not changed"), "FLEET_REQUALIFY_NEEDS_PERSON"
        else:
            state, message, event = ((ACTIVATED, f"Fleet {job['fleet_id']} was activated; the controller restarted before this was shown.", "FLEET_REQUALIFY_ACTIVATED") if done else
                                     (FAILED, f"The controller stopped while activating, and the Fleet was not changed. {retry_step(job, capital=True)} when you are ready.", "FLEET_REQUALIFY_FAILED"))
    else:
        state, event = INTERRUPTED, "FLEET_REQUALIFY_INTERRUPTED"
        message = (f"The controller stopped while requalifying, so the job was ended. {_kept(job['cause'], ';')} running work was not touched. "
                   f"{retry_step(job, capital=True)} when you are ready.")
    if settle(controller, job, state, message, event=event, reason=f"Fleet requalification {job_id} ended ({state.lower()}); dispatch restored as recorded", clock=clock,
              unfinished=state):
        settled.append(job_id)
    return settled


# ------------------------------------------------------------------------------------------------- the public view
SOURCE_CANDIDATE = "source"          # "copy the configured agent tool first": the default candidate


def machine_of(settings: Settings, endpoint_id: str) -> str:
    """The machine an endpoint's cases run on for FC-48f3: the enrolled worker machine whose service serves it, else this controller."""
    return endpoint_machine(settings, endpoint_id)


def endpoint_entry(endpoint_id: str, capability_id: str, roles: list[str], cause: str, agent_tool: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"agent_tool": agent_tool, "endpoint_id": endpoint_id, "capability_id": capability_id, "cause": cause, "state": "WAITING", "roles": [{"role": role, "result": None} for role in roles],
            "current_role": None, "current_roles": [], "role_index": 0, "role_total": len(roles), "started_at": None, "finished_at": None, "reason": None, "qualification": None}


def view(job: dict[str, Any] | None, *, now: datetime | None = None) -> dict[str, Any] | None:
    """The bounded, secret-free picture of a job that the dashboard and the command line show.  No token, plan body, path or model output."""
    if job is None:
        return None
    current = (now or datetime.now(UTC)).astimezone(UTC)
    started = _time(job["created_at"], "created_at")
    ended = _time(job["finished_at"], "finished_at") if job["finished_at"] else current
    bundle = job["plan_bundle"]
    ready = None
    if bundle is not None and job["state"] in (READY_TO_ACTIVATE, ACTIVATING, ACTIVATED):
        expires = _time(job["updated_at"], "updated_at") + timedelta(seconds=bundle.get("expires_in_seconds", READY_EXPIRY_SECONDS))
        ready = {"fleet_id": job["fleet_id"], "plan_digest": job["plan_digest"], "needs_workstation": bundle.get("needs_workstation"), "expires_at": _iso(expires),
                 "deployment_profile_id": bundle.get("deployment_profile_id"), "models": [{"endpoint_id": entry["endpoint_id"], "qualification": entry.get("qualification")}
                                                                                          for entry in job["endpoints"]]}
    return {"schema_version": SCHEMA_VERSION, "job_id": job["job_id"], "state": job["state"], "state_words": STATE_WORDS.get(job["state"], job["state"]),
            "active": job["state"] in ACTIVE_STATES, "fleet_id": job["fleet_id"], "cause": job["cause"], "actor": job["actor"], "created_at": job["created_at"],
            "updated_at": job["updated_at"], "finished_at": job["finished_at"], "elapsed_seconds": max(0, int((ended - started).total_seconds())),
            "message": job["message"], "hold_deadline_at": job["hold_deadline_at"],
            "trigger": job["trigger"], "renewal_enabled_by": job["renewal_enabled_by"], "endpoints": job["endpoints"], "ready": ready, "cancel_requested": job["cancel_requested_at"] is not None,
            "can_cancel": job["state"] in (*RUNNING_STATES, READY_TO_ACTIVATE) and job["cancel_requested_at"] is None,
            "dispatch": {"before": job["dispatch_before"], "turned_on_by_this_job": [key for key in job["dispatch_changed"] if not key.endswith(LEFT_ON_SUFFIX)],
                         "left_on_by_someone_else": [key[:-len(LEFT_ON_SUFFIX)] for key in job["dispatch_changed"] if key.endswith(LEFT_ON_SUFFIX)],
                         "restored": job["dispatch_restored_at"] is not None}}


# ---------------------------------------------------------------------------------------------- the job runner
class GatedController:
    """The controller seen from the job thread: every method call takes the service's execution lock, so a controller method never runs
    beside scheduling in the same process.  Attributes that are not methods (the database, settings) are passed through unchanged."""

    def __init__(self, controller: Any, gate: Any) -> None:
        self._controller, self._gate = controller, gate

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._controller, name)
        if not callable(attribute) or self._gate is None:
            return attribute

        def locked(*args: Any, **kwargs: Any) -> Any:
            with self._gate:
                return attribute(*args, **kwargs)
        return locked


def _activation_event_facts(controller: Any, event: Any, event_id: str) -> dict[str, str]:
    """The activation event as the ledger recorded it (event id, type, Fleet id).  The activation call returns only the id and digest, so the row is read back;
    a field that cannot be read is left out rather than shown as empty."""
    facts: dict[str, Any] = {key: event.get(key) for key in ("event_id", "event_type", "fleet_id")} if isinstance(event, dict) else {}
    facts["event_id"] = facts.get("event_id") or event_id
    try:
        rows = controller.db.query("SELECT event_type,fleet_id FROM fleet_activation_events WHERE event_id=?", (facts["event_id"],))
        if rows:
            facts["event_type"] = facts.get("event_type") or rows[0]["event_type"]
            facts["fleet_id"] = facts.get("fleet_id") or rows[0]["fleet_id"]
    except Exception:  # noqa: BLE001 - the activation is already recorded; this only words it
        pass
    return {key: str(value) for key, value in facts.items() if value}


def read_snapshot(connection: Any, settings: Settings, *, now: datetime) -> dict[str, Any]:
    """The body of ``GET /api/v1/fleet-requalify`` on a caller's snapshot (SELECT only, no sweep): the eligibility and the active job, else the newest one if it finished within a day."""
    eligibility = assess(connection, settings, now=now)
    job = read_active_job(connection)
    if job is None:
        latest = read_latest_job(connection)
        if latest is not None and latest["finished_at"] and (now - _time(latest["finished_at"], "finished_at")).total_seconds() <= VIEW_RECENT_SECONDS:
            job = latest
    return {"schema_version": SCHEMA_VERSION, "eligibility": eligibility, "job": view(job, now=now)}


class FleetRequalifier:
    """Starts, watches, activates and cancels the one requalification job.  Built once per service (or once per command-line run)."""

    def __init__(self, controller_provider: Callable[[], Any], *, gate: Any = None, clock: Callable[[], datetime] | None = None,
                 start_thread: Callable[[Callable[[], None]], None] | None = None, seams_provider: Callable[[], qrun.Seams] | None = None,
                 execute_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None, sleep: Callable[[float], None] = time.sleep,
                 drain_timeout: float = DRAIN_TIMEOUT_SECONDS, drain_poll: float = DRAIN_POLL_SECONDS, ready_expiry: float = READY_EXPIRY_SECONDS,
                 maintenance_blocker: Callable[[Settings], str | None] | None = None,
                 progress_sink: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._progress_sink = progress_sink  # F-055: the command line prints one plain line per case; the dashboard job does not use it
        self._provider = controller_provider
        self._gate = gate
        self._clock = clock or (lambda: datetime.now(UTC))
        self._start_thread = start_thread
        self._seams_provider = seams_provider or qrun.Seams
        self._execute = execute_fn or qrun.execute
        self._sleep = sleep
        self._drain_timeout, self._drain_poll, self._ready_expiry = drain_timeout, drain_poll, ready_expiry
        self._maintenance_blocker = maintenance_blocker or _maintenance_blocker
        self._threads: dict[str, threading.Thread] = {}
        self._unattended_logged: tuple[str, str] | None = None       # QF-6e2: the last (outcome, key) logged, so a repeated outcome is logged once

    # ---- plumbing
    def controller(self) -> Any:
        return self._provider()

    def _settings(self, controller: Any) -> Settings:
        return Settings.from_root(controller.settings.root)

    def _gated(self, controller: Any) -> Any:
        return GatedController(controller, self._gate)

    def _audit(self, controller: Any, event: str, message: str, **details: Any) -> None:
        with controller.db.transaction() as connection:
            controller.db.audit(connection, actor="controller", event_type=event, reason=_bounded(message, 400), controller_version=__version__, policy_version=POLICY_VERSION,
                                details=details)

    def _update(self, controller: Any, job_id: str, fields: dict[str, Any], *, states: tuple[str, ...] = ACTIVE_STATES) -> bool:
        assignments = ",".join(f"{key}=?" for key in fields)
        with controller.db.transaction() as connection:
            changed = connection.execute(f"UPDATE fleet_requalify_jobs SET {assignments},updated_at=? WHERE job_id=? AND state IN ({','.join('?' for _ in states)})",
                                         (*fields.values(), _iso(self._clock()), job_id, *states)).rowcount
        return bool(changed)

    def _cancel_requested(self, controller: Any, job_id: str) -> bool:
        rows = controller.db.query("SELECT cancel_requested_at FROM fleet_requalify_jobs WHERE job_id=?", (job_id,))
        return bool(rows) and rows[0]["cancel_requested_at"] is not None

    # ---- reading
    def snapshot(self) -> dict[str, Any]:
        """What the dashboard reads: whether one button can fix the qualification notice, and the current or latest job.  Read-only and bounded."""
        controller = self.controller()
        self.sweep()
        settings = self._settings(controller)
        with controller.db.transaction(immediate=False) as connection:
            return read_snapshot(connection, settings, now=self._clock())

    def candidate_eligibility(self, machine: str = CONTROLLER_MACHINE) -> dict[str, Any]:
        """FC-48f6: whether a new agent tool copy of ``machine`` could be qualified now (read-only; the copy is neither hashed nor stored here).  For the Admin button's gate."""
        controller = self.controller()
        settings = self._settings(controller)
        with controller.db.transaction(immediate=False) as connection:
            found = assess(connection, settings, now=self._clock(), agent_tool_candidates={machine: SOURCE_CANDIDATE})
        return {key: found[key] for key in ("eligible", "code", "reason", "fleet_id", "steps")}

    def facts(self, intent_type: str, target: str, agent_tool_candidates: dict[str, Any] | None = None) -> dict[str, Any]:
        """The state a decision is bound to (the intent precondition).  Anything unreadable raises, which refuses the decision."""
        controller = self.controller()
        if intent_type == "fleet.requalify":
            candidates = agent_tool_candidates
            settings = self._settings(controller)
            with controller.db.transaction(immediate=False) as connection:
                eligibility = assess(connection, settings, now=self._clock(), agent_tool_candidates=candidates or None)
            running = active_job(controller.db)
            return {"fleet_id": target, "assessment": eligibility["digest"], "eligible": eligibility["eligible"], "active_job": None if running is None else running["job_id"]}
        job = get_job(controller.db, target)
        if job is None:
            return {"job_id": target, "state": None, "plan_digest": None, "cancel_requested": None}
        return {"job_id": target, "state": job["state"], "plan_digest": job["plan_digest"], "cancel_requested": job["cancel_requested_at"] is not None}

    # ---- starting
    def start(self, principal_id: str, *, fleet_id: str | None = None, reason: str = "requalify the active Fleet from the dashboard", background: bool = True,
              agent_tool_candidates: dict[str, Any] | None = None, candidate: dict[str, Any] | None = None,
              hold_seconds: float | None = None, expected_activation_event_id: str | None = None,
              _unattended: Any = None, _renewal_key: str | None = None) -> dict[str, Any]:
        """Check everything that can be refused, record the job, and run it (on its own thread unless ``background`` is false).  Returns the job view.

        ``candidate`` (FC-QT-ADMIN A2.5) requalifies a CANDIDATE Fleet version instead of the active one: ``{"manifest", "carried", "roles"}`` (see ``check_candidate``).  The job's Fleet and digest
        are the candidate's, its activation event is the active one, and the candidate manifest, its carried records and the job are recorded in ONE write transaction.  Without it nothing differs.

        ``agent_tool_candidates`` (FC-48f3, D7) names, per machine (``CONTROLLER_MACHINE`` or a worker machine id), the agent tool to qualify: ``"source"`` (the default: copy the configured tool first)
        or an exact ``{adapter_id, version, sha256}``.  Every candidate is resolved to a triple here, before the job exists and before any case runs, and the triple is stored in the job's endpoint entries.

        ``hold_seconds`` (QTA-d1b) is how long the job may keep new work paused: the default is 4 hours, a caller may ask for longer up to 24 hours, and a longer request is refused before anything is written.
        The job stores the absolute deadline (``hold_deadline_at``); it is never extended automatically (only a person may raise it, QTA-d2, up to 24 h from the start), and past it an active job ends as failed with dispatch restored."""
        from .intents import ledger_actor
        deadline = self._hold_deadline(hold_seconds)
        controller = self.controller()
        settings = self._settings(controller)
        self.sweep()
        if _unattended is not None and candidate is not None:
            raise refused("REQUALIFY_UNATTENDED_REFUSED", "A candidate Fleet version cannot be requalified without a person.", "Nothing was paused or changed.", "start it from the Status page.")
        if active_job(controller.db) is not None:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers and record false failures.",
                          "watch it on the Status page, or cancel it there first.")
        if candidate is not None:
            return self._start_candidate(principal_id, candidate, reason=reason, background=background, agent_tool_candidates=agent_tool_candidates, deadline=deadline,
                                         expected_event=expected_activation_event_id)
        with controller.db.transaction(immediate=False) as connection:
            assessment = assess(connection, settings, now=self._clock(), agent_tool_candidates=agent_tool_candidates or None)
        if not assessment["eligible"]:
            raise refused("REQUALIFY_NOT_AVAILABLE", assessment["reason"] or "Requalifying from the dashboard is not available right now.",
                          "Nothing was paused or changed.", " ".join(assessment["steps"]) or "select Refresh to see the current state.")
        if fleet_id is not None and fleet_id != assessment["fleet_id"]:
            raise refused("REQUALIFY_FLEET_CHANGED", f"Fleet {fleet_id!r} is no longer the active Fleet (it is {assessment['fleet_id']!r}).", "Nothing was paused or changed.",
                          "select Refresh and look at the notice again.")
        self._refuse_container_problems(settings, [entry["endpoint_id"] for entry in assessment["endpoints"]])
        switches = self._start_switches(controller, settings)
        resolved = self._resolve_agent_tools(settings, assessment["endpoints"], agent_tool_candidates or {})
        entries = [endpoint_entry(entry["endpoint_id"], entry["capability_id"], entry["roles"], entry["cause"], resolved.get(entry["endpoint_id"])) for entry in assessment["endpoints"]]
        for entry in assessment["endpoints"]:  # a command-line qualification run holding an endpoint is refused now, with the process named
            with qrun.endpoint_run_lock(settings, entry["endpoint_id"], now=self._clock):
                pass
        job_id = new_job_id()
        now = _iso(self._clock())
        pid = os.getpid()
        try:
            with controller.db.transaction() as connection:
                moved = fleet_mutation_conflict(connection, activation_event_id=assessment["activation_event_id"], check_job=False)       # S4: decided inside the same write lock as the INSERT
                if moved:
                    raise refused("REQUALIFY_FLEET_CHANGED", moved, "Nothing was paused or changed.", "select Refresh and look at the notice again.")
                if _unattended is not None:       # QF-6d2: the setting is judged again inside the same write lock as the INSERT; a change since the first look refuses
                    now_record = self._settings_record(controller, connection)
                    if now_record is None or now_record.version != _unattended.version or now_record.changed_by != _unattended.changed_by:
                        raise self._unattended_off()
                    earlier = unattended_suppressed(connection, assessment["fleet_id"], _renewal_key)       # QF-6e1: judged in the same lock, so two starts for one key give one job
                    if earlier is not None:
                        raise self._unattended_suppressed(earlier)
                connection.execute(
                    """INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,
                                                        dispatch_changed_json,endpoints_json,message,created_at,updated_at,hold_deadline_at,trigger,renewal_setting_version,renewal_enabled_by,renewal_key)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (job_id, PREPARING, assessment["fleet_id"], assessment["manifest_digest"], assessment["activation_event_id"], assessment["code"], principal_id[:160], pid, start_ticks(pid),
                     json.dumps(switches, sort_keys=True), "[]", json.dumps(entries, sort_keys=True), "Starting: pausing new work.", now, now, deadline,
                     ATTENDED if _unattended is None else UNATTENDED, None if _unattended is None else _unattended.version, None if _unattended is None else _unattended.changed_by,
                     None if _unattended is None else _renewal_key))
                controller.db.audit(connection, actor=principal_id, event_type="FLEET_REQUALIFY_STARTED", reason=_bounded(reason, 400), controller_version=__version__,
                                    policy_version=POLICY_VERSION, details={"job_id": job_id, "fleet_id": assessment["fleet_id"], "cause": assessment["code"], "hold_deadline_at": deadline,
                                                                           "endpoints": [entry["endpoint_id"] for entry in entries],
                                                                           **({} if _unattended is None else {"unattended": True, "renewal_setting_version": _unattended.version, "renewal_enabled_by": _unattended.changed_by, "renewal_key": _renewal_key})})
        except sqlite3.IntegrityError as exc:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers.", "watch it on the Status page.") from exc
        return self._launch(controller, job_id, ledger_actor(principal_id), reason, background)

    def _settings_record(self, controller: Any, connection: Any | None = None) -> Any:
        """The current settings record when it is readable and unattended renewal is on, else ``None``."""
        from .settings_store import SettingsStore
        record = SettingsStore(controller.db).current(connection)
        return record if record.readable and record.unattended_renewal and record.version >= 1 and record.changed_by else None

    @staticmethod
    def _unattended_off() -> RequalifyRefused:
        return refused("REQUALIFY_UNATTENDED_OFF", "Unattended renewal is turned off.", "The controller renews a qualification without a person only while an administrator has turned that setting on. Nothing was paused or changed.",
                       "an administrator can turn it on in Admin settings, or renew from the Status page.")

    @staticmethod
    def _unattended_suppressed(job_id: str) -> RequalifyRefused:
        return refused("UNATTENDED_SUPPRESSED", f"An unattended renewal of these same expiring qualifications was already tried (job {job_id}).",
                       "The controller does not retry the same renewal on its own, whatever came of the earlier try, because a retry that keeps failing would keep pausing new work. Nothing was paused or changed.",
                       "a person can renew from the Status page; that lets the controller try again later.")

    def start_unattended(self, renewal_key: str, *, reason: str = "renew the expiring qualification without a person (unattended renewal)", background: bool = True,
                         hold_seconds: float | None = None) -> dict[str, Any]:
        """QF-6d2: start a requalification the controller itself will also activate, as ``controller (unattended renewal)``.

        Refused unless the ``qualification.unattended_renewal`` setting is on now.  The job records the settings version that allowed it and who turned it on; the activation predicate
        (``unattended_failure``) requires that exact version to still be current.

        QF-6e1: ``renewal_key`` (see ``renewal_key()``) names what this job would renew.  It is stored with the job, and a start is refused (``UNATTENDED_SUPPRESSED``) when an earlier unattended
        job for the same Fleet holds the same key, whatever state it ended in (``unattended_suppressed``).  The refusal is judged inside the same write lock as the INSERT.
        Nothing calls this yet (QF-6e2's maintenance trigger will)."""
        if not is_renewal_key(renewal_key):
            raise refused("UNATTENDED_KEY_INVALID", "The renewal key is missing or malformed.", "An unattended renewal must say what it renews, so it is not repeated. Nothing was paused or changed.",
                          "this is a controller fault; report it with the controller log.")
        record = self._settings_record(self.controller())
        if record is None:
            raise self._unattended_off()
        return self.start(UNATTENDED_ACTOR, reason=reason, background=background, hold_seconds=hold_seconds, _unattended=record, _renewal_key=renewal_key)

    def _expiring_triples(self, connection: Any, assessment: dict[str, Any], now: datetime) -> list[tuple[str, str, str]]:
        """QF-6e2: (record id, record digest, expires_at) of each record of the active snapshot that makes an endpoint EXPIRING; empty when the Fleet head is not the one assessed or anything is unreadable."""
        head = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
        if head is None or head["event_type"] != "ACTIVATED" or head["event_id"] != assessment["activation_event_id"]:
            return []
        wanted = {entry["endpoint_id"] for entry in assessment["endpoints"] if entry["cause"] == EXPIRING}
        found: list[tuple[str, str, str]] = []
        try:
            for ref in json.loads(head["payload_json"])["qualification_snapshot"]:
                row = connection.execute("SELECT payload_json FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (ref["qualification_id"], ref["payload_sha256"])).fetchone()
                if row is None:
                    continue
                payload = json.loads(row["payload_json"])
                if payload.get("endpoint_id") in wanted and _time(payload["expires_at"], "expires_at") - now <= timedelta(days=EXPIRY_WARNING_DAYS):
                    found.append((str(ref["qualification_id"]), str(ref["payload_sha256"]), str(payload["expires_at"])))
        except (KeyError, TypeError, ValueError):
            return []
        return found

    def _unattended_note(self, outcome: str, key: str) -> str:
        if self._unattended_logged != (outcome, key):
            self._unattended_logged = (outcome, key)
            LOG.info("unattended renewal: %s", outcome)
        return outcome

    def maybe_start_unattended(self, now: datetime | None = None) -> str:
        """QF-6e2 (R4): start the unattended renewal when, and only when, every condition of R4 holds.  Returns a short outcome (``off``, ``not due``, ``busy``, ``suppressed``, ``refused``, ``started``);
        it never raises, and an outcome that repeats for the same key is logged once.

        Needs: the setting on; every endpoint's cause EXPIRING or NOTHING_TO_DO with at least one EXPIRING; no requalify job active; no task READY for dispatch and no capability claim running
        anywhere.  The once-per-window rule is ``start_unattended``'s (``unattended_suppressed``, judged in the INSERT lock)."""
        try:
            controller = self.controller()
            if self._settings_record(controller) is None:
                return "off"
            current = (now or self._clock()).astimezone(UTC)
            settings = self._settings(controller)
            with controller.db.transaction(immediate=False) as connection:
                assessment = assess(connection, settings, now=current)
                causes = {entry["cause"] for entry in assessment["endpoints"]}
                if not assessment["eligible"] or EXPIRING not in causes or causes - {EXPIRING, NOTHING_TO_DO}:
                    return "not due"
                triples = self._expiring_triples(connection, assessment, current)
            if not triples:
                return self._unattended_note("not due: the expiring records could not be read", "")
            key = renewal_key(triples)
            if active_job(controller.db) is not None:
                return "busy"
            if controller.db.query("SELECT 1 FROM tasks WHERE state='READY' LIMIT 1") or controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE' LIMIT 1"):
                return "busy"
            try:
                self.start_unattended(key)
            except RequalifyRefused as exc:
                code = getattr(exc, "code", "") or "refused"
                return self._unattended_note("suppressed" if code == "UNATTENDED_SUPPRESSED" else f"refused ({code})", key)
            return self._unattended_note("started", key)
        except Exception:  # noqa: BLE001 - the trigger must never break the maintenance loop; unknown is "not now"
            LOG.warning("unattended renewal could not be judged this time")
            return "refused"

    def _start_switches(self, controller: Any, settings: Settings, *, strict: bool = False) -> dict[str, bool]:
        """The refusals every start shares (an upgrade or restore running, the emergency stop); returns the switches as they are, to be recorded."""
        blocker = self._maintenance_blocker(settings) or (maintenance_blocker_strict(settings) if strict else None)   # S8: a candidate changes the Fleet, so an unreadable lock blocks it
        if blocker:
            raise refused("REQUALIFY_MAINTENANCE_RUNNING", f"{blocker}", "Requalifying while the controller is being changed could record false results.", "wait for it to finish, then try again.")
        switches = read_switches(controller.db)
        if switches["emergency_stop"]:
            raise refused("REQUALIFY_EMERGENCY_STOP", "The emergency stop is on.", "Starting model checks while a person has stopped everything would be the wrong signal.",
                          "clear the emergency stop once the cause is understood, then try again.")
        return switches

    def _launch(self, controller: Any, job_id: str, actor: str, reason: str, background: bool) -> dict[str, Any]:
        if not background:
            self._run(job_id, actor, reason)
        else:
            def target() -> None:
                self._run(job_id, actor, reason)
            if self._start_thread is not None:
                self._start_thread(target)
            else:
                thread = threading.Thread(target=target, name=f"forgecommand-requalify-{job_id}", daemon=True)
                self._threads[job_id] = thread
                thread.start()
        return view(get_job(controller.db, job_id), now=self._clock()) or {}

    def check_hold(self, hold_seconds: float | None) -> str:
        """Refuse a hold time ``start`` would refuse (nothing is written); returns the deadline it would store."""
        return self._hold_deadline(hold_seconds)

    def _hold_deadline(self, hold_seconds: float | None) -> str:
        """The absolute UTC deadline a new job stores: now plus the hold (default 4 hours).  Refuses a hold that is not a positive number of seconds or is over 24 hours; nothing has been written yet."""
        hold = HOLD_DEFAULT_SECONDS if hold_seconds is None else hold_seconds
        if isinstance(hold, bool) or not isinstance(hold, (int, float)) or not 0 < hold < float("inf"):
            raise refused("REQUALIFY_HOLD_INVALID", "The time to hold new work must be a positive number of hours.", "Nothing was paused or changed.", "leave it out for the default of 4 hours, or ask for up to 24 hours.")
        if hold > HOLD_MAX_SECONDS:
            raise refused("REQUALIFY_HOLD_TOO_LONG", f"Holding new work for {hold / 3600:g} hours is longer than the 24 hours allowed.",
                          "A long pause stops all new work, and a requalification that needs more than a day should be looked at by a person. Nothing was paused or changed.",
                          "ask for 24 hours or less (the default is 4 hours); you can start another requalification afterward.")
        return _iso(self._clock() + timedelta(seconds=hold))

    def _start_candidate(self, principal_id: str, candidate: Any, *, reason: str, background: bool, agent_tool_candidates: dict[str, Any] | None, deadline: str,
                         expected_event: str | None = None) -> dict[str, Any]:
        """S5 (mechanism: validate in memory, then ONE write transaction).  Everything that can be refused is judged first on a read snapshot, with no write lock.  Then the manifest import, the
        carried records and the job row are written in one controller write transaction that re-judges the candidate under the lock and runs the shared Fleet-mutation check (the head activation is
        still the one judged, no job is active) before the first insert; any refusal, or any failed insert, rolls the whole transaction back, so nothing is recorded: no manifest, no record, no job, no audit row."""
        from .intents import ledger_actor
        controller = self.controller()
        settings = self._settings(controller)
        actor = ledger_actor(principal_id)
        with controller.db.transaction(immediate=False) as connection:
            judged = check_candidate(connection, settings, candidate, actor=actor, now=self._clock())
        if expected_event is not None and judged["activation_event_id"] != expected_event:       # the person's yes was bound to the activation they saw
            raise refused("REQUALIFY_FLEET_CHANGED", "The Fleet's activation changed while this was being prepared.", "Nothing was recorded or changed.", "select Refresh and look at the Fleet again.")
        switches = self._start_switches(controller, settings, strict=True)
        manifest, carried = judged["manifest"], judged["carried"]
        resolved = self._resolve_agent_tools(settings, [{"endpoint_id": endpoint_id} for endpoint_id, _capability, _roles in judged["plan"]], agent_tool_candidates or {})
        entries = [endpoint_entry(endpoint_id, capability_id, roles, LIMITS_CHANGED, resolved.get(endpoint_id)) for endpoint_id, capability_id, roles in judged["plan"]]
        for entry in entries:  # a command-line qualification run holding an endpoint is refused now, with the process named
            with qrun.endpoint_run_lock(settings, entry["endpoint_id"], now=self._clock):
                pass
        job_id = new_job_id()
        now = _iso(self._clock())
        pid = os.getpid()
        ledger = controller.contract_ledger
        fleet_id, digest = str(manifest.envelope.object_id), manifest.digest
        try:
            with controller.db.transaction() as connection:
                again = check_candidate(connection, settings, candidate, actor=actor, now=self._clock())          # under the write lock: what was judged is still true
                if again["activation_event_id"] != judged["activation_event_id"]:
                    raise refused("REQUALIFY_FLEET_CHANGED", "The Fleet's activation changed while this was being prepared.", "Nothing was recorded or changed.", "select Refresh and look at the Fleet again.")
                moved = fleet_mutation_conflict(connection, activation_event_id=judged["activation_event_id"], check_job=True)       # S4: the same decisive check, in the same write lock as the inserts
                if moved:
                    code = "REQUALIFY_ALREADY_RUNNING" if "in progress" in moved else "REQUALIFY_FLEET_CHANGED"
                    raise refused(code, moved, "Nothing was recorded or changed.", "select Refresh and look at the Fleet again, or watch the running requalification on the Status page.")
                text = f"requalify candidate Fleet version {fleet_id} (case time limits changed)"
                try:
                    ledger._append_on_connection(connection, table="fleet_manifests", id_column="fleet_id", item=manifest, projections={}, source="NATIVE", legacy_repository_id=None, actor=actor, reason=text)
                    for record in carried:
                        payload = record.envelope.payload
                        projections = {key: payload[key] for key in ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at")}
                        ledger._validate_qualification_on_connection(connection, record)
                        ledger._append_on_connection(connection, table="qualification_records", id_column="qualification_id", item=record, projections=projections, source="NATIVE",
                                                     legacy_repository_id=None, actor=actor, reason=f"carry {payload['carried_from']['record_id']} to {fleet_id} (case time limits changed)")
                except ConfigurationError as exc:
                    raise _candidate_refusal("CANDIDATE_REFUSED", "The candidate Fleet version could not be recorded.", f"{_bounded(exc, 300)}.", "check the manifest and the carried records, then try again.") from exc
                connection.execute(
                    """INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,
                                                        dispatch_changed_json,endpoints_json,message,created_at,updated_at,hold_deadline_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (job_id, PREPARING, fleet_id, digest, judged["activation_event_id"], LIMITS_CHANGED, principal_id[:160], pid, start_ticks(pid),
                     json.dumps(switches, sort_keys=True), "[]", json.dumps(entries, sort_keys=True), "Starting: pausing new work.", now, now, deadline))
                controller.db.audit(connection, actor=principal_id, event_type="FLEET_REQUALIFY_STARTED", reason=_bounded(reason, 400), controller_version=__version__,
                                    policy_version=POLICY_VERSION, details={"job_id": job_id, "fleet_id": fleet_id, "cause": LIMITS_CHANGED, "hold_deadline_at": deadline, "manifest_digest": digest, "from_fleet_id": judged["active_fleet_id"],
                                                                           "carried": sorted(record.envelope.object_id for record in carried), "endpoints": [entry["endpoint_id"] for entry in entries]})
        except sqlite3.IntegrityError as exc:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers. Nothing was recorded or changed.", "watch it on the Status page.") from exc
        return self._launch(controller, job_id, actor, reason, background)

    # ---- R22-ADD-ROLES-ADMIN: one imported Fleet version that adds roles, qualified in full
    def version_plan(self, fleet_id: str) -> dict[str, Any]:
        """The read-only preview of ``start_version``: the version, the roles it adds, every server and role the job runs, and the digest a start is bound to."""
        from . import setup_endpoint_add_roles as sear
        controller = self.controller()
        with controller.db.transaction(immediate=False) as connection:
            judged = check_roles_version(connection, self._settings(controller), fleet_id)
        return {"fleet_id": judged["manifest"].envelope.object_id, "active_fleet_id": judged["active_fleet_id"], "manifest_digest": judged["manifest"].digest,
                "activation_event_id": judged["activation_event_id"], "roles_added": judged["added"],
                "endpoints": [{"endpoint_id": endpoint_id, "roles": roles} for endpoint_id, _capability, roles in judged["plan"]], "qualification": sear.WHOLE_VERSION,
                "digest": _version_digest(judged)}

    def pending_roles_versions(self) -> list[dict[str, Any]]:
        """Imported, never-activated versions that add roles and pass ``check_roles_version`` now (read-only).  Any refusal leaves a version out; an unreadable store gives none."""
        controller = self.controller()
        settings = self._settings(controller)
        found: list[dict[str, Any]] = []
        with controller.db.transaction(immediate=False) as connection:
            used = {str(row[0]) for row in connection.execute("SELECT DISTINCT fleet_id FROM fleet_activation_events")}
            for row in connection.execute("SELECT DISTINCT fleet_id FROM fleet_manifests ORDER BY fleet_id").fetchall():
                if str(row[0]) in used:
                    continue
                try:
                    judged = check_roles_version(connection, settings, str(row[0]))
                except (RequalifyRefused, ConfigurationError):
                    continue
                found.append({"fleet_id": str(row[0]), "manifest_digest": judged["manifest"].digest, "active_fleet_id": judged["active_fleet_id"], "roles_added": judged["added"]})
        return found

    def preflight_version(self, endpoint_ids: list[str], hold_seconds: float | None) -> None:
        """Every refusal a start can make before add-roles writes anything: the hold time, a job not finished, an upgrade or restore, the emergency stop, a container client
        that is not named, a command-line run on a server.  The agent tool is not resolved here: a "source" candidate copies the tool into the store, which is a write, and a
        refusal there leaves an imported version that Qualify version starts once it is fixed."""
        self._hold_deadline(hold_seconds)
        controller = self.controller()
        settings = self._settings(controller)
        self.sweep()
        if active_job(controller.db) is not None:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers and record false failures. Nothing was changed.",
                          "watch it on the Status page, or cancel it there first.")
        self._start_switches(controller, settings, strict=True)
        self._refuse_container_problems(settings, endpoint_ids)
        for endpoint_id in endpoint_ids:
            with qrun.endpoint_run_lock(settings, endpoint_id, now=self._clock):
                pass

    def start_version(self, principal_id: str, fleet_id: str, *, reason: str, plan_digest: str | None = None, hold_seconds: float | None = None, background: bool = True,
                      agent_tool_candidates: dict[str, Any] | None = None) -> dict[str, Any]:
        """Qualify one imported, never-activated Fleet version that adds roles, in full, in the one requalify job (cause ``ROLES_ADDED``).  The same gates as a candidate job: judged
        on a read snapshot, then judged again with the shared Fleet-mutation check inside the write transaction that records the job.  Never unattended, never activated without a yes.
        ``plan_digest`` binds the start to the ``version_plan`` the person saw."""
        from .intents import ledger_actor
        deadline = self._hold_deadline(hold_seconds)
        controller = self.controller()
        settings = self._settings(controller)
        self.sweep()
        if active_job(controller.db) is not None:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers and record false failures.",
                          "watch it on the Status page, or cancel it there first.")
        with controller.db.transaction(immediate=False) as connection:
            judged = check_roles_version(connection, settings, fleet_id)
        if plan_digest is not None and plan_digest != _version_digest(judged):
            raise refused("REQUALIFY_VERSION_CHANGED", f"Fleet {fleet_id} or the active Fleet is not what the preview showed.", "Nothing was recorded or changed.", "make a new preview and read it again.")
        switches = self._start_switches(controller, settings, strict=True)
        self._refuse_container_problems(settings, [endpoint_id for endpoint_id, _capability, _roles in judged["plan"]])
        resolved = self._resolve_agent_tools(settings, [{"endpoint_id": endpoint_id} for endpoint_id, _capability, _roles in judged["plan"]], agent_tool_candidates or {})
        entries = [endpoint_entry(endpoint_id, capability_id, roles, ROLES_ADDED, resolved.get(endpoint_id)) for endpoint_id, capability_id, roles in judged["plan"]]
        for entry in entries:
            with qrun.endpoint_run_lock(settings, entry["endpoint_id"], now=self._clock):
                pass
        job_id = new_job_id()
        now = _iso(self._clock())
        pid = os.getpid()
        manifest = judged["manifest"]
        try:
            with controller.db.transaction() as connection:
                again = check_roles_version(connection, settings, fleet_id, redraft=False)          # under the write lock: what was judged is still true
                if again["activation_event_id"] != judged["activation_event_id"] or again["manifest"].digest != manifest.digest:
                    raise refused("REQUALIFY_FLEET_CHANGED", "The Fleet changed while this was being prepared.", "Nothing was recorded or changed.", "select Refresh and look at the Fleet again.")
                moved = fleet_mutation_conflict(connection, activation_event_id=judged["activation_event_id"], check_job=True)
                if moved:
                    code = "REQUALIFY_ALREADY_RUNNING" if "in progress" in moved else "REQUALIFY_FLEET_CHANGED"
                    raise refused(code, moved, "Nothing was recorded or changed.", "select Refresh and look at the Fleet again, or watch the running requalification on the Status page.")
                connection.execute(
                    """INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,
                                                        dispatch_changed_json,endpoints_json,message,created_at,updated_at,hold_deadline_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (job_id, PREPARING, str(manifest.envelope.object_id), manifest.digest, judged["activation_event_id"], ROLES_ADDED, principal_id[:160], pid, start_ticks(pid),
                     json.dumps(switches, sort_keys=True), "[]", json.dumps(entries, sort_keys=True), "Starting: pausing new work.", now, now, deadline))
                controller.db.audit(connection, actor=principal_id, event_type="FLEET_REQUALIFY_STARTED", reason=_bounded(reason, 400), controller_version=__version__,
                                    policy_version=POLICY_VERSION, details={"job_id": job_id, "fleet_id": str(manifest.envelope.object_id), "cause": ROLES_ADDED, "hold_deadline_at": deadline,
                                                                           "manifest_digest": manifest.digest, "from_fleet_id": judged["active_fleet_id"], "roles_added": judged["added"],
                                                                           "endpoints": [entry["endpoint_id"] for entry in entries]})
        except sqlite3.IntegrityError as exc:
            raise refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is already in progress.", "Two at once would load the same model servers. Nothing was recorded or changed.", "watch it on the Status page.") from exc
        return self._launch(controller, job_id, ledger_actor(principal_id), reason, background)

    def _refuse_container_problems(self, settings: Settings, endpoint_ids: list[str]) -> None:
        """11m2c1: refuse a start whose container client is not named, before anything is paused or run, so a ~5 minute run is not spent to fail a rule that is already known."""
        early = qrun.container_client_problems(settings, endpoint_ids, reader=self._seams_provider().readers.unit_state)
        if early:
            raise refused("CONTAINER_NOT_NAMED", " ".join(finding.words.split(" Next: ")[0] for finding in early) + " Nothing was paused, run or written.",
                          "Qualifying now would run every case and then fail the health rule.", "; ".join(f"run `{finding.fix_command}`" for finding in early) + ", then run again.")

    def _resolve_agent_tools(self, settings: Settings, endpoints: list[dict[str, Any]], candidates: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """FC-48f3: the agent tool triple each ACP endpoint will be qualified with, decided before anything is recorded.  Refuses (changing nothing) on an unknown machine or an
        explicit triple this controller cannot stand behind; a "source" candidate copies the configured tool into the store now, so the job names the exact bytes."""
        placed = {entry["endpoint_id"]: machine_of(settings, entry["endpoint_id"]) for entry in endpoints}
        for machine in candidates:
            if machine not in placed.values():
                known = ", ".join(sorted(set(placed.values())))
                raise refused("AGENT_TOOL_MACHINE_UNKNOWN", f"No model in this requalification runs on machine {machine!r}.", "A candidate for a machine that is not part of the job would never be used.",
                              f"name one of: {known}.")
        seams = self._seams_provider()
        resolved: dict[str, dict[str, Any]] = {}
        try:
            for entry in endpoints:
                endpoint_id = entry["endpoint_id"]
                if runtime_adapter_of(qrun.dispatch_capability_id(settings, endpoint_id)) != qrun.RUNTIME_ADAPTER_ID:
                    continue
                machine = placed[endpoint_id]
                wanted = candidates.get(machine, SOURCE_CANDIDATE)
                if wanted == SOURCE_CANDIDATE:
                    version = qrun.read_agent_version(settings, seams)
                    triple, _path = qrun.source_agent_tool(settings, version, seams)
                else:
                    triple, _path = qrun.explicit_agent_tool(settings, dict(wanted), remote=machine != CONTROLLER_MACHINE, seams=seams)
                resolved[endpoint_id] = {"machine": machine, "requested": "source" if wanted == SOURCE_CANDIDATE else "explicit", **triple}
        except qrun.QualificationRefusal as exc:
            raise RequalifyRefused(exc.code, f"{exc} Nothing was paused or changed.") from exc
        return resolved

    def wait(self, job_id: str, timeout: float = 30.0) -> None:
        """Join the job's thread (tests and the command line)."""
        thread = self._threads.get(job_id)
        if thread is not None:
            thread.join(timeout)

    # ---- the job
    def _run(self, job_id: str, actor: str, reason: str) -> None:
        controller = self.controller()
        cause = (get_job(controller.db, job_id) or {}).get("cause")
        try:
            self._execute_job(controller, job_id, actor, reason)
        except qrun.RunCanceled:
            self._end(controller, job_id, CANCELED, f"Canceled. {_kept(cause, ';')} running work was not touched, and new work was allowed again as before.",
                      "FLEET_REQUALIFY_CANCELED")
        except RequalifyRefused as exc:
            self._end(controller, job_id, FAILED, str(exc), "FLEET_REQUALIFY_FAILED")
        except qrun.QualificationRefusal as exc:
            self._end(controller, job_id, FAILED, f"{_shown(exc, MAX_MESSAGE - len(_kept(cause)) - 1)} {_kept(cause)}", "FLEET_REQUALIFY_FAILED")
        except (KeyboardInterrupt, SystemExit):
            self._end(controller, job_id, INTERRUPTED, f"Interrupted. {_kept(cause, ';')} running work was not touched.", "FLEET_REQUALIFY_INTERRUPTED")
            raise
        except Exception as exc:  # noqa: BLE001 - the job must end in a stated state with dispatch restored, whatever went wrong
            self._end(controller, job_id, FAILED, f"Requalification stopped because of an unexpected problem ({type(exc).__name__}: {_bounded(exc, 300)}). "
                      f"{_kept(cause)} Check the controller log, then try again.", "FLEET_REQUALIFY_FAILED")
        else:
            # Only a job still running here ended without a result: once the results are published a person may already be activating them.
            job = get_job(controller.db, job_id)
            if job is not None and job["state"] in RUNNING_STATES:
                self._end(controller, job_id, FAILED, f"Requalification ended without a result. {_kept(cause)}", "FLEET_REQUALIFY_FAILED")

    def _end(self, controller: Any, job_id: str, state: str, message: str, event: str) -> None:
        """Finish the job (once) and put dispatch back, on every path."""
        job = get_job(controller.db, job_id)
        if job is None or job["state"] in TERMINAL_STATES:
            return
        settle(controller, job, state, message, event=event, reason=f"Fleet requalification {job_id} ended ({state.lower()}); dispatch restored as recorded", clock=self._clock,
               unfinished=state, restore_with=self._gated(controller))

    def _set_endpoints(self, controller: Any, job_id: str, entries: list[dict[str, Any]], message: str | None = None, state: str | None = None) -> None:
        fields: dict[str, Any] = {"endpoints_json": json.dumps(entries, sort_keys=True)}
        if message is not None:
            fields["message"] = _bounded(message)
        if state is not None:
            fields["state"] = state
        self._update(controller, job_id, fields, states=RUNNING_STATES)

    def _job_ended(self, controller: Any, job_id: str) -> bool:
        """QTA-d1b: True once the job is no longer active (the hold deadline, or a restart, ended it).  The runner then stops without writing or pausing anything."""
        rows = controller.db.query("SELECT state FROM fleet_requalify_jobs WHERE job_id=?", (job_id,))
        return not rows or rows[0]["state"] not in ACTIVE_STATES

    def _check_cancel(self, controller: Any, job_id: str) -> None:
        if self._cancel_requested(controller, job_id) or self._job_ended(controller, job_id):   # an ended job raises the same stop; ``_end`` finds it finished and does nothing
            raise qrun.RunCanceled()

    def _pause(self, controller: Any, job: dict[str, Any]) -> None:
        """Stop NEW work with the existing switches, recording what this job turned on so it can be turned off again."""
        changed = list(job["dispatch_changed"])
        for key in SWITCHES:
            if not read_switches(controller.db)[key]:
                self._check_cancel(controller, job["job_id"])      # a job the hold deadline already ended must never pause new work again
                self._gated(controller).set_switch(key, True, actor="controller", reason=f"Fleet requalification {job['job_id']}: new work is paused while the models are requalified",
                                                       owner={"requalify_job_id": job["job_id"]})
                if key not in changed:
                    changed.append(key)
                if not self._update(controller, job["job_id"], {"dispatch_changed_json": json.dumps(changed)}, states=ACTIVE_STATES):  # listed right after each write; recovery also rebuilds from the owner mark
                    ended = get_job(controller.db, job["job_id"])      # the job ended between the check and the write: put back what it just paused
                    if ended is not None:
                        restore_dispatch_report(self._gated(controller), {**ended, "dispatch_changed": changed}, reason=f"Fleet requalification {job['job_id']} had already ended; dispatch restored as recorded")
                    raise qrun.RunCanceled()
        job["dispatch_changed"] = changed

    def _running_claims(self, controller: Any, endpoint_ids: list[str]) -> int:
        return running_claims(controller.db, endpoint_ids)

    def _wait_for_running_work(self, controller: Any, job_id: str, entries: list[dict[str, Any]]) -> None:
        endpoint_ids = [entry["endpoint_id"] for entry in entries]
        deadline = self._clock() + timedelta(seconds=self._drain_timeout)
        last = -1
        while True:
            self._check_cancel(controller, job_id)
            running = self._running_claims(controller, endpoint_ids)
            if running == 0:
                return
            if running != last:
                last = running
                self._set_endpoints(controller, job_id, entries, f"Waiting for {running} running worker(s) to finish. They are not stopped; new work is paused.")
            if self._clock() >= deadline:
                raise refused("REQUALIFY_WORK_DID_NOT_FINISH", f"Running work did not finish within {int(self._drain_timeout // 60)} minutes.",
                              "Requalifying while it runs would distort the model server and record false failures. Nothing was stopped.", "try again when the running work has finished.")
            self._sleep(self._drain_poll)

    def _execute_job(self, controller: Any, job_id: str, actor: str, reason: str) -> None:
        job = get_job(controller.db, job_id)
        assert job is not None
        settings = self._settings(controller)
        entries = job["endpoints"]
        with contextlib.ExitStack() as stack:
            for entry in sorted(entries, key=lambda item: item["endpoint_id"]):  # held to the end: a command-line run cannot slip in between two models
                stack.enter_context(qrun.endpoint_run_lock(settings, entry["endpoint_id"], now=self._clock))
            self._check_cancel(controller, job_id)
            self._pause(controller, job)
            self._set_endpoints(controller, job_id, entries, "New work is paused. Waiting for running work to finish.", WAITING_FOR_WORK)
            self._wait_for_running_work(controller, job_id, entries)
            self._set_endpoints(controller, job_id, entries, "Requalifying the models one at a time.", REQUALIFYING)
            refs: list[dict[str, Any]] = []
            for entry in entries:
                self._check_cancel(controller, job_id)
                self._pause(controller, job)  # a person who resumed new work meanwhile must not have it start against a model under test
                refs.append(self._requalify_endpoint(controller, settings, job, entries, entry, actor, reason))
            self._prepare_activation(controller, settings, job, entries, refs)
        if job["trigger"] == UNATTENDED:       # QF-6d2: nobody is coming to decide; the controller activates by its predicate or hands the job to a person, never leaving it waiting
            self._activate_unattended(controller, job_id)

    def _seams(self, controller: Any, job_id: str, entries: list[dict[str, Any]], entry: dict[str, Any]) -> qrun.Seams:
        gated = self._gated(controller)

        def progress(event: dict[str, Any]) -> None:
            if event.get("endpoint_id") not in (None, entry["endpoint_id"]):
                return
            if self._progress_sink is not None:
                try:
                    self._progress_sink(event)
                except Exception:  # noqa: BLE001 - printing progress must never change a requalification
                    pass
            kind = event.get("event")
            if kind == "role_started":
                running = [name for name in entry.get("current_roles", []) if name != event.get("role")] + [event.get("role")]     # FC-47i: roles can run side by side, so all running ones are listed
                entry["current_roles"], entry["current_role"] = running, event.get("role")
                entry["role_index"], entry["role_total"] = int(event.get("index", 0)), int(event.get("total", entry["role_total"]))
            elif kind == "role_finished":
                for role in entry["roles"]:
                    if role["role"] == event.get("role"):
                        role["result"] = "PASS" if event.get("result") == "PASS" else "FAIL"
                running = [name for name in entry.get("current_roles", []) if name != event.get("role")]
                entry["current_roles"], entry["current_role"] = running, (running[-1] if running else None)
                entry["role_index"] = int(event.get("index", 0))
            else:
                return
            self._set_endpoints(controller, job_id, entries)

        return replace(self._seams_provider(), root_controller_factory=lambda _settings: gated, on_progress=progress,
                       should_cancel=lambda: self._cancel_requested(controller, job_id) or self._job_ended(controller, job_id))

    def _requalify_endpoint(self, controller: Any, settings: Settings, job: dict[str, Any], entries: list[dict[str, Any]], entry: dict[str, Any], actor: str, reason: str) -> dict[str, Any]:
        job_id = job["job_id"]
        source = settings.telemetry_source(entry["endpoint_id"])
        if source is None:
            raise refused("SERVICE_UNIT_UNKNOWN", f"ForgeCommand does not know which service unit serves {entry['endpoint_id']}.", "Its restart telemetry cannot be read, and a qualification without it is never valid.",
                          f"run `forgecommand setup wizard` and choose the qualification step; it records where this server's telemetry comes from, then {retry_step(job)}.")
        telemetry = ({"telemetry_machine": source.machine, "machine_service": source.service} if isinstance(source, MachineServiceSource)
                     else {"service_unit": source.unit, "system_service": source.system})
        entry.update(state="RUNNING", started_at=_iso(self._clock()), current_role=None, current_roles=[], role_index=0)
        self._set_endpoints(controller, job_id, entries, f"Requalifying {entry['endpoint_id']} ({entries.index(entry) + 1} of {len(entries)}).")
        request = qrun.RunRequest(root=settings.root, endpoint_id=entry["endpoint_id"], fleet_id=job["fleet_id"], actor=actor,
                                  reason=_bounded(f"qualify the new Fleet version {job['fleet_id']} ({job_id})" if job["cause"] == ROLES_ADDED else f"requalify the active Fleet ({job_id})", 200),
                                  kind=suite.KIND, plan_activation=False, keep_passed_roles=False, **telemetry,   # QF-3: a requalify job reruns roles on purpose
                                  commands_name_root=False,   # the job's words are shown on a page, which is sent no path of this machine
                                  roles=[item["role"] for item in entry["roles"]] if job["cause"] == LIMITS_CHANGED else None,    # a candidate job runs only the roles no carried record covers
                                  agent_tool_candidate=None if not entry.get("agent_tool") else {key: entry["agent_tool"][key] for key in ("adapter_id", "version", "sha256")})
        try:
            status, summary = self._execute(request, self._seams(controller, job_id, entries, entry))
        except qrun.QualificationRefusal as exc:
            entry.update(state="FAILED", finished_at=_iso(self._clock()), reason=_shown(exc, MAX_MESSAGE))
            self._set_endpoints(controller, job_id, entries)
            raise
        entry["finished_at"] = _iso(self._clock())
        passed = summary.get("records", {}).get("pass")
        failed = summary.get("roles", {}).get("failed") or {}
        if status != 0 or summary.get("result") != "PASS" or failed or passed is None or "record_error" in summary:
            entry["state"] = "FAILED"
            if "record_error" in summary:
                reason_text = f"the result could not be recorded ({summary['record_error']})"
            elif failed:
                health = summary.get("health_failure")        # FC-49r4c D8: the health rule's reason once, the roles it failed by name
                reason_text = "; ".join(f"{role}: {text}" for role, text in sorted(failed.items()) if not health or text != health)
                if health:
                    reason_text = f"Health rule: {health}" + (f"; {reason_text}" if reason_text else "") + f" (failed roles: {', '.join(sorted(r for r, t in failed.items() if t == health))})"
            else:
                reason_text = "no role passed"
            entry["reason"] = _shown(reason_text, MAX_MESSAGE)
            self._set_endpoints(controller, job_id, entries)
            persisted = "record_error" not in summary and (summary.get("records") or {}).get("fail") is not None           # S4: only a FAIL that was written counts as evidence
            if job["cause"] == ROLES_ADDED:    # a FAIL is stored under the new version's manifest digest, so the active Fleet's records and dispatch never read it
                why = ((f"The failure was recorded as evidence for Fleet {job['fleet_id']} only." if persisted else "The failure could not be recorded, so nothing was written.")
                       + " The active Fleet was not changed, and the qualification of the active Fleet still counts.")
            else:
                why = (("The failure was recorded as evidence. " + NOTHING_ACTIVATED if job["cause"] == FIRST_ACTIVATION else
                        "The failure was recorded as evidence, so that model's earlier qualification no longer counts until it passes, and the Fleet was not changed.") if persisted else
                       ("The failure could not be recorded. " + NOTHING_ACTIVATED if job["cause"] == FIRST_ACTIVATION else
                        "The failure could not be recorded, so nothing was written: that model's earlier qualification still counts until it expires or a recorded failure replaces it, and the Fleet was not changed."))
            raise refused("REQUALIFY_MODEL_FAILED", f"{entry['endpoint_id']} did not pass requalification ({_shown(reason_text, MAX_WHY)}).", why,
                          f"look at the evidence on the workstation, fix the cause, then {retry_step(job)}. New work is allowed again as before.")
        record = controller.contract_ledger.get_qualification(passed["qualification_id"])
        if record is None or record.envelope.payload["manifest_digest"] != job["manifest_digest"]:
            entry["state"] = "FAILED"
            entry["reason"] = "the Fleet manifest changed while requalifying"
            self._set_endpoints(controller, job_id, entries)
            raise refused("REQUALIFY_FLEET_MOVED", "The Fleet manifest changed while requalifying.", "The new result would not belong to the Fleet you chose.", f"{retry_step(job)}.")
        payload = record.envelope.payload
        entry.update(state="PASSED", reason=None, qualification={"qualification_id": passed["qualification_id"], "payload_sha256": passed["payload_sha256"], "kind": payload["kind"],
                                                                "roles": list(payload["roles"]), "expires_at": payload["expires_at"]})
        for role in entry["roles"]:
            role["result"] = "PASS"
        self._set_endpoints(controller, job_id, entries)
        return {"qualification_id": passed["qualification_id"], "payload_sha256": passed["payload_sha256"], "capability_id": entry["capability_id"]}

    def _prepare_activation(self, controller: Any, settings: Settings, job: dict[str, Any], entries: list[dict[str, Any]], refs: list[dict[str, Any]]) -> None:
        job_id = job["job_id"]
        self._check_cancel(controller, job_id)
        moved = self._fleet_moved(controller, job)
        if moved:                                                          # S3: before any plan is derived, the Fleet must still be the one this job started from
            raise fleet_moved_refusal(moved)
        gated = self._gated(controller)
        plan, ids, dropped, why = qrun.derive_activation_plan(gated, manifest_digest=job["manifest_digest"], fleet_id=job["fleet_id"],
                                                              new_refs=[{"qualification_id": ref["qualification_id"], "payload_sha256": ref["payload_sha256"]} for ref in refs], run_id=job_id)
        if plan is None:
            raise refused("REQUALIFY_PLAN_FAILED", "Every model passed, but the activation could not be prepared "
                          f"({oc.bounded_words(why, MAX_WHY)}).", "The new results are recorded, but the Fleet was not changed.", f"run `forgecommand qualification run ... --activate` on the workstation, or {retry_step(job)}.")
        required = sorted(gated.fleet_required_confirmation_types(plan))
        workstation = None
        if required != ["FLEET_ACTIVATION"]:
            extra = ", ".join(kind for kind in required if kind != "FLEET_ACTIVATION")
            pairs = ", ".join(f"{ids[kind]} for {kind}" for kind in required)
            expires = _iso(self._clock() + timedelta(hours=24))
            by = f"--actor {shlex.quote(oc.ACTOR_PLACEHOLDER)} --reason {shlex.quote('activate the results of ' + job_id)}"      # the message is shown on pages: no login name
            plan_step = (f"forgecommand fleet plan-activate --fleet-id {job['fleet_id']} --manifest-digest {job['manifest_digest']} " + " ".join(f"--confirm-id {ids[kind]}" for kind in required)
                         + " --json > activation-plan.json")
            confirm_step = f"forgecommand fleet confirm-activation --confirmation-id the-confirmation-id --confirmation-type the-confirmation-type --plan activation-plan.json --expires-at {expires} {by}"
            activate_step = f"forgecommand fleet activate --event-id activate-{job_id}-by-hand --plan activation-plan.json --confirm the-plan-digest {by}"
            workstation = (f"Activating this Fleet also needs the {extra} confirmation, which must be given at the workstation. The results are recorded. Run these there, in one folder, "
                           f"with your name in place of {oc.ACTOR_PLACEHOLDER}. Step 1: `{plan_step}`. Step 2, once for each of these ids with its type in place of the-confirmation-id "
                           f"and the-confirmation-type ({pairs}): `{confirm_step}`. Step 3, with the plan_digest value from activation-plan.json in place of the-plan-digest: "
                           f"`{activate_step}`. If the time in step 2 has passed, give a later one.")
        bundle = {"plan": plan, "confirmations": ids, "required": required, "needs_workstation": workstation, "deployment_profile_id": plan.get("deployment_profile_id"),
                  "dropped_records": dropped, "expires_in_seconds": self._ready_expiry}
        names = ", ".join(entry["endpoint_id"] for entry in entries)
        message = f"Every role passed for {names}. " + (workstation if workstation else f"Activate Fleet {job['fleet_id']} now?") + " " + self._dispatch_while_waiting(controller, job)
        fields = {"state": READY_TO_ACTIVATE, "plan_json": json.dumps(bundle, sort_keys=True), "plan_digest": plan["plan_digest"], "message": _bounded(message, MAX_READY_MESSAGE)}
        if job["trigger"] != UNATTENDED:       # QF-6d2: an unattended job keeps its owner, so only a dead owner (a restart) hands it to a person; a live one is never taken over
            fields.update(owner_pid=None, owner_start_ticks=None)
        changed = self._update(controller, job_id, fields, states=RUNNING_STATES)
        if not changed:
            raise qrun.RunCanceled()
        self._audit(controller, "FLEET_REQUALIFY_READY", message, job_id=job_id, fleet_id=job["fleet_id"], plan_digest=plan["plan_digest"], needs_workstation=bool(workstation))

    def _dispatch_while_waiting(self, controller: Any, job: dict[str, Any]) -> str:
        """P8-02 (ECO-D-070): every check has ended, so new work is allowed again before the job waits for a decision; it runs on the current Fleet until a person activates.
        Activation does not depend on the pause: ``fleet_mutation_conflict`` decides inside the activation's own write lock.  A switch a person set while the job ran stays as
        they set it, and a restore that fails is said plainly; ``settle`` tries again when the job ends (restoring is idempotent)."""
        current = get_job(controller.db, job["job_id"]) or job
        waiting = (NOTHING_ACTIVATED + " New work for other models is allowed again while you decide." if job["cause"] == FIRST_ACTIVATION else
                   "New work is allowed again: until you activate, it runs on the current Fleet.")
        try:
            _restored, left = restore_dispatch_report(self._gated(controller), current,
                                                      reason=f"Fleet requalification {job['job_id']}: every check ended; dispatch restored as recorded while the results wait for a decision")
        except Exception as exc:  # noqa: BLE001 - the results still wait; the person is told how to let work start
            return (f"New work could not be allowed again automatically ({type(exc).__name__}). "
                    "Use Resume (and Resume workers) on the safety bar to let work start again on the current Fleet.")
        if left:
            said = {"paused": "new work stays paused", "workers_drain": "workers stay drained"}
            what = " and ".join(said[key] for key in left if key in said)
            return f"{what[0].upper() + what[1:]}. {LEFT_ON_HOW}"
        return waiting

    def _fleet_moved(self, controller: Any, job: dict[str, Any]) -> str | None:
        """S3: why the Fleet is no longer the one this job started from (the shared check, on a fresh snapshot), or ``None``.  Unreadable raises, which refuses."""
        with controller.db.transaction(immediate=False) as connection:
            return fleet_mutation_conflict(connection, activation_event_id=job["activation_event_id"], check_job=False)

    def _settle_moved(self, controller: Any, job: dict[str, Any], moved: str) -> RequalifyRefused:
        """End the job as failed because the Fleet moved (restoring dispatch as recorded) and return the refusal to raise."""
        refusal = fleet_moved_refusal(moved)
        settle(controller, get_job(controller.db, job["job_id"]) or job, FAILED, str(refusal), event="FLEET_REQUALIFY_FAILED", details={"stage": "activation", "fleet_moved": True}, clock=self._clock,
               reason=f"Fleet requalification {job['job_id']} refused to activate because the Fleet moved; dispatch restored as recorded")
        return refusal

    # ---- the person's decisions
    def activate(self, principal_id: str, job_id: str, plan_digest: str) -> dict[str, Any]:
        """Activate the results the person saw.  Refuses anything but the exact plan this job prepared, and anything needing more than a yes."""
        from .intents import ledger_actor
        controller = self.controller()
        self.sweep()
        job = get_job(controller.db, job_id)
        if job is None:
            raise refused("REQUALIFY_JOB_UNKNOWN", f"No requalification {job_id!r} is known.", "Nothing was activated.", "select Refresh on the Status page.")
        if job["state"] != READY_TO_ACTIVATE or job["plan_bundle"] is None:
            raise refused("REQUALIFY_NOT_READY", f"This requalification is {STATE_WORDS.get(job['state'], job['state']).lower()}, not waiting for a decision.", "Nothing was activated.",
                          "look at the Status page for its current state.")
        if plan_digest != job["plan_digest"]:
            raise refused("REQUALIFY_PLAN_CHANGED", "The results you were shown are no longer the ones waiting.", "Activating something other than what you saw would defeat the confirmation.",
                          "select Refresh and look at the results again.")
        bundle = job["plan_bundle"]
        if bundle.get("needs_workstation"):
            raise refused("REQUALIFY_NEEDS_WORKSTATION", bundle["needs_workstation"], "A button cannot give a confirmation the job did not prepare.", "finish the activation on the workstation.")
        plan = bundle["plan"]
        if plan.get("plan_digest") != job["plan_digest"] or plan.get("fleet_id") != job["fleet_id"]:
            raise refused("REQUALIFY_PLAN_DAMAGED", "The stored activation plan does not match its record.", "It cannot be trusted, so nothing was activated.", f"{retry_step(job)}.")
        moved = self._fleet_moved(controller, job)
        if moved:                                                          # S3, first look: the Fleet moved while the results waited
            raise self._settle_moved(controller, job, moved)
        if not self._update(controller, job_id, {"state": ACTIVATING, "owner_pid": os.getpid(), "owner_start_ticks": start_ticks(os.getpid()), "message": "Activating the new qualification."},
                            states=(READY_TO_ACTIVATE,)):
            raise refused("REQUALIFY_NOT_READY", "This requalification changed while you were deciding.", "Nothing was activated.", "look at the Status page for its current state.")
        try:
            def guard(connection: Any) -> None:             # S3, decisive look: inside the activation's own write lock, so nothing can move between this check and the insert
                moved_now = fleet_mutation_conflict(connection, activation_event_id=job["activation_event_id"], check_job=False)
                if moved_now:
                    raise FleetMoved(moved_now)
            event = qrun.activate_plan(controller, plan=plan, confirmations=bundle["confirmations"], run_id=job_id, actor=ledger_actor(principal_id), now=self._clock(), guard=guard)
        except FleetMoved as exc:
            raise self._settle_moved(controller, job, str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - a refused activation leaves the Fleet exactly as it was
            message = (f"The controller refused to activate: {_bounded(exc, 500)}. {_kept(job['cause'])} New work was allowed again as before. "
                       f"{retry_step(job, capital=True)}, or finish the activation on the workstation.")
            settle(controller, get_job(controller.db, job_id) or job, FAILED, message, event="FLEET_REQUALIFY_FAILED", details={"stage": "activation"}, clock=self._clock,
                   reason=f"Fleet requalification {job_id} could not activate; dispatch restored as recorded")
            raise refused("REQUALIFY_ACTIVATION_REFUSED", "The controller refused to activate the new qualification.", _bounded(exc, 400) + (" " + NOTHING_ACTIVATED if job["cause"] == FIRST_ACTIVATION else " The previous Fleet is still active."),
                          f"{retry_step(job)}, or finish the activation on the workstation.") from exc
        message = f"Fleet {job['fleet_id']} is active with the new qualification. New work was allowed again as before."
        stays = [item for item in (event.get("holds") or []) if not item["released"]] if isinstance(event, dict) else []
        if stays:
            message += (f" Endpoint {', '.join(item['endpoint_id'] for item in stays)} stays on hold because its server could not be confirmed to match the active Fleet; "
                        "once the server matches, run " + ", then ".join(f"`forgecommand fleet release-hold {item['endpoint_id']}`" for item in stays) + ".")
        settle(controller, get_job(controller.db, job_id) or job, ACTIVATED, message, event="FLEET_REQUALIFY_ACTIVATED", details={"event_id": f"activate-{job_id}", "plan_digest": plan_digest},
               clock=self._clock, reason=f"Fleet requalification {job_id} activated; dispatch restored as recorded")
        message = (get_job(controller.db, job_id) or {}).get("message") or message  # as settled: it says so when a person's pause was left on
        return {"job_id": job_id, "state": ACTIVATED, "fleet_id": job["fleet_id"], "event_id": f"activate-{job_id}", "message": message,
                "activation_event": _activation_event_facts(controller, event, f"activate-{job_id}")}

    def _activate_unattended(self, controller: Any, job_id: str) -> None:
        """QF-6d2 (R5): activate the prepared plan with no person, only when ``unattended_failure`` finds every clause true, looked at once here and decisively inside the activation's
        own write lock.  Any other outcome ends the job as NEEDS_PERSON (dispatch restored as recorded, evidence kept), so it never sits in READY_TO_ACTIVATE waiting for nobody."""
        from .intents import ledger_actor

        def needs_person(clause: str, stage: str) -> None:
            current = get_job(controller.db, job_id)
            if current is not None and current["state"] in (READY_TO_ACTIVATE, ACTIVATING):
                settle(controller, current, NEEDS_PERSON, _needs_person_message(current, clause), event="FLEET_REQUALIFY_NEEDS_PERSON", details={"unattended": True, "stage": stage, "clause": _bounded(clause, 300)},
                       clock=self._clock, reason=f"Fleet requalification {job_id} needs a person; dispatch restored as recorded", unfinished=NEEDS_PERSON, restore_with=self._gated(controller))

        try:
            job = get_job(controller.db, job_id)
            if job is None or job["state"] != READY_TO_ACTIVATE or job["trigger"] != UNATTENDED or job["plan_bundle"] is None:
                return                                              # a person decided first (or the job ended): nothing here to do
            with controller.db.transaction(immediate=False) as connection:
                failed = unattended_failure(controller.db, connection, job_id)
            if failed:
                return needs_person(failed, "predicate")
            if not self._update(controller, job_id, {"state": ACTIVATING, "owner_pid": os.getpid(), "owner_start_ticks": start_ticks(os.getpid()), "message": "Activating the new qualification."},
                                states=(READY_TO_ACTIVATE,)):
                return
            bundle = job["plan_bundle"]

            def guard(connection: Any) -> None:                     # the decisive look, inside the activation's write lock
                clause = unattended_failure(controller.db, connection, job_id)
                if clause:
                    raise UnattendedRefused(clause)
            try:
                event = qrun.activate_plan(controller, plan=bundle["plan"], confirmations=bundle["confirmations"], run_id=job_id, actor=ledger_actor(UNATTENDED_ACTOR), now=self._clock(), guard=guard)
            except Exception as exc:  # noqa: BLE001 - an activation that did not happen leaves the Fleet as it was
                head = controller.db.query("SELECT event_id,event_type FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
                if not (head and head[0]["event_id"] == f"activate-{job_id}" and head[0]["event_type"] == "ACTIVATED"):
                    return needs_person(exc.clause if isinstance(exc, UnattendedRefused) else f"the controller refused the activation ({oc.bounded_words(exc, MAX_WHY)})", "activation")
                event = {}                                           # it was written, and something after it failed: the Fleet is activated
            message = f"Fleet {job['fleet_id']} is active with the new qualification, renewed without a person. New work was allowed again as before."
            stays = [item for item in (event.get("holds") or []) if not item["released"]] if isinstance(event, dict) else []
            if stays:
                message += (f" Endpoint {', '.join(item['endpoint_id'] for item in stays)} stays on hold because its server could not be confirmed to match the active Fleet; "
                            "once the server matches, run " + ", then ".join(f"`forgecommand fleet release-hold {item['endpoint_id']}`" for item in stays) + ".")
            settle(controller, get_job(controller.db, job_id) or job, ACTIVATED, message, event="FLEET_REQUALIFY_ACTIVATED", clock=self._clock, restore_with=self._gated(controller),
                   details={"event_id": f"activate-{job_id}", "plan_digest": job["plan_digest"], "unattended": True, "renewal_enabled_by": job["renewal_enabled_by"],
                            "renewal_setting_version": job["renewal_setting_version"]},
                   reason=f"Fleet requalification {job_id} activated without a person; dispatch restored as recorded")
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, the job must not stay waiting for nobody
            needs_person(f"an unexpected problem stopped it ({type(exc).__name__}: {_bounded(exc, 200)})", "unexpected")

    # ---- P10-06: try an ended job's activation again, from the recorded results (the planner and activator the workstation commands use)
    RETRY_STATES = (FAILED, INTERRUPTED)

    def _retry_head(self, controller: Any, job_id: str) -> tuple[dict[str, Any], str]:
        """The ended job a retry names and the activation head it is bound to.  Refuses (plain words, a next step) unless it is the newest job, FAILED or INTERRUPTED, of the Fleet that is active now."""
        job = get_job(controller.db, job_id)
        if job is None:
            raise refused("REQUALIFY_JOB_UNKNOWN", f"No requalification {job_id!r} is known.", "Nothing was activated.", "select Refresh on the Admin page.")
        if job["state"] not in self.RETRY_STATES:
            raise refused("REQUALIFY_RETRY_NOT_ENDED", f"This requalification is {STATE_WORDS.get(job['state'], job['state']).lower()}, not failed or interrupted.",
                          "Only the activation after a failed or interrupted run is tried again here.", "select Refresh on the Admin page and look at the Fleet card.")
        newest = latest_job(controller.db)
        if newest is None or newest["job_id"] != job_id:
            raise refused("REQUALIFY_RETRY_NOT_NEWEST", "A newer requalification has run since this one.", "Retrying an older one could activate results that are no longer the latest.",
                          "select Refresh on the Admin page and use the newest notice.")
        head = controller.db.query("SELECT event_id,event_type,fleet_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
        if not head or str(head[0]["event_type"]) != "ACTIVATED" or str(head[0]["fleet_id"]) != job["fleet_id"]:
            raise refused("REQUALIFY_RETRY_FLEET_CHANGED", f"Fleet {job['fleet_id']!r} is no longer the active Fleet.", "Nothing was activated.", "select Refresh on the Admin page and look at the Fleet card again.")
        if str(head[0]["event_id"]).startswith(f"activate-retry-{job_id}-"):
            raise refused("REQUALIFY_RETRY_DONE", f"The activation after {job_id} was already tried again, and Fleet {job['fleet_id']!r} is active from its recorded results.",
                          "There is nothing left to retry for this requalification.", f"nothing; to qualify the models again, requalify the Fleet (`{oc.requalify_fleet_command()}`).")
        return job, str(head[0]["event_id"])

    def retry_facts(self, job_id: str) -> dict[str, Any]:
        """What a retry is bound to: the job, whether it is the newest, and the activation head.  Unreadable raises, which refuses."""
        controller = self.controller()
        job = get_job(controller.db, job_id)
        if job is None:
            return {"job_id": job_id, "state": None, "newest": None, "fleet_id": None, "activation_head": None}
        newest = latest_job(controller.db)
        head = controller.db.query("SELECT event_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
        return {"job_id": job_id, "state": job["state"], "newest": bool(newest and newest["job_id"] == job_id), "fleet_id": job["fleet_id"],
                "activation_head": str(head[0]["event_id"]) if head else None}

    @staticmethod
    def _retry_run_id(job_id: str, head_event: str) -> str:
        """The retry's run id, bound to the activation head it was planned against, so a second retry after the head moved never reuses an event or confirmation id."""
        return f"retry-{job_id}-{hashlib.sha256(head_event.encode()).hexdigest()[:8]}"

    @classmethod
    def _retry_ids(cls, job_id: str, head_event: str, required: list[str]) -> dict[str, str]:
        base = "confirm-" + cls._retry_run_id(job_id, head_event)
        return {kind: (base if kind == "FLEET_ACTIVATION" else f"{base}-{kind.lower().replace('_', '-')}") for kind in required}

    def _retry_plan(self, controller: Any, job: dict[str, Any], head_event: str) -> tuple[dict[str, Any], list[str]]:
        """The activation plan for the job's Fleet from the recorded results (nothing is sent by the client), and the confirmation types it needs.  The confirmation ids are part of the digest."""
        fleet_id = job["fleet_id"]
        try:
            plan = controller.plan_fleet_activation(fleet_id=fleet_id, confirmation_ids=[self._retry_ids(job["job_id"], head_event, ["FLEET_ACTIVATION"])["FLEET_ACTIVATION"]])
            required = sorted(controller.fleet_required_confirmation_types(plan))
            if required != ["FLEET_ACTIVATION"]:
                ids = self._retry_ids(job["job_id"], head_event, required)
                plan = controller.plan_fleet_activation(fleet_id=fleet_id, confirmation_ids=[ids[kind] for kind in required])
        except ConfigurationError as exc:
            raise refused("REQUALIFY_RETRY_NO_PLAN", f"The activation cannot be prepared from the recorded results ({oc.bounded_words(exc, MAX_WHY)}).", "Nothing was activated.",
                          f"requalify the Fleet again (`{oc.requalify_fleet_command()}`).") from exc
        return plan, required

    def retry_preview(self, job_id: str) -> dict[str, Any]:
        """The preview of a retry: the Fleet, each model and role with its qualification and expiry, the plan digest; ``blocked`` (with the workstation commands) when the plan needs more than a yes."""
        controller = self.controller()
        job, head_event = self._retry_head(controller, job_id)
        plan, required = self._retry_plan(controller, job, head_event)
        manifest = controller.fleet_lifecycle._fleet(plan["fleet_id"], plan["manifest_digest"])  # noqa: SLF001 - the lifecycle's one validated reader of a stored Fleet manifest
        endpoints = {str(item["capability_id"]): item for item in manifest.envelope.payload["endpoints"]}
        changes = [f"Fleet {plan['fleet_id']} is activated again from its recorded results."]
        for ref in plan["qualification_snapshot"]:
            record = controller.contract_ledger.get_qualification(ref["qualification_id"])
            if record is None:
                continue
            payload = record.envelope.payload
            endpoint = endpoints.get(str(payload["capability_id"]), {})
            changes.append(f"{payload['endpoint_id']} (model {endpoint.get('model', payload['model'])}), roles {', '.join(payload['roles'])}: qualification {payload['qualification_id']} "
                           f"({str(payload['result']).lower()}), expires {time_words.words(payload['expires_at'], exact=True)}")
        changes.append(f"Plan {plan['plan_digest']}")
        blocked = None
        if required != ["FLEET_ACTIVATION"]:
            extra = ", ".join(kind for kind in required if kind != "FLEET_ACTIVATION")
            ids = self._retry_ids(job_id, head_event, required)
            actor, expires = oc.suggested_actor(), _iso(self._clock() + timedelta(hours=24))
            commands = [f"forgecommand fleet plan-activate --fleet-id {plan['fleet_id']} " + " ".join(f"--confirm-id {ids[kind]}" for kind in required) + " --json > activation-plan.json"]
            commands += [f"forgecommand fleet confirm-activation --confirmation-id {ids[kind]} --confirmation-type {kind} --plan activation-plan.json --expires-at {expires} --actor {oc._q(actor)} --reason {oc._q('retry the activation after ' + job_id)}"  # noqa: SLF001 - the shared shell quoting the workstation commands use
                         for kind in required]
            commands.append(f"forgecommand fleet activate --event-id activate-{self._retry_run_id(job_id, head_event)} --plan activation-plan.json --confirm {plan['plan_digest']} --actor {oc._q(actor)} --reason {oc._q('retry the activation after ' + job_id)}")  # noqa: SLF001 - the shared shell quoting the workstation commands use
            blocked = (f"Activating this Fleet also needs the {extra} confirmation, which is given only at the workstation, never from this page. Run these there, in order: " + "; then ".join(f"`{command}`" for command in commands) + ".")
        return {"job_id": job_id, "fleet_id": plan["fleet_id"], "plan_digest": plan["plan_digest"], "changes": changes, "blocked": blocked, "required": required}

    def retry_activation(self, principal_id: str, job_id: str, plan_digest: str, reason: str) -> dict[str, Any]:
        """Activate the Fleet again from the recorded results the person was shown.  The plan is made again here and must still have the digest they saw; the activation re-derives it a last
        time inside its own write lock.  The event id is made here; the actor is the signed-in person."""
        from .intents import ledger_actor
        controller = self.controller()
        self.sweep()
        job, head_event = self._retry_head(controller, job_id)
        plan, required = self._retry_plan(controller, job, head_event)
        if required != ["FLEET_ACTIVATION"]:
            raise refused("REQUALIFY_NEEDS_WORKSTATION", "Activating this Fleet also needs a confirmation that is given only at the workstation.", "A button cannot give a confirmation the page did not prepare.",
                          "select Review again on the Admin page to see the exact commands.")
        if plan["plan_digest"] != plan_digest:
            raise refused("REQUALIFY_PLAN_CHANGED", "The recorded results changed while you were looking, so the plan you were shown is no longer the one that would be activated.",
                          "Activating something other than what you saw would defeat the confirmation.", "select Review again on the Admin page and look at the plan again.")
        ids = self._retry_ids(job_id, head_event, required)
        run_id = self._retry_run_id(job_id, head_event)
        actor = ledger_actor(principal_id)

        def guard(connection: Any) -> None:             # the decisive look, inside the activation's own write lock
            moved = fleet_mutation_conflict(connection, activation_event_id=head_event, check_job=True)
            if moved:
                raise FleetMoved(moved)
        try:
            event = qrun.activate_plan(controller, plan=plan, confirmations=ids, run_id=run_id, actor=actor, now=self._clock(), guard=guard,
                                       reason=_bounded(reason, 500))
        except FleetMoved as exc:
            raise refused("REQUALIFY_RETRY_FLEET_CHANGED", str(exc), "Nothing was activated.", "select Refresh on the Admin page and look at the Fleet card again.") from exc
        except ConfigurationError as exc:
            raise refused("REQUALIFY_ACTIVATION_REFUSED", "The controller refused to activate.", _bounded(exc, 400) + " The Fleet is unchanged.",
                          f"requalify the Fleet again (`{oc.requalify_fleet_command()}`), or finish the activation at the workstation.") from exc
        self._audit(controller, "FLEET_REQUALIFY_RETRY_ACTIVATED", f"Fleet {job['fleet_id']} was activated again from its recorded results after {job_id}.", job_id=job_id, fleet_id=job["fleet_id"],
                    plan_digest=plan_digest, actor=actor, reason=_bounded(reason, 500))
        return {"job_id": job_id, "fleet_id": job["fleet_id"], "event_id": f"activate-{run_id}", "plan_digest": plan_digest,
                "message": f"Fleet {job['fleet_id']} is active again from its recorded results.", "activation_event": _activation_event_facts(controller, event, f"activate-{run_id}")}

    def cancel(self, principal_id: str, job_id: str) -> dict[str, Any]:
        """Stop a running job (it ends within moments; running work is never touched) or decline results that are waiting.  The Fleet is unchanged."""
        controller = self.controller()
        self.sweep()
        job = get_job(controller.db, job_id)
        if job is None:
            raise refused("REQUALIFY_JOB_UNKNOWN", f"No requalification {job_id!r} is known.", "Nothing was changed.", "select Refresh on the Status page.")
        if job["state"] == READY_TO_ACTIVATE:
            message = ("You chose not to activate. The new results are recorded as evidence. " + NOTHING_ACTIVATED + " New work was allowed again as before." if job["cause"] == FIRST_ACTIVATION else
                       "You chose not to activate. The new results are recorded as evidence, the previous Fleet is still active, and new work was allowed again as before.")
            settle(controller, job, DECLINED, message, event="FLEET_REQUALIFY_DECLINED", details={"decided_by": principal_id[:160]}, clock=self._clock,
                   reason=f"Fleet requalification {job_id} declined; dispatch restored as recorded")
            return {"job_id": job_id, "state": DECLINED, "message": (get_job(controller.db, job_id) or {}).get("message") or message}
        if job["state"] in RUNNING_STATES:
            with controller.db.transaction() as connection:
                connection.execute("UPDATE fleet_requalify_jobs SET cancel_requested_at=COALESCE(cancel_requested_at,?),message=?,updated_at=? WHERE job_id=? AND state IN (?,?,?)",
                                   (_iso(self._clock()), "Canceling: the current check is being stopped. Running work is not touched.", _iso(self._clock()), job_id, *RUNNING_STATES))
                controller.db.audit(connection, actor=principal_id, event_type="FLEET_REQUALIFY_CANCEL_REQUESTED", reason="cancel requested", controller_version=__version__,
                                    policy_version=POLICY_VERSION, details={"job_id": job_id})
            return {"job_id": job_id, "state": "CANCELLING",
                    "message": ("Canceling. The check in progress is being stopped. " + NOTHING_ACTIVATED + " New work is allowed again as before." if job["cause"] == FIRST_ACTIVATION else
                                "Canceling. The check in progress is being stopped; the previous Fleet stays active and new work is allowed again as before.")}
        raise refused("REQUALIFY_NOT_CANCELLABLE", f"This requalification is {STATE_WORDS.get(job['state'], job['state']).lower()}.", "There is nothing left to cancel.", "look at the Status page.")

    def sweep(self) -> list[str]:
        """Results nobody decided on expire (the job counts as declined and dispatch is restored); a job past its dispatch-hold deadline fails and dispatch is restored; a job whose owner is gone is settled."""
        controller = self.controller()
        settled: list[str] = []
        job = active_job(controller.db)
        if job is not None and settle_if_hold_over(controller, job, clock=self._clock):   # QTA-d1b: the hold deadline ends any active job but one activating
            return [job["job_id"]]
        if job is not None and job["state"] == READY_TO_ACTIVATE and job["trigger"] != UNATTENDED:     # an unattended job never waits for a decision; recovery settles it
            expires = _time(job["updated_at"], "updated_at") + timedelta(seconds=job["plan_bundle"].get("expires_in_seconds", self._ready_expiry))
            if self._clock() >= expires:
                message = ("Nobody decided in time, so the results were not activated. They are recorded as evidence. " + NOTHING_ACTIVATED + " New work was allowed again as before." if job["cause"] == FIRST_ACTIVATION else
                           "Nobody decided in time, so the results were not activated. They are recorded as evidence, the previous Fleet is still active, and new work was allowed again as before.")
                if settle(controller, job, DECLINED, message, event="FLEET_REQUALIFY_DECLINED", details={"reason": "expired"}, clock=self._clock,
                          reason=f"Fleet requalification {job['job_id']} expired; dispatch restored as recorded"):
                    settled.append(job["job_id"])
        settled += recover_jobs(controller, clock=self._clock)
        return settled


def _maintenance_blocker(settings: Settings) -> str | None:
    """Why requalifying must wait: an upgrade or restore holds the controller lock.  The running service itself holding it is normal."""
    from .controller_lock import lock_is_held, read_lock_owner
    state_dir = Path(settings.database).parent
    try:
        if lock_is_held(state_dir) is not True:
            return None
        owner = read_lock_owner(state_dir) or {}
    except Exception:  # noqa: BLE001 - an unreadable lock record must not block (the per-endpoint locks still protect each model)
        return None
    purpose = str(owner.get("purpose") or "")
    if purpose and purpose != "serve" and not purpose.startswith("cli:fleet-requalify"):
        return f"An {purpose.split(':')[-1]} is running on this controller right now."
    return None


def maintenance_blocker_strict(settings: Settings) -> str | None:
    """FC-QT-ADMIN S8: like ``_maintenance_blocker`` but fail closed, for a change to the active Fleet.  A lock that cannot be read, or whose owner record is missing or malformed
    while the lock is held, means maintenance may be running, so it blocks.  (``_maintenance_blocker`` keeps its own, unchanged, behaviour for requalification.)"""
    from .controller_lock import lock_is_held, read_lock_owner
    state_dir = Path(settings.database).parent
    unreadable = "The controller's maintenance lock could not be read, so it is not known whether an upgrade or restore is running."
    try:
        held = lock_is_held(state_dir)
        if held is False:
            return None
        if held is not True:
            return unreadable
        owner = read_lock_owner(state_dir)
    except Exception:  # noqa: BLE001 - unknown is "maybe running": refuse
        return unreadable
    if not isinstance(owner, dict) or not isinstance(owner.get("purpose"), str):
        return unreadable
    purpose = owner["purpose"]
    if purpose and purpose != "serve" and not purpose.startswith("cli:fleet-requalify"):
        return f"An {purpose.split(':')[-1]} is running on this controller right now."
    return None
